use std::collections::BTreeMap;

use super::common::{
    bind_u64_as_i64, chain_position, ensure_resume_indexed, hash_from_vec, int_list_sql,
    page_sql_conditions, require_context, rings_output_slot_from_parts, signature_from_bytes,
    slot_only_sql_conditions, tags_sql, truncate_transactions, u16_from_i16, u64_from_i64,
    unique_tag_bytes, validate_nullifiers, validate_tags,
};
use crate::api::error::PhotonApiError;
use crate::common::bind_sql_value;
use crate::common::indexer_context::{extract as extract_context, newest_unpaused_tree_id};
use sea_orm::{
    ConnectionTrait, DatabaseBackend, DatabaseConnection, DatabaseTransaction, FromQueryResult,
    Statement, TransactionTrait, Value,
};
use solana_pubkey::Pubkey;
use spr_indexer_api::{
    Base64String, GetRingsByNullifiersRequest, GetRingsByTagsRequest,
    GetShieldedTransactionsByNullifiersResponse, GetShieldedTransactionsByTagsResponse, Hash,
    IndexedShieldedTransaction, PageRequest, RingsMessage, RingsOutputSlot, SerializablePubkey,
    ShieldedTransaction, TransactionEvents,
};
use spr_interface::pda;

#[derive(FromQueryResult, Debug)]
pub(super) struct MatchedRingsTxRow {
    rings_tx_id: i64,
    slot: i64,
    signature: Vec<u8>,
    event_index: i16,
    tx_viewing_pk: Option<Vec<u8>>,
    salt: Option<Vec<u8>>,
    proofless: bool,
    ring_config: Option<Vec<u8>>,
    ring_program_id: Option<Vec<u8>>,
}

#[derive(FromQueryResult, Debug)]
struct RingsOutputRow {
    rings_tx_id: i64,
    output_index: i16,
    view_tag: Vec<u8>,
    output_tree: Vec<u8>,
    tree_id: Option<i32>,
    leaf_index: i64,
    utxo_hash: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(FromQueryResult, Debug)]
struct RingsMessageRow {
    rings_tx_id: i64,
    message_index: i16,
    view_tag: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(FromQueryResult, Debug)]
struct RingsNullifierRow {
    rings_tx_id: i64,
    input_index: i16,
    nullifier: Vec<u8>,
}

pub async fn get_shielded_transactions_by_tags(
    conn: &DatabaseConnection,
    request: GetRingsByTagsRequest,
) -> Result<GetShieldedTransactionsByTagsResponse, PhotonApiError> {
    validate_tags(&request.tags, request.ring_program_id.as_ref())?;
    // The config account is derived, not looked up, so filtering by ring works
    // even for a ring whose registration this index never saw.
    let ring_config = request
        .ring_program_id
        .map(|program| pda::ring_auth(&program.0).0);
    get_shielded_transactions(
        conn,
        RingsQuery {
            values: &request.tags,
            page: PageRequest {
                pagination_token: request.pagination_token,
                limit: request.limit.unwrap_or_default().value(),
                filters: request.filters,
                min_context_slot: request.min_context_slot,
            },
            match_by: MatchBy::Tags,
            ring_config,
        },
    )
    .await
}

pub async fn get_shielded_transactions_by_nullifiers(
    conn: &DatabaseConnection,
    request: GetRingsByNullifiersRequest,
) -> Result<GetShieldedTransactionsByNullifiersResponse, PhotonApiError> {
    validate_nullifiers(&request.nullifiers)?;
    get_shielded_transactions(
        conn,
        RingsQuery {
            values: &request.nullifiers,
            page: PageRequest {
                pagination_token: request.pagination_token,
                limit: request.limit.unwrap_or_default().value(),
                filters: request.filters,
                min_context_slot: request.min_context_slot,
            },
            match_by: MatchBy::Nullifiers,
            ring_config: None,
        },
    )
    .await
}

#[derive(Clone, Copy)]
enum MatchBy {
    Tags,
    Nullifiers,
}

struct RingsQuery<'a> {
    values: &'a [Hash],
    page: PageRequest,
    match_by: MatchBy,
    ring_config: Option<Pubkey>,
}

async fn get_shielded_transactions(
    conn: &DatabaseConnection,
    query: RingsQuery<'_>,
) -> Result<GetShieldedTransactionsByTagsResponse, PhotonApiError> {
    let tx = conn.begin().await?;
    crate::api::set_transaction_isolation_if_needed(&tx).await?;
    let context = extract_context(&tx).await?;
    require_context(context.slot, &query.page)?;
    let output_tree_id = newest_unpaused_tree_id(&tx).await?;
    ensure_resume_indexed(&tx, &query.page).await?;
    let mut rows = fetch_matching_rings_transactions(&tx, &query).await?;
    let pagination_token = truncate_transactions(&mut rows, query.page.limit, |row| {
        chain_position(row.slot, &row.signature)
    })?;
    let events = hydrate_shielded_transactions(&tx, rows).await?;
    let data = TransactionEvents::group(
        events.into_iter().map(|event| event.transaction).collect(),
        |event| (event.slot, event.tx_signature),
    );
    tx.commit().await?;
    Ok(GetShieldedTransactionsByTagsResponse {
        context,
        output_tree_id,
        data,
        pagination_token,
    })
}

pub(super) async fn hydrate_shielded_transactions(
    tx: &DatabaseTransaction,
    matched_txs: Vec<MatchedRingsTxRow>,
) -> Result<Vec<IndexedShieldedTransaction>, PhotonApiError> {
    let rings_tx_ids = matched_txs
        .iter()
        .map(|row| row.rings_tx_id)
        .collect::<Vec<_>>();

    let output_rows = fetch_rings_outputs(tx, &rings_tx_ids).await?;
    let message_rows = fetch_rings_messages(tx, &rings_tx_ids).await?;
    let nullifier_rows = fetch_rings_nullifiers(tx, &rings_tx_ids).await?;

    let mut outputs_by_tx: BTreeMap<i64, Vec<RingsOutputSlot>> = BTreeMap::new();
    for row in output_rows {
        outputs_by_tx
            .entry(row.rings_tx_id)
            .or_default()
            .push(rings_output_slot_from_parts(
                row.view_tag,
                row.utxo_hash,
                row.output_tree,
                row.tree_id,
                row.leaf_index,
                row.payload,
            )?);
    }

    let mut messages_by_tx: BTreeMap<i64, Vec<RingsMessage>> = BTreeMap::new();
    for row in message_rows {
        messages_by_tx
            .entry(row.rings_tx_id)
            .or_default()
            .push(RingsMessage {
                view_tag: hash_from_vec(row.view_tag)?,
                payload: Base64String(row.payload),
            });
    }

    let mut nullifiers_by_tx: BTreeMap<i64, Vec<Hash>> = BTreeMap::new();
    for row in nullifier_rows {
        nullifiers_by_tx
            .entry(row.rings_tx_id)
            .or_default()
            .push(hash_from_vec(row.nullifier)?);
    }

    matched_txs
        .into_iter()
        .map(|row| {
            Ok(IndexedShieldedTransaction {
                event_index: u16_from_i16(row.event_index, "event index")?,
                transaction: ShieldedTransaction {
                    slot: u64_from_i64(row.slot, "slot")?,
                    tx_signature: signature_from_bytes(&row.signature)?,
                    event_index: Some(u16_from_i16(row.event_index, "event index")?),
                    tx_viewing_pk: row.tx_viewing_pk.map(Base64String),
                    salt: row.salt.map(Base64String),
                    output_slots: outputs_by_tx.remove(&row.rings_tx_id).unwrap_or_default(),
                    messages: messages_by_tx.remove(&row.rings_tx_id).unwrap_or_default(),
                    nullifiers: nullifiers_by_tx
                        .remove(&row.rings_tx_id)
                        .unwrap_or_default(),
                    proofless: row.proofless,
                    ring_config: row
                        .ring_config
                        .map(SerializablePubkey::try_from)
                        .transpose()?,
                    ring_program_id: row
                        .ring_program_id
                        .map(SerializablePubkey::try_from)
                        .transpose()?,
                },
            })
        })
        .collect()
}

/// Maximum number of distinct view tags expanded into per-tag `LIMIT` branches
/// so Postgres can seek each tag's `(view_tag, slot, signature)` B-tree slice
/// and stop after one page instead of sorting every historical match across all
/// tags. Larger tag lists fall back to a single `IN (...)` predicate.
const PER_TAG_UNION_LIMIT: usize = 16;

fn ring_filter_sql(
    ring_config: Option<Pubkey>,
    backend: DatabaseBackend,
    params: &mut Vec<Value>,
) -> String {
    match ring_config {
        Some(config) => {
            let bound = bind_sql_value(params, backend, config.to_bytes().to_vec());
            format!("AND pt.ring_config = {bound}")
        }
        None => String::new(),
    }
}

fn build_tag_selection_cte(
    query: &RingsQuery<'_>,
    backend: DatabaseBackend,
    params: &mut Vec<Value>,
) -> Result<String, PhotonApiError> {
    let unique_tags = unique_tag_bytes(query.values);
    let mut branches = Vec::new();
    let ring_join = if query.ring_config.is_some() {
        "JOIN rings_transactions pt ON pt.rings_tx_id = po.rings_tx_id"
    } else {
        ""
    };

    if unique_tags.len() <= PER_TAG_UNION_LIMIT {
        for (idx, tag) in unique_tags.iter().enumerate() {
            let tag_bind = bind_sql_value(params, backend, tag.clone());
            let po_page_filter = page_sql_conditions("po", &query.page, backend, params)?;
            let ring_pred = ring_filter_sql(query.ring_config, backend, params);
            let limit = bind_u64_as_i64(params, backend, query.page.limit + 1)?;
            branches.push(format!(
                "SELECT slot, signature FROM (
                    SELECT DISTINCT po.slot, po.signature
                    FROM rings_outputs po {ring_join}
                    WHERE po.view_tag = {tag_bind} {po_page_filter} {ring_pred}
                    ORDER BY po.slot ASC, po.signature ASC
                    LIMIT {limit}
                ) AS o_{idx}"
            ));
        }
        for (idx, tag) in unique_tags.iter().enumerate() {
            let tag_bind = bind_sql_value(params, backend, tag.clone());
            let pm_slot_filter = slot_only_sql_conditions("pm", &query.page, backend, params)?;
            let pt_page_filter = page_sql_conditions("pt", &query.page, backend, params)?;
            let ring_pred = ring_filter_sql(query.ring_config, backend, params);
            let limit = bind_u64_as_i64(params, backend, query.page.limit + 1)?;
            branches.push(format!(
                "SELECT slot, signature FROM (
                    SELECT DISTINCT pt.slot, pt.signature
                    FROM rings_messages pm
                    JOIN rings_transactions pt ON pt.rings_tx_id = pm.rings_tx_id
                    WHERE pm.view_tag = {tag_bind} {pm_slot_filter} {pt_page_filter} {ring_pred}
                    ORDER BY pt.slot ASC, pt.signature ASC
                    LIMIT {limit}
                ) AS m_{idx}"
            ));
        }
    } else {
        let output_tags = tags_sql(query.values, backend, params);
        let po_page_filter = page_sql_conditions("po", &query.page, backend, params)?;
        let out_ring_pred = ring_filter_sql(query.ring_config, backend, params);
        let out_limit = bind_u64_as_i64(params, backend, query.page.limit + 1)?;
        branches.push(format!(
            "SELECT slot, signature FROM (
                SELECT DISTINCT po.slot, po.signature
                FROM rings_outputs po {ring_join}
                WHERE po.view_tag IN ({output_tags}) {po_page_filter} {out_ring_pred}
                ORDER BY po.slot ASC, po.signature ASC
                LIMIT {out_limit}
            ) AS o_all"
        ));

        let msg_tags = tags_sql(query.values, backend, params);
        let pm_slot_filter = slot_only_sql_conditions("pm", &query.page, backend, params)?;
        let pt_page_filter = page_sql_conditions("pt", &query.page, backend, params)?;
        let msg_ring_pred = ring_filter_sql(query.ring_config, backend, params);
        let msg_limit = bind_u64_as_i64(params, backend, query.page.limit + 1)?;
        branches.push(format!(
            "SELECT slot, signature FROM (
                SELECT DISTINCT pt.slot, pt.signature
                FROM rings_messages pm
                JOIN rings_transactions pt ON pt.rings_tx_id = pm.rings_tx_id
                WHERE pm.view_tag IN ({msg_tags}) {pm_slot_filter} {pt_page_filter} {msg_ring_pred}
                ORDER BY pt.slot ASC, pt.signature ASC
                LIMIT {msg_limit}
            ) AS m_all"
        ));
    }

    let outer_lookahead = bind_u64_as_i64(params, backend, query.page.limit + 1)?;
    let union_sql = branches.join(" UNION ");
    Ok(format!(
        "candidates AS ({union_sql}), selected AS (
            SELECT slot, signature FROM candidates
            ORDER BY slot ASC, signature ASC
            LIMIT {outer_lookahead}
        )"
    ))
}

async fn fetch_matching_rings_transactions(
    tx: &DatabaseTransaction,
    query: &RingsQuery<'_>,
) -> Result<Vec<MatchedRingsTxRow>, PhotonApiError> {
    let backend = tx.get_database_backend();
    let mut params = Vec::new();
    let selected_cte = match query.match_by {
        // Recipient tags are unknown until the deposit openings are decrypted.
        MatchBy::Tags if query.values.is_empty() && query.ring_config.is_some() => {
            let page_filter = page_sql_conditions("pt", &query.page, backend, &mut params)?;
            let selection_ring = ring_filter_sql(query.ring_config, backend, &mut params);
            let lookahead = bind_u64_as_i64(&mut params, backend, query.page.limit + 1)?;
            format!(
                "selected AS (
                    SELECT DISTINCT pt.slot, pt.signature
                    FROM rings_transactions pt
                    WHERE TRUE {page_filter} {selection_ring}
                    ORDER BY pt.slot ASC, pt.signature ASC
                    LIMIT {lookahead}
                )"
            )
        }
        // Push pagination bounds and LIMIT into each view-tag index slice so
        // every page does O(page_size) work instead of scanning full history.
        MatchBy::Tags => build_tag_selection_cte(query, backend, &mut params)?,
        // Nullifiers are unique on chain, so starting from the nullifier index
        // bounds the join to at most `query.values.len()` rows.
        MatchBy::Nullifiers => {
            let nullifier_filter = tags_sql(query.values, backend, &mut params);
            let pn_slot_filter =
                slot_only_sql_conditions("pn", &query.page, backend, &mut params)?;
            let page_filter = page_sql_conditions("pt", &query.page, backend, &mut params)?;
            let selection_ring = ring_filter_sql(query.ring_config, backend, &mut params);
            let lookahead = bind_u64_as_i64(&mut params, backend, query.page.limit + 1)?;
            format!(
                "matched AS (
                    SELECT pn.rings_tx_id
                    FROM rings_tx_nullifiers pn
                    WHERE pn.nullifier IN ({nullifier_filter}) {pn_slot_filter}
                ), selected AS (
                    SELECT DISTINCT pt.slot, pt.signature
                    FROM rings_transactions pt
                    JOIN matched m ON m.rings_tx_id = pt.rings_tx_id
                    WHERE TRUE {page_filter} {selection_ring}
                    ORDER BY pt.slot ASC, pt.signature ASC
                    LIMIT {lookahead}
                )"
            )
        }
    };
    let result_ring = ring_filter_sql(query.ring_config, backend, &mut params);
    let sql = format!(
        "WITH {selected_cte}
      SELECT pt.rings_tx_id, pt.slot, pt.signature, pt.event_index, pt.tx_viewing_pk,
        pt.salt, pt.proofless, pt.ring_config, rc.program_id AS ring_program_id
      FROM rings_transactions pt
      JOIN selected chosen ON chosen.slot = pt.slot AND chosen.signature = pt.signature
      LEFT JOIN ring_configs rc ON rc.ring_config = pt.ring_config
      WHERE TRUE {result_ring}
      ORDER BY pt.slot ASC, pt.signature ASC, pt.event_index ASC"
    );
    tx.query_all(Statement::from_sql_and_values(backend, sql, params))
        .await?
        .into_iter()
        .map(|row| MatchedRingsTxRow::from_query_result(&row, ""))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

async fn fetch_rings_outputs(
    tx: &DatabaseTransaction,
    rings_tx_ids: &[i64],
) -> Result<Vec<RingsOutputRow>, PhotonApiError> {
    if rings_tx_ids.is_empty() {
        return Ok(Vec::new());
    }

    let backend = tx.get_database_backend();
    let mut params = Vec::new();
    let ids = int_list_sql(rings_tx_ids, backend, &mut params);
    let sql = format!(
        "SELECT
            po.rings_tx_id AS rings_tx_id,
            po.output_index AS output_index,
            po.view_tag AS view_tag,
            po.output_tree AS output_tree,
            tm.tree_id AS tree_id,
            po.leaf_index AS leaf_index,
            po.utxo_hash AS utxo_hash,
            pop.payload AS payload
         FROM rings_outputs po
         JOIN rings_output_payloads pop ON pop.output_id = po.output_id
         LEFT JOIN tree_metadata tm ON tm.tree_pubkey = po.output_tree
         WHERE po.rings_tx_id IN ({ids})
         ORDER BY po.rings_tx_id ASC, po.output_index ASC"
    );

    let mut rows = tx
        .query_all(Statement::from_sql_and_values(backend, sql, params))
        .await?
        .into_iter()
        .map(|row| RingsOutputRow::from_query_result(&row, ""))
        .collect::<Result<Vec<_>, _>>()?;
    rows.sort_by_key(|row| (row.rings_tx_id, row.output_index));
    Ok(rows)
}

async fn fetch_rings_messages(
    tx: &DatabaseTransaction,
    rings_tx_ids: &[i64],
) -> Result<Vec<RingsMessageRow>, PhotonApiError> {
    if rings_tx_ids.is_empty() {
        return Ok(Vec::new());
    }

    let backend = tx.get_database_backend();
    let mut params = Vec::new();
    let ids = int_list_sql(rings_tx_ids, backend, &mut params);
    let sql = format!(
        "SELECT
            pm.rings_tx_id AS rings_tx_id,
            pm.message_index AS message_index,
            pm.view_tag AS view_tag,
            pm.payload AS payload
         FROM rings_messages pm
         WHERE pm.rings_tx_id IN ({ids})
         ORDER BY pm.rings_tx_id ASC, pm.message_index ASC"
    );

    let mut rows = tx
        .query_all(Statement::from_sql_and_values(backend, sql, params))
        .await?
        .into_iter()
        .map(|row| RingsMessageRow::from_query_result(&row, ""))
        .collect::<Result<Vec<_>, _>>()?;
    rows.sort_by_key(|row| (row.rings_tx_id, row.message_index));
    Ok(rows)
}

async fn fetch_rings_nullifiers(
    tx: &DatabaseTransaction,
    rings_tx_ids: &[i64],
) -> Result<Vec<RingsNullifierRow>, PhotonApiError> {
    if rings_tx_ids.is_empty() {
        return Ok(Vec::new());
    }

    let backend = tx.get_database_backend();
    let mut params = Vec::new();
    let ids = int_list_sql(rings_tx_ids, backend, &mut params);
    let sql = format!(
        "SELECT
            rings_tx_id AS rings_tx_id,
            input_index AS input_index,
            nullifier AS nullifier
         FROM rings_tx_nullifiers
         WHERE rings_tx_id IN ({ids})
         ORDER BY rings_tx_id ASC, input_index ASC"
    );

    let mut rows = tx
        .query_all(Statement::from_sql_and_values(backend, sql, params))
        .await?
        .into_iter()
        .map(|row| RingsNullifierRow::from_query_result(&row, ""))
        .collect::<Result<Vec<_>, _>>()?;
    rows.sort_by_key(|row| (row.rings_tx_id, row.input_index));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::method::rings::get_encrypted_utxos_by_tags;
    use crate::dao::generated::{
        blocks, ring_configs, rings_output_payloads, rings_outputs, rings_transactions,
        rings_tx_nullifiers, transactions,
    };
    use crate::migration::RingsMigrator;
    use crate::monitor::tree_metadata_sync::{upsert_tree_metadata, TreeAccountData};
    use sea_orm::{Database, EntityTrait, Set};
    use sea_orm_migration::MigratorTrait;
    use spr_indexer_api::{
        GetRingsByNullifiersRequest, GetRingsByTagsRequest, HistoryFilters, Limit, PaginationToken,
        Positioned, SlotFilter, PAGE_LIMIT,
    };

    const OUTPUT_TREE: [u8; 32] = [8; 32];
    const OUTPUT_TREE_ID: u16 = 3;

    fn hash(byte: u8) -> Hash {
        Hash::from([byte; 32])
    }

    async fn setup() -> DatabaseConnection {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        RingsMigrator::up(&db, None).await.unwrap();
        // `filter_by_known_trees` refuses to persist an output whose tree has
        // no metadata row, so a fixture without one is not a state the ingester
        // can produce.
        insert_output_tree_metadata(&db).await;
        blocks::Entity::insert(blocks::ActiveModel {
            slot: Set(7),
            parent_slot: Set(0),
            parent_blockhash: Set(vec![0; 32]),
            blockhash: Set(vec![1; 32]),
            block_height: Set(1),
            block_time: Set(1),
        })
        .exec(&db)
        .await
        .unwrap();
        transactions::Entity::insert(transactions::ActiveModel {
            signature: Set(vec![1; 64]),
            slot: Set(7),
            error: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_transactions::Entity::insert(rings_transactions::ActiveModel {
            rings_tx_id: Set(1),
            signature: Set(vec![1; 64]),
            event_index: Set(0),
            slot: Set(7),
            ring_config: Set(Some(vec![9; 32])),
            source_instruction_tag: Set(1),
            output_tree: Set(OUTPUT_TREE.to_vec()),
            first_output_leaf_index: Set(0),
            tx_viewing_pk: Set(None),
            salt: Set(None),
            proofless: Set(false),
        })
        .exec(&db)
        .await
        .unwrap();
        for (input_index, byte) in [3u8, 4].into_iter().enumerate() {
            rings_tx_nullifiers::Entity::insert(rings_tx_nullifiers::ActiveModel {
                nullifier_id: Default::default(),
                rings_tx_id: Set(1),
                slot: Set(7),
                input_index: Set(input_index as i16),
                nullifier_tree: Set(vec![7; 32]),
                input_queue_seq: Set(input_index as i64),
                nullifier: Set(vec![byte; 32]),
            })
            .exec(&db)
            .await
            .unwrap();
        }
        db
    }

    #[tokio::test]
    async fn nullifier_lookup_hydrates_each_matching_transaction_once() {
        let db = setup().await;
        let response = get_shielded_transactions_by_nullifiers(
            &db,
            GetRingsByNullifiersRequest {
                nullifiers: vec![hash(3), hash(4)],
                limit: Some(Limit::new(10).unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            response.data.iter().flat_map(|item| &item.events).count(),
            1
        );
        assert_eq!(
            response
                .data
                .iter()
                .flat_map(|item| &item.events)
                .next()
                .expect("transaction item")
                .nullifiers,
            vec![hash(3), hash(4)]
        );
    }

    async fn insert_output_tree_metadata(db: &DatabaseConnection) {
        let tree = Pubkey::new_from_array(OUTPUT_TREE);
        let data = TreeAccountData {
            tree_id: OUTPUT_TREE_ID,
            paused: false,
            queue_pubkey: tree,
            root_history_capacity: 1,
            input_queue_zkp_batch_size: 1,
            height: 1,
            sequence_number: 0,
            next_index: 0,
        };
        upsert_tree_metadata(db, tree, &data, 7).await.unwrap();
    }

    /// Inserts one ring transaction whose `ring_config` is a real derived PDA,
    /// with the registration that maps it back to a program.
    async fn setup_ring(register: bool) -> (DatabaseConnection, Pubkey) {
        let db = setup().await;
        let ring_program = Pubkey::new_unique();
        let (ring_config, _) = pda::ring_auth(&ring_program);

        transactions::Entity::insert(transactions::ActiveModel {
            signature: Set(vec![2; 64]),
            slot: Set(7),
            error: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_transactions::Entity::insert(rings_transactions::ActiveModel {
            rings_tx_id: Set(2),
            signature: Set(vec![2; 64]),
            event_index: Set(0),
            slot: Set(7),
            ring_config: Set(Some(ring_config.to_bytes().to_vec())),
            source_instruction_tag: Set(15),
            output_tree: Set(OUTPUT_TREE.to_vec()),
            first_output_leaf_index: Set(0),
            tx_viewing_pk: Set(None),
            salt: Set(None),
            proofless: Set(false),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_outputs::Entity::insert(rings_outputs::ActiveModel {
            output_id: Set(2),
            rings_tx_id: Set(2),
            slot: Set(7),
            output_index: Set(0),
            output_tree: Set(OUTPUT_TREE.to_vec()),
            leaf_index: Set(2),
            view_tag: Set(hash(6).to_vec()),
            utxo_hash: Set(vec![6; 32]),
            signature: Set(Some(vec![2; 64])),
            event_index: Set(Some(0)),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_output_payloads::Entity::insert(rings_output_payloads::ActiveModel {
            output_id: Set(2),
            payload: Set(vec![1, 2, 3]),
        })
        .exec(&db)
        .await
        .unwrap();
        if register {
            ring_configs::Entity::insert(ring_configs::ActiveModel {
                ring_config: Set(ring_config.to_bytes().to_vec()),
                program_id: Set(ring_program.to_bytes().to_vec()),
                authority: Set(vec![5; 32]),
                slot: Set(7),
            })
            .exec(&db)
            .await
            .unwrap();
        }
        (db, ring_program)
    }

    #[tokio::test]
    async fn freshness_is_independent_of_the_history_boundary() {
        let db = setup().await;
        let mut request = GetRingsByNullifiersRequest {
            nullifiers: vec![hash(3)],
            limit: Some(Limit::new(1).unwrap()),
            min_context_slot: Some(8),
            ..Default::default()
        };
        let error = get_shielded_transactions_by_nullifiers(&db, request.clone())
            .await
            .unwrap_err();
        let error: jsonrpsee::types::ErrorObjectOwned = error.into();
        assert_eq!(error.code(), -32016);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(error.data().unwrap().get()).unwrap()
                ["contextSlot"],
            7
        );
        request.min_context_slot = Some(7);
        let page = get_shielded_transactions_by_nullifiers(&db, request.clone())
            .await
            .unwrap();
        assert_eq!(page.data.len(), 1);
        assert_eq!(page.pagination_token, None);
        request.filters = HistoryFilters::after_slot(page.context.slot);
        let empty = get_shielded_transactions_by_nullifiers(&db, request.clone())
            .await
            .unwrap();
        assert!(empty.data.is_empty());
        assert_eq!(empty.pagination_token, None);
        // A snapshot short of the filtered range cannot say the range is empty.
        request.filters = HistoryFilters::after_slot(page.context.slot + 1);
        let error: jsonrpsee::types::ErrorObjectOwned =
            get_shielded_transactions_by_nullifiers(&db, request)
                .await
                .unwrap_err()
                .into();
        assert_eq!(error.code(), -32016);
        // A nullifier checkpoint also resumes an unrelated tag stream.
        let tags = get_shielded_transactions_by_tags(
            &db,
            GetRingsByTagsRequest {
                tags: vec![hash(6)],
                limit: Some(Limit::new(1).unwrap()),
                filters: HistoryFilters::after_slot(page.context.slot),
                min_context_slot: Some(7),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(tags.data.is_empty());
        assert_eq!(tags.pagination_token, None);
    }

    #[tokio::test]
    async fn output_pages_keep_a_transaction_whole_and_use_lookahead() {
        let (db, ring) = setup_ring(false).await;
        rings_outputs::Entity::insert(rings_outputs::ActiveModel {
            output_id: Set(3),
            rings_tx_id: Set(2),
            slot: Set(7),
            output_index: Set(1),
            output_tree: Set(OUTPUT_TREE.to_vec()),
            leaf_index: Set(3),
            view_tag: Set(hash(6).to_vec()),
            utxo_hash: Set(vec![7; 32]),
            signature: Set(Some(vec![2; 64])),
            event_index: Set(Some(0)),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_output_payloads::Entity::insert(rings_output_payloads::ActiveModel {
            output_id: Set(3),
            payload: Set(vec![4]),
        })
        .exec(&db)
        .await
        .unwrap();
        let config = pda::ring_auth(&ring).0;
        insert_history_output(&db, 4, Some(config), spr_event::tag::RING_DEPOSIT).await;
        let request = GetRingsByTagsRequest {
            tags: vec![hash(6), hash(24)],
            limit: Some(Limit::new(1).unwrap()),
            min_context_slot: Some(7),
            ..Default::default()
        };
        let first = get_encrypted_utxos_by_tags(&db, request.clone())
            .await
            .unwrap();
        assert_eq!(first.data.len(), 1);
        assert_eq!(first.data[0].outputs.len(), 2);
        assert_eq!(
            first.pagination_token,
            Some(first.data[0].position()),
            "a truncated page ends at its last transaction"
        );
        let second = get_encrypted_utxos_by_tags(
            &db,
            GetRingsByTagsRequest {
                pagination_token: first.pagination_token,
                ..request
            },
        )
        .await
        .unwrap();
        assert_eq!(second.data.len(), 1);
        assert_eq!(second.data[0].outputs.len(), 1);
        assert_eq!(second.pagination_token, None);
    }

    async fn tags_query(
        db: &DatabaseConnection,
        ring_program_id: Option<Pubkey>,
    ) -> Vec<ShieldedTransaction> {
        get_shielded_transactions_by_tags(
            db,
            GetRingsByTagsRequest {
                tags: vec![hash(6)],
                limit: Some(Limit::new(10).unwrap()),
                ring_program_id: ring_program_id.map(SerializablePubkey::from),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .data
        .iter()
        .flat_map(|item| &item.events)
        .cloned()
        .collect::<Vec<_>>()
    }

    #[tokio::test]
    async fn a_registered_ring_resolves_to_its_program() {
        let (db, ring_program) = setup_ring(true).await;

        let found = tags_query(&db, None).await;
        let [tx] = found.as_slice() else {
            panic!("expected one transaction, got {}", found.len());
        };

        assert_eq!(
            tx.ring_config,
            Some(SerializablePubkey::from(pda::ring_auth(&ring_program).0))
        );
        assert_eq!(
            tx.ring_program_id,
            Some(SerializablePubkey::from(ring_program))
        );
    }

    /// The two fields differ precisely here: the transaction still reports the
    /// ring it observed, and only the resolution is missing.
    #[tokio::test]
    async fn an_unregistered_ring_still_reports_its_config() {
        let (db, ring_program) = setup_ring(false).await;

        let found = tags_query(&db, None).await;
        let [tx] = found.as_slice() else {
            panic!("expected one transaction, got {}", found.len());
        };

        assert_eq!(
            tx.ring_config,
            Some(SerializablePubkey::from(pda::ring_auth(&ring_program).0))
        );
        assert_eq!(tx.ring_program_id, None);
    }

    /// Filtering derives the config account, so it does not consult the
    /// registry and works for an unregistered ring too.
    #[tokio::test]
    async fn filtering_by_ring_selects_only_that_ring() {
        for registered in [true, false] {
            let (db, ring_program) = setup_ring(registered).await;

            assert_eq!(tags_query(&db, Some(ring_program)).await.len(), 1);
            assert!(tags_query(&db, Some(Pubkey::new_unique())).await.is_empty());
        }
    }

    async fn insert_history_output(
        db: &DatabaseConnection,
        id: u8,
        ring: Option<Pubkey>,
        source_tag: u8,
    ) {
        transactions::Entity::insert(transactions::ActiveModel {
            signature: Set(vec![id; 64]),
            slot: Set(7),
            error: Set(None),
        })
        .exec(db)
        .await
        .unwrap();
        rings_transactions::Entity::insert(rings_transactions::ActiveModel {
            rings_tx_id: Set(i64::from(id)),
            signature: Set(vec![id; 64]),
            event_index: Set(0),
            slot: Set(7),
            ring_config: Set(ring.map(|program| pda::ring_auth(&program).0.to_bytes().to_vec())),
            source_instruction_tag: Set(i16::from(source_tag)),
            output_tree: Set(vec![8; 32]),
            first_output_leaf_index: Set(i64::from(id)),
            tx_viewing_pk: Set(None),
            salt: Set(None),
            proofless: Set(source_tag == spr_event::tag::RING_DEPOSIT),
        })
        .exec(db)
        .await
        .unwrap();
        rings_outputs::Entity::insert(rings_outputs::ActiveModel {
            output_id: Set(i64::from(id)),
            rings_tx_id: Set(i64::from(id)),
            slot: Set(7),
            output_index: Set(0),
            output_tree: Set(vec![8; 32]),
            leaf_index: Set(i64::from(id)),
            view_tag: Set(hash(id + 20).to_vec()),
            utxo_hash: Set(vec![id; 32]),
            signature: Set(Some(vec![id; 64])),
            event_index: Set(Some(0)),
        })
        .exec(db)
        .await
        .unwrap();
        rings_output_payloads::Entity::insert(rings_output_payloads::ActiveModel {
            output_id: Set(i64::from(id)),
            payload: Set(vec![id]),
        })
        .exec(db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ring_history_pages_include_unknown_tag_deposits_and_merges_only_in_that_ring() {
        use crate::api::method::rings::get_encrypted_utxos_by_tags::get_encrypted_utxos_by_tags;
        use spr_event::tag;

        let (db, ring) = setup_ring(false).await;
        insert_history_output(&db, 3, Some(ring), tag::RING_DEPOSIT).await;
        insert_history_output(&db, 4, Some(ring), tag::RING_MERGE_TRANSACT).await;
        insert_history_output(&db, 5, Some(Pubkey::new_unique()), tag::RING_DEPOSIT).await;
        insert_history_output(&db, 6, None, tag::DEPOSIT).await;
        let request = GetRingsByTagsRequest {
            tags: vec![],
            limit: Some(Limit::new(2).unwrap()),
            ring_program_id: Some(SerializablePubkey::from(ring)),
            ..Default::default()
        };

        // 1. Unknown recipient tags must not exclude ring deposits.
        let first = get_shielded_transactions_by_tags(&db, request.clone())
            .await
            .unwrap();
        assert_eq!(first.data.iter().flat_map(|item| &item.events).count(), 2);
        assert!(
            !first
                .data
                .iter()
                .flat_map(|item| &item.events)
                .next()
                .expect("transaction item")
                .proofless
        );
        assert!(
            first
                .data
                .iter()
                .flat_map(|item| &item.events)
                .nth(1)
                .expect("transaction item")
                .proofless
        );
        assert!(first.pagination_token.is_some());
        assert!(first
            .data
            .iter()
            .flat_map(|item| &item.events)
            .all(|tx| tx.ring_program_id.is_none()));

        // 2. Resumed pages must retain the ring filter.
        let second = get_shielded_transactions_by_tags(
            &db,
            GetRingsByTagsRequest {
                pagination_token: first.pagination_token,
                ..request.clone()
            },
        )
        .await
        .unwrap();
        assert_eq!(second.data.iter().flat_map(|item| &item.events).count(), 1);
        assert_eq!(
            second
                .data
                .iter()
                .flat_map(|item| &item.events)
                .next()
                .expect("transaction item")
                .output_slots[0]
                .payload
                .0,
            vec![4]
        );
        assert_eq!(second.pagination_token, None);
        let resumed = get_shielded_transactions_by_tags(
            &db,
            GetRingsByTagsRequest {
                filters: HistoryFilters::after_slot(second.context.slot),
                ..request.clone()
            },
        )
        .await
        .unwrap();
        assert!(resumed.data.is_empty());

        // 3. Output pages must retain the same ring filter.
        let outputs = get_encrypted_utxos_by_tags(&db, request.clone())
            .await
            .unwrap();
        assert_eq!(
            outputs.data.iter().flat_map(|item| &item.outputs).count(),
            2
        );
        assert!(outputs.pagination_token.is_some());
        let rest = get_encrypted_utxos_by_tags(
            &db,
            GetRingsByTagsRequest {
                pagination_token: outputs.pagination_token,
                ..request.clone()
            },
        )
        .await
        .unwrap();
        assert_eq!(rest.data.iter().flat_map(|item| &item.outputs).count(), 1);
        assert_eq!(
            rest.data
                .iter()
                .flat_map(|item| &item.outputs)
                .next()
                .expect("transaction item")
                .output_slot
                .payload
                .0,
            vec![4]
        );
        assert_eq!(rest.pagination_token, None);

        let unscoped = GetRingsByTagsRequest {
            ring_program_id: None,
            ..request
        };
        assert!(matches!(
            get_shielded_transactions_by_tags(&db, unscoped.clone()).await,
            Err(PhotonApiError::ValidationError(_))
        ));
        assert!(matches!(
            get_encrypted_utxos_by_tags(&db, unscoped).await,
            Err(PhotonApiError::ValidationError(_))
        ));
        assert_eq!(tags_query(&db, Some(ring)).await.len(), 1);
    }

    #[tokio::test]
    async fn nullifier_lookup_returns_no_unmatched_transactions() {
        let db = setup().await;
        let response = get_shielded_transactions_by_nullifiers(&db, nullifiers_request(5, 10))
            .await
            .unwrap();
        assert!(response.data.is_empty());
    }

    fn indexed_hash(index: u64) -> Hash {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&index.to_le_bytes());
        Hash::from(bytes)
    }

    /// The wallet sync sends this many tags or nullifiers in one call. The
    /// bound has to hold in the query, not only in the length check: each key
    /// is a bound parameter.
    #[tokio::test]
    async fn one_thousand_keys_is_one_query_and_one_more_is_rejected() {
        let db = setup().await;
        let mut nullifiers: Vec<Hash> = (1..=PAGE_LIMIT).map(indexed_hash).collect();
        nullifiers[0] = hash(3);
        let page = get_shielded_transactions_by_nullifiers(
            &db,
            GetRingsByNullifiersRequest {
                nullifiers,
                limit: Some(Limit::new(PAGE_LIMIT).unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            page.data.len(),
            1,
            "the seeded nullifier is in the full page"
        );

        let tags: Vec<Hash> = (1..=PAGE_LIMIT).map(indexed_hash).collect();
        let tag_request = GetRingsByTagsRequest {
            tags: tags.clone(),
            limit: Some(Limit::new(PAGE_LIMIT).unwrap()),
            ..Default::default()
        };
        assert!(get_shielded_transactions_by_tags(&db, tag_request.clone())
            .await
            .unwrap()
            .data
            .is_empty());
        assert!(get_encrypted_utxos_by_tags(&db, tag_request)
            .await
            .unwrap()
            .data
            .is_empty());

        let too_many: Vec<Hash> = (1..=PAGE_LIMIT + 1).map(indexed_hash).collect();
        assert!(matches!(
            get_shielded_transactions_by_nullifiers(
                &db,
                GetRingsByNullifiersRequest {
                    nullifiers: too_many.clone(),
                    ..Default::default()
                },
            )
            .await,
            Err(PhotonApiError::ValidationError(_))
        ));
        assert!(matches!(
            get_shielded_transactions_by_tags(
                &db,
                GetRingsByTagsRequest {
                    tags: too_many.clone(),
                    ..Default::default()
                },
            )
            .await,
            Err(PhotonApiError::ValidationError(_))
        ));
        assert!(matches!(
            get_encrypted_utxos_by_tags(
                &db,
                GetRingsByTagsRequest {
                    tags: too_many,
                    ..Default::default()
                },
            )
            .await,
            Err(PhotonApiError::ValidationError(_))
        ));
    }

    fn nullifiers_request(nullifier: u8, limit: u64) -> GetRingsByNullifiersRequest {
        GetRingsByNullifiersRequest {
            nullifiers: vec![hash(nullifier)],
            limit: Some(Limit::new(limit).unwrap()),
            ..Default::default()
        }
    }

    /// An unspent nullifier matches nothing. The page's context slot is how far
    /// the scan reached, so the next sync does not rescan the whole stream.
    #[tokio::test]
    async fn an_empty_page_resumes_from_its_context_slot() {
        let db = setup().await;
        let response = get_shielded_transactions_by_nullifiers(&db, nullifiers_request(5, 10))
            .await
            .unwrap();

        assert!(response.data.is_empty());
        assert_eq!(
            response.pagination_token, None,
            "no matching transactions remain"
        );

        let resumed = get_shielded_transactions_by_nullifiers(
            &db,
            GetRingsByNullifiersRequest {
                filters: HistoryFilters::after_slot(response.context.slot),
                ..nullifiers_request(5, 10)
            },
        )
        .await
        .unwrap();
        assert!(resumed.data.is_empty());
        assert_eq!(resumed.pagination_token, None);
        assert_eq!(resumed.context.slot, response.context.slot);
    }

    /// A token claims more results, true only when the scan ran out of room
    /// rather than out of rows.
    #[tokio::test]
    async fn an_exactly_full_last_page_has_no_token() {
        let db = setup().await;
        let response = get_shielded_transactions_by_nullifiers(
            &db,
            GetRingsByNullifiersRequest {
                nullifiers: vec![hash(3), hash(4)],
                ..nullifiers_request(3, 1)
            },
        )
        .await
        .unwrap();

        assert_eq!(
            response.data.iter().flat_map(|item| &item.events).count(),
            1
        );
        assert_eq!(
            response.pagination_token, None,
            "exactly reaching the limit does not imply more transactions"
        );
    }

    /// A block indexes atomically with its transactions, so resuming after the
    /// last context slot cannot skip a spend that lands later.
    #[tokio::test]
    async fn resuming_from_a_context_slot_still_finds_a_later_spend() {
        let db = setup().await;
        let first = get_shielded_transactions_by_nullifiers(&db, nullifiers_request(5, 10))
            .await
            .unwrap();
        assert_eq!(first.pagination_token, None);

        // A later transaction spends the nullifier the caller is watching.
        blocks::Entity::insert(blocks::ActiveModel {
            slot: Set(9),
            parent_slot: Set(7),
            parent_blockhash: Set(vec![1; 32]),
            blockhash: Set(vec![2; 32]),
            block_height: Set(2),
            block_time: Set(2),
        })
        .exec(&db)
        .await
        .unwrap();
        transactions::Entity::insert(transactions::ActiveModel {
            signature: Set(vec![2; 64]),
            slot: Set(9),
            error: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_transactions::Entity::insert(rings_transactions::ActiveModel {
            rings_tx_id: Set(2),
            signature: Set(vec![2; 64]),
            event_index: Set(0),
            slot: Set(9),
            ring_config: Set(None),
            source_instruction_tag: Set(1),
            output_tree: Set(vec![8; 32]),
            first_output_leaf_index: Set(0),
            tx_viewing_pk: Set(None),
            salt: Set(None),
            proofless: Set(false),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_tx_nullifiers::Entity::insert(rings_tx_nullifiers::ActiveModel {
            nullifier_id: Default::default(),
            rings_tx_id: Set(2),
            slot: Set(9),
            input_index: Set(0),
            nullifier_tree: Set(vec![7; 32]),
            // The setup already used seq 0 and 1 in this tree, and the pair
            // (tree, seq) is unique.
            input_queue_seq: Set(2),
            nullifier: Set(vec![5; 32]),
        })
        .exec(&db)
        .await
        .unwrap();

        let resumed = get_shielded_transactions_by_nullifiers(
            &db,
            GetRingsByNullifiersRequest {
                filters: HistoryFilters::after_slot(first.context.slot),
                ..nullifiers_request(5, 10)
            },
        )
        .await
        .unwrap();
        assert_eq!(
            resumed.data.iter().flat_map(|item| &item.events).count(),
            1,
            "the spend landed after that slot, so resuming there must still see it"
        );
    }

    /// The transaction order is shared by every stream, so a slot reached by
    /// the tag stream resumes the nullifier stream without a translation step.
    #[tokio::test]
    async fn a_context_slot_from_one_stream_resumes_another() {
        let db = setup().await;
        let tags = get_shielded_transactions_by_tags(
            &db,
            GetRingsByTagsRequest {
                tags: vec![hash(9)],
                limit: Some(Limit::new(10).unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(tags.pagination_token, None);

        let resumed = get_shielded_transactions_by_nullifiers(
            &db,
            GetRingsByNullifiersRequest {
                filters: HistoryFilters::after_slot(tags.context.slot),
                ..nullifiers_request(3, 10)
            },
        )
        .await
        .unwrap();
        assert!(
            resumed.data.is_empty(),
            "the spend sits at that slot, so a resume after it sees nothing new"
        );
    }

    /// Rows below the first indexed block were never ingested, so a silent
    /// resume from that gap would skip them forever. A token still needs the
    /// rest of its own slot, a `gt` filter only the slots after its bound.
    #[tokio::test]
    async fn a_resume_that_needs_unindexed_history_is_rejected() {
        let db = setup().await;
        let token = |slot| {
            Some(PaginationToken::new(
                slot,
                signature_from_bytes(&[1; 64]).unwrap().0,
            ))
        };
        // Indexing starts at slot 7.
        for request in [
            GetRingsByNullifiersRequest {
                pagination_token: token(0),
                ..nullifiers_request(5, 10)
            },
            GetRingsByNullifiersRequest {
                filters: HistoryFilters::after_slot(0),
                ..nullifiers_request(5, 10)
            },
            // Slot 6 may hold transactions after the token that were never indexed.
            GetRingsByNullifiersRequest {
                pagination_token: token(6),
                ..nullifiers_request(5, 10)
            },
        ] {
            assert!(matches!(
                get_shielded_transactions_by_nullifiers(&db, request).await,
                Err(PhotonApiError::ValidationError(message))
                    if message.contains("history")
            ));
        }
        for request in [
            GetRingsByNullifiersRequest {
                filters: HistoryFilters::after_slot(6),
                ..nullifiers_request(5, 10)
            },
            // The filter drops the rest of slot 6, so the token needs nothing below 7.
            GetRingsByNullifiersRequest {
                pagination_token: token(6),
                filters: HistoryFilters::after_slot(6),
                ..nullifiers_request(5, 10)
            },
            GetRingsByNullifiersRequest {
                pagination_token: token(7),
                ..nullifiers_request(5, 10)
            },
        ] {
            get_shielded_transactions_by_nullifiers(&db, request)
                .await
                .unwrap();
        }
    }

    /// Slot bounds select the transactions inside them.
    #[tokio::test]
    async fn slot_filters_select_only_the_bounded_range() {
        let db = setup().await;
        let request = |slot: SlotFilter| GetRingsByNullifiersRequest {
            filters: HistoryFilters { slot },
            ..nullifiers_request(3, 10)
        };
        for (slot, expected) in [
            (
                SlotFilter {
                    gte: Some(7),
                    lte: Some(7),
                    ..Default::default()
                },
                1,
            ),
            (
                SlotFilter {
                    lt: Some(7),
                    ..Default::default()
                },
                0,
            ),
            (
                SlotFilter {
                    gt: Some(6),
                    ..Default::default()
                },
                1,
            ),
        ] {
            let page = get_shielded_transactions_by_nullifiers(&db, request(slot))
                .await
                .unwrap();
            assert_eq!(page.data.len(), expected, "{slot:?}");
        }
    }

    /// A page never splits a transaction. The second event of the boundary
    /// signature belongs to the same transaction item.
    #[tokio::test]
    async fn a_truncated_page_completes_its_boundary_signature() {
        let db = setup().await;
        rings_transactions::Entity::insert(rings_transactions::ActiveModel {
            rings_tx_id: Set(2),
            signature: Set(vec![1; 64]),
            event_index: Set(1),
            slot: Set(7),
            ring_config: Set(None),
            source_instruction_tag: Set(1),
            output_tree: Set(vec![8; 32]),
            first_output_leaf_index: Set(0),
            tx_viewing_pk: Set(None),
            salt: Set(None),
            proofless: Set(false),
        })
        .exec(&db)
        .await
        .unwrap();
        rings_tx_nullifiers::Entity::insert(rings_tx_nullifiers::ActiveModel {
            nullifier_id: Default::default(),
            rings_tx_id: Set(2),
            slot: Set(7),
            input_index: Set(0),
            nullifier_tree: Set(vec![7; 32]),
            input_queue_seq: Set(2),
            nullifier: Set(vec![10; 32]),
        })
        .exec(&db)
        .await
        .unwrap();

        let response = get_shielded_transactions_by_nullifiers(&db, nullifiers_request(3, 1))
            .await
            .unwrap();
        assert_eq!(
            response.data.iter().flat_map(|item| &item.events).count(),
            2,
            "both events of the boundary signature come back"
        );
        assert_eq!(
            response.pagination_token, None,
            "the boundary signature was completed, so nothing was left behind"
        );
    }

    #[tokio::test]
    async fn multi_tag_pagination_merges_outputs_and_messages_in_order() {
        use crate::dao::generated::rings_messages;

        let db = setup().await;
        // Seed 4 transactions across slots 8..=11 matching 2 output tags and 1 message tag.
        for (id, slot) in [(2u8, 8i64), (3, 9), (4, 10), (5, 11)] {
            blocks::Entity::insert(blocks::ActiveModel {
                slot: Set(slot),
                parent_slot: Set(slot - 1),
                parent_blockhash: Set(vec![id - 1; 32]),
                blockhash: Set(vec![id; 32]),
                block_height: Set(slot),
                block_time: Set(slot),
            })
            .exec(&db)
            .await
            .unwrap();
            transactions::Entity::insert(transactions::ActiveModel {
                signature: Set(vec![id; 64]),
                slot: Set(slot),
                error: Set(None),
            })
            .exec(&db)
            .await
            .unwrap();
            rings_transactions::Entity::insert(rings_transactions::ActiveModel {
                rings_tx_id: Set(i64::from(id)),
                signature: Set(vec![id; 64]),
                event_index: Set(0),
                slot: Set(slot),
                ring_config: Set(None),
                source_instruction_tag: Set(1),
                output_tree: Set(OUTPUT_TREE.to_vec()),
                first_output_leaf_index: Set(i64::from(id)),
                tx_viewing_pk: Set(None),
                salt: Set(None),
                proofless: Set(false),
            })
            .exec(&db)
            .await
            .unwrap();
        }
        // Slot 8 -> tag 10 (output), Slot 9 -> tag 11 (message),
        // Slot 10 -> tag 11 (output), Slot 11 -> tag 10 (output).
        for (id, slot, tag) in [(2u8, 8i64, 10u8), (4, 10, 11), (5, 11, 10)] {
            rings_outputs::Entity::insert(rings_outputs::ActiveModel {
                output_id: Set(i64::from(id)),
                rings_tx_id: Set(i64::from(id)),
                slot: Set(slot),
                output_index: Set(0),
                output_tree: Set(OUTPUT_TREE.to_vec()),
                leaf_index: Set(i64::from(id)),
                view_tag: Set(hash(tag).to_vec()),
                utxo_hash: Set(vec![id; 32]),
                signature: Set(Some(vec![id; 64])),
                event_index: Set(Some(0)),
            })
            .exec(&db)
            .await
            .unwrap();
            rings_output_payloads::Entity::insert(rings_output_payloads::ActiveModel {
                output_id: Set(i64::from(id)),
                payload: Set(vec![id]),
            })
            .exec(&db)
            .await
            .unwrap();
        }
        rings_messages::Entity::insert(rings_messages::ActiveModel {
            message_id: Set(1),
            rings_tx_id: Set(3),
            slot: Set(9),
            message_index: Set(0),
            view_tag: Set(hash(11).to_vec()),
            payload: Set(vec![99]),
        })
        .exec(&db)
        .await
        .unwrap();

        let mut token = None;
        let mut seen_slots = Vec::new();
        loop {
            let page = get_shielded_transactions_by_tags(
                &db,
                GetRingsByTagsRequest {
                    tags: vec![hash(10), hash(11)],
                    pagination_token: token,
                    limit: Some(Limit::new(2).unwrap()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            seen_slots.extend(
                page.data
                    .iter()
                    .flat_map(|item| &item.events)
                    .map(|tx| tx.slot),
            );
            match page.pagination_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        assert_eq!(seen_slots, vec![8, 9, 10, 11]);
    }
}
