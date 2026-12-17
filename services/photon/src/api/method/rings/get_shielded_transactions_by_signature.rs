use super::common::bind_u64_as_i64;
use super::get_shielded_transactions_by_tags::{hydrate_shielded_transactions, MatchedRingsTxRow};
use crate::api::error::PhotonApiError;
use crate::common::bind_sql_value;
use crate::common::indexer_context::{extract as extract_context, newest_unpaused_tree_id};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, FromQueryResult, Statement,
    TransactionTrait,
};
use solana_signature::SIGNATURE_BYTES;
use spr_indexer_api::{
    GetShieldedTransactionsBySignatureRequest, GetShieldedTransactionsBySignatureResponse,
    PAGE_LIMIT,
};

pub async fn get_shielded_transactions_by_signature(
    conn: &DatabaseConnection,
    request: GetShieldedTransactionsBySignatureRequest,
) -> Result<GetShieldedTransactionsBySignatureResponse, PhotonApiError> {
    let tx = conn.begin().await?;
    crate::api::set_transaction_isolation_if_needed(&tx).await?;
    let context = extract_context(&tx).await?;
    let output_tree_id = newest_unpaused_tree_id(&tx).await?;

    let signature = request.tx_signature.0.into();
    let matched_txs = fetch_rings_transactions_by_signature(&tx, signature).await?;
    let transactions = hydrate_shielded_transactions(&tx, matched_txs).await?;
    tx.commit().await?;

    Ok(GetShieldedTransactionsBySignatureResponse {
        context,
        output_tree_id,
        transactions,
    })
}

async fn fetch_rings_transactions_by_signature(
    tx: &DatabaseTransaction,
    signature: [u8; SIGNATURE_BYTES],
) -> Result<Vec<MatchedRingsTxRow>, PhotonApiError> {
    let backend = tx.get_database_backend();
    let mut params = Vec::new();
    let signature = bind_sql_value(&mut params, backend, signature.to_vec());
    let limit = bind_u64_as_i64(&mut params, backend, PAGE_LIMIT)?;
    let sql = format!(
        "SELECT
            pt.rings_tx_id AS rings_tx_id,
            pt.slot AS slot,
            pt.signature AS signature,
            pt.event_index AS event_index,
            pt.tx_viewing_pk AS tx_viewing_pk,
            pt.salt AS salt,
            pt.proofless AS proofless,
            pt.ring_config AS ring_config,
            rc.program_id AS ring_program_id
         FROM rings_transactions pt
         LEFT JOIN ring_configs rc ON rc.ring_config = pt.ring_config
         WHERE pt.signature = {signature}
         ORDER BY pt.event_index ASC
         LIMIT {limit}"
    );

    tx.query_all(Statement::from_sql_and_values(backend, sql, params))
        .await?
        .into_iter()
        .map(|row| MatchedRingsTxRow::from_query_result(&row, ""))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::method::rings::{
        get_shielded_transactions_by_nullifiers, get_shielded_transactions_by_tags,
    };
    use crate::dao::generated::{
        blocks, ring_configs, rings_output_payloads, rings_outputs, rings_transactions,
        rings_tx_nullifiers, transactions,
    };
    use crate::migration::RingsMigrator;
    use crate::monitor::tree_metadata_sync::{upsert_tree_metadata, TreeAccountData};
    use sea_orm::{Database, EntityTrait, Set};
    use sea_orm_migration::MigratorTrait;
    use solana_pubkey::Pubkey;
    use solana_signature::Signature;
    use spr_indexer_api::{
        GetRingsByNullifiersRequest, GetRingsByTagsRequest, Hash, Limit, SerializablePubkey,
        SerializableSignature,
    };
    use spr_interface::pda;

    #[tokio::test]
    async fn signature_lookup_matches_history_ring_attribution() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        RingsMigrator::up(&db, None).await.unwrap();

        let output_tree = [8u8; 32];
        let tree_pk = Pubkey::new_from_array(output_tree);
        upsert_tree_metadata(
            &db,
            tree_pk,
            &TreeAccountData {
                tree_id: 3,
                paused: false,
                queue_pubkey: tree_pk,
                root_history_capacity: 100,
                input_queue_zkp_batch_size: 1,
                height: 32,
                sequence_number: 0,
                next_index: 0,
            },
            7,
        )
        .await
        .unwrap();

        blocks::Entity::insert(blocks::ActiveModel {
            slot: Set(7),
            parent_slot: Set(6),
            parent_blockhash: Set(vec![0; 32]),
            blockhash: Set(vec![1; 32]),
            block_height: Set(1),
            block_time: Set(70),
        })
        .exec(&db)
        .await
        .unwrap();

        let registered_program = Pubkey::new_unique();
        let (registered_config, _) = pda::ring_auth(&registered_program);
        let unregistered_program = Pubkey::new_unique();
        let (unregistered_config, _) = pda::ring_auth(&unregistered_program);

        ring_configs::Entity::insert(ring_configs::ActiveModel {
            ring_config: Set(registered_config.to_bytes().to_vec()),
            program_id: Set(registered_program.to_bytes().to_vec()),
            authority: Set(vec![5; 32]),
            slot: Set(7),
        })
        .exec(&db)
        .await
        .unwrap();

        struct RingCase {
            sig: [u8; 64],
            tag_byte: u8,
            ring_cfg: Option<Pubkey>,
            expected_prog: Option<Pubkey>,
        }
        let cases = [
            RingCase {
                sig: [1u8; 64],
                tag_byte: 11,
                ring_cfg: None,
                expected_prog: None,
            },
            RingCase {
                sig: [2u8; 64],
                tag_byte: 12,
                ring_cfg: Some(registered_config),
                expected_prog: Some(registered_program),
            },
            RingCase {
                sig: [3u8; 64],
                tag_byte: 13,
                ring_cfg: Some(unregistered_config),
                expected_prog: None,
            },
        ];

        for (idx, case) in cases.iter().enumerate() {
            let tx_id = (idx + 1) as i64;
            transactions::Entity::insert(transactions::ActiveModel {
                signature: Set(case.sig.to_vec()),
                slot: Set(7),
                error: Set(None),
            })
            .exec(&db)
            .await
            .unwrap();
            rings_transactions::Entity::insert(rings_transactions::ActiveModel {
                rings_tx_id: Set(tx_id),
                signature: Set(case.sig.to_vec()),
                event_index: Set(0),
                slot: Set(7),
                ring_config: Set(case.ring_cfg.map(|pk| pk.to_bytes().to_vec())),
                source_instruction_tag: Set(19),
                output_tree: Set(output_tree.to_vec()),
                first_output_leaf_index: Set(tx_id),
                tx_viewing_pk: Set(None),
                salt: Set(None),
                proofless: Set(false),
            })
            .exec(&db)
            .await
            .unwrap();
            rings_outputs::Entity::insert(rings_outputs::ActiveModel {
                output_id: Set(tx_id),
                rings_tx_id: Set(tx_id),
                slot: Set(7),
                output_index: Set(0),
                output_tree: Set(output_tree.to_vec()),
                leaf_index: Set(tx_id),
                view_tag: Set(vec![case.tag_byte; 32]),
                utxo_hash: Set(vec![case.tag_byte; 32]),
                signature: Set(Some(case.sig.to_vec())),
                event_index: Set(Some(0)),
            })
            .exec(&db)
            .await
            .unwrap();
            rings_output_payloads::Entity::insert(rings_output_payloads::ActiveModel {
                output_id: Set(tx_id),
                payload: Set(vec![case.tag_byte]),
            })
            .exec(&db)
            .await
            .unwrap();
            rings_tx_nullifiers::Entity::insert(rings_tx_nullifiers::ActiveModel {
                nullifier_id: Default::default(),
                rings_tx_id: Set(tx_id),
                slot: Set(7),
                input_index: Set(0),
                nullifier_tree: Set(output_tree.to_vec()),
                input_queue_seq: Set(idx as i64),
                nullifier: Set(vec![case.tag_byte + 100; 32]),
            })
            .exec(&db)
            .await
            .unwrap();
        }

        for case in cases {
            let by_sig = get_shielded_transactions_by_signature(
                &db,
                GetShieldedTransactionsBySignatureRequest {
                    tx_signature: SerializableSignature(Signature::from(case.sig)),
                },
            )
            .await
            .unwrap();
            let by_tags = get_shielded_transactions_by_tags(
                &db,
                GetRingsByTagsRequest {
                    tags: vec![Hash::from([case.tag_byte; 32])],
                    limit: Some(Limit::new(10).unwrap()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let by_nulls = get_shielded_transactions_by_nullifiers(
                &db,
                GetRingsByNullifiersRequest {
                    nullifiers: vec![Hash::from([case.tag_byte + 100; 32])],
                    limit: Some(Limit::new(10).unwrap()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

            assert_eq!(by_sig.transactions.len(), 1);
            let sig_ev = &by_sig.transactions[0].transaction;
            let tag_ev = &by_tags.data[0].events[0];
            let null_ev = &by_nulls.data[0].events[0];

            assert_eq!(
                sig_ev.ring_config,
                case.ring_cfg.map(SerializablePubkey::from)
            );
            assert_eq!(
                sig_ev.ring_program_id,
                case.expected_prog.map(SerializablePubkey::from)
            );
            assert_eq!(sig_ev, tag_ev);
            assert_eq!(sig_ev, null_ev);
        }
    }
}
