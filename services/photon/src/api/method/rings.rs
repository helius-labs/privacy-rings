mod common;
mod get_encrypted_utxos_by_tags;
mod get_merkle_proofs;
mod get_non_inclusion_proofs;
mod get_nullifier_queue_elements;
mod get_shielded_transactions_by_signature;
mod get_shielded_transactions_by_tags;
mod get_user_records;

pub use get_encrypted_utxos_by_tags::get_encrypted_utxos_by_tags;
pub use get_merkle_proofs::get_merkle_proofs;
pub use get_non_inclusion_proofs::get_non_inclusion_proofs;
pub use get_nullifier_queue_elements::get_nullifier_queue_elements;
pub use get_shielded_transactions_by_signature::get_shielded_transactions_by_signature;
pub use get_shielded_transactions_by_tags::get_shielded_transactions_by_nullifiers;
pub use get_shielded_transactions_by_tags::get_shielded_transactions_by_tags;
pub use get_user_records::get_user_records;

#[cfg(test)]
mod tests {
    use super::common::{validate_proof_leaves, MAX_PROOF_LEAVES};
    use crate::api::error::PhotonApiError;
    use crate::common::bn254::BN254_FIELD_SIZE_MINUS_ONE_BYTES;
    use crate::common::rings_tree::RingsTreeKind;
    use serde_json::Value;
    use spr_indexer_api::{
        Base64String, Context, EncryptedUtxoMatch, GetEncryptedUtxosByTagsResponse,
        GetMerkleProofsRequest, Hash, MerkleContext, NonInclusionProof, PaginationToken,
        RingsMessage, RingsOutputContext, RingsOutputSlot, SerializablePubkey,
        SerializableSignature, ShieldedTransaction,
    };

    fn hash(value: u8) -> Hash {
        Hash::from([value; 32])
    }

    fn pubkey(value: u8) -> SerializablePubkey {
        SerializablePubkey::from([value; 32])
    }

    #[test]
    fn one_position_serves_every_rings_stream() {
        let position = PaginationToken::new(42, SerializableSignature::default().0);
        let json = serde_json::to_value(position).unwrap();
        assert_eq!(json, position.to_string());
        let round_tripped: PaginationToken = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped, position);
    }

    #[test]
    fn validate_proof_leaves_rejects_out_of_field_values() {
        assert!(validate_proof_leaves(&[Hash::from(BN254_FIELD_SIZE_MINUS_ONE_BYTES)]).is_ok());

        let out_of_field = [u8::MAX; 32];
        let error = validate_proof_leaves(&[Hash::from(out_of_field)])
            .expect_err("out-of-field leaf should be rejected");

        assert!(matches!(
            error,
            PhotonApiError::ValidationError(message)
                if message.contains("outside the BN254 scalar field")
        ));
    }

    #[test]
    fn validate_proof_leaves_caps_one_proof() {
        let leaf = Hash::from(BN254_FIELD_SIZE_MINUS_ONE_BYTES);
        assert!(validate_proof_leaves(&vec![leaf.clone(); MAX_PROOF_LEAVES]).is_ok());

        let error = validate_proof_leaves(&vec![leaf; MAX_PROOF_LEAVES + 1])
            .expect_err("more leaves than one proof takes should be rejected");

        assert!(matches!(
            error,
            PhotonApiError::ValidationError(message) if message.contains("Too many leaves")
        ));
    }

    #[test]
    fn serializes_tag_api_fields_like_rings_spec() {
        let value = serde_json::to_value(EncryptedUtxoMatch {
            slot: 1,
            tx_signature: SerializableSignature::default(),
            output_slot: RingsOutputSlot {
                view_tag: hash(1),
                output_context: RingsOutputContext {
                    hash: hash(2),
                    tree: pubkey(3),
                    tree_id: 7,
                    leaf_index: 2,
                },
                payload: Base64String(vec![4, 5, 6]),
            },
            tx_viewing_pk: Some(Base64String(vec![1, 2, 3])),
            salt: Some(Base64String(vec![4; 16])),
        })
        .unwrap();

        assert!(value.get("txSignature").is_some());
        assert!(value.get("outputSlot").is_some());
        assert!(value.get("txViewingPk").is_some());
        assert!(value.get("salt").is_some());
        assert!(value.get("tx_signature").is_none());
        assert!(value.get("output_slot").is_none());
        assert!(value.get("tx_viewing_pk").is_none());
        let output_slot = &value["outputSlot"];
        assert!(output_slot.get("viewTag").is_some());
        assert!(output_slot.get("outputContext").is_some());
        assert!(output_slot.get("payload").is_some());
        assert!(output_slot.get("proofless").is_none());
        let output_context = &output_slot["outputContext"];
        assert!(output_context.get("hash").is_some());
        assert!(output_context.get("tree").is_some());
        assert_eq!(output_context["treeId"], 7);
        assert!(output_context.get("tree_id").is_none());
        assert!(output_context.get("leafIndex").is_some());
        assert!(output_context.get("leaf_index").is_none());

        let value = serde_json::to_value(ShieldedTransaction {
            slot: 1,
            tx_signature: SerializableSignature::default(),
            event_index: Some(0),
            tx_viewing_pk: None,
            salt: None,
            output_slots: vec![RingsOutputSlot {
                view_tag: hash(4),
                output_context: RingsOutputContext {
                    hash: hash(5),
                    tree: pubkey(6),
                    tree_id: 9,
                    leaf_index: 3,
                },
                payload: Base64String(vec![7, 8, 9]),
            }],
            messages: vec![RingsMessage {
                view_tag: hash(8),
                payload: Base64String(vec![10, 11, 12]),
            }],
            nullifiers: vec![hash(7)],
            proofless: true,
            ring_config: Some(pubkey(11)),
            ring_program_id: Some(pubkey(12)),
        })
        .unwrap();

        assert!(value.get("txSignature").is_some());
        assert!(value.get("txViewingPk").is_some());
        assert!(value.get("outputSlots").is_some());
        assert!(value.get("messages").is_some());
        assert!(value.get("ringConfig").is_some());
        assert!(value.get("ringProgramId").is_some());
        assert!(value.get("tx_signature").is_none());
        assert!(value.get("output_slots").is_none());
        assert!(value.get("ring_config").is_none());
        assert!(value.get("ring_program_id").is_none());

        let message = &value["messages"][0];
        assert!(message.get("viewTag").is_some());
        assert!(message.get("payload").is_some());

        let slot = &value["outputSlots"][0];
        assert!(slot.get("viewTag").is_some());
        assert!(slot.get("outputContext").is_some());
        assert!(slot.get("output_context").is_none());
    }

    #[test]
    fn serializes_proof_api_fields_like_rings_spec() {
        let request = serde_json::to_value(GetMerkleProofsRequest {
            tree_account: pubkey(8),
            leaves: vec![hash(9)],
        })
        .unwrap();
        assert!(request.get("treeAccount").is_some());
        assert!(request.get("tree_account").is_none());

        let proof = serde_json::to_value(NonInclusionProof {
            leaf: hash(10),
            merkle_context: MerkleContext {
                tree_type: u16::from(RingsTreeKind::Nullifier),
                tree: pubkey(11),
            },
            path: vec![hash(12)],
            low_element: hash(13),
            low_element_index: 2,
            high_element: hash(14),
            high_element_index: 3,
            root: hash(15),
            root_seq: 4,
            root_index: 5,
        })
        .unwrap();

        assert!(proof.get("merkleContext").is_some());
        assert!(proof.get("lowElement").is_some());
        assert!(proof.get("lowElementIndex").is_some());
        assert!(proof.get("highElement").is_some());
        assert!(proof.get("highElementIndex").is_some());
        assert!(proof.get("rootSeq").is_some());
        assert!(proof.get("rootIndex").is_some());
        assert!(proof.get("merkle_context").is_none());
    }

    #[test]
    fn serializes_response_positions_like_rings_spec() {
        let value = serde_json::to_value(GetEncryptedUtxosByTagsResponse {
            context: Context {
                block_time: 10,
                slot: 1,
            },
            output_tree_id: Some(4),
            data: Vec::new(),
            pagination_token: Some(PaginationToken::new(1, SerializableSignature::default().0)),
        })
        .unwrap();

        assert!(matches!(value, Value::Object(_)));
        assert!(value["paginationToken"].is_string());
        assert!(value.get("hasMore").is_none());
        assert!(value.get("cursor").is_none());
        assert_eq!(value["outputTreeId"], 4);
        assert!(value.get("output_tree_id").is_none());
    }

    mod snapshot_isolation_interleaving {
        use super::super::*;
        use crate::api::error::PhotonApiError;
        use crate::api::root_index_cache::RootIndexCache;
        use crate::api::test_hooks;
        use crate::common::rings_tree::RingsTreeKind;
        use crate::dao::generated::{
            blocks, rings_output_payloads, rings_outputs, rings_transactions, rings_tx_nullifiers,
            state_trees, transactions,
        };
        use crate::ingester::persist::{persist_leaf_nodes, LeafNode};
        use crate::migration::RingsMigrator;
        use crate::monitor::tree_metadata_sync::{upsert_tree_metadata, TreeAccountData};
        use crate::rpc::RpcClient;
        use sea_orm::{
            ColumnTrait, ConnectionTrait, Database, DatabaseConnection, EntityTrait, QueryFilter,
            Set, Statement, TransactionTrait,
        };
        use sea_orm_migration::MigratorTrait;
        use solana_pubkey::Pubkey;
        use solana_signature::Signature;
        use spr_indexer_api::{
            GetMerkleProofsRequest, GetNonInclusionProofsRequest, GetNullifierQueueElementsRequest,
            GetShieldedTransactionsBySignatureRequest, Hash, Limit, SerializablePubkey,
            SerializableSignature,
        };
        use std::sync::atomic::{AtomicU64, Ordering};

        static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

        struct TempWalDb {
            path: std::path::PathBuf,
            reader: DatabaseConnection,
            writer: DatabaseConnection,
        }

        impl Drop for TempWalDb {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
                let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
                let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
            }
        }

        async fn open_wal_db(tag: &str) -> TempWalDb {
            let n = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("photon_d2_{tag}_{}_{n}.sqlite", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let url = format!("sqlite://{}?mode=rwc", path.display());
            let writer = Database::connect(&url).await.unwrap();
            let reader = Database::connect(&url).await.unwrap();
            for conn in [&writer, &reader] {
                conn.execute(Statement::from_string(
                    conn.get_database_backend(),
                    "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;"
                        .to_string(),
                ))
                .await
                .unwrap();
            }
            RingsMigrator::up(&writer, None).await.unwrap();
            TempWalDb {
                path,
                reader,
                writer,
            }
        }

        async fn register_tree(db: &DatabaseConnection, tree: Pubkey, tree_id: u16, slot: u64) {
            upsert_tree_metadata(
                db,
                tree,
                &TreeAccountData {
                    tree_id,
                    paused: false,
                    queue_pubkey: tree,
                    root_history_capacity: RingsTreeKind::Nullifier.root_history_capacity(),
                    input_queue_zkp_batch_size: 2,
                    height: 32,
                    sequence_number: 0,
                    next_index: 0,
                },
                slot,
            )
            .await
            .unwrap();
        }

        struct BlockFixture {
            slot: i64,
            tx_id: i64,
            sig: [u8; 64],
            tree: [u8; 32],
            leaf_index: u64,
            utxo_hash: [u8; 32],
            nullifier: Option<(i64, [u8; 32])>,
        }

        impl BlockFixture {
            async fn commit(&self, db: &DatabaseConnection) -> [u8; 32] {
                let tx = db.begin().await.unwrap();
                blocks::Entity::insert(blocks::ActiveModel {
                    slot: Set(self.slot),
                    parent_slot: Set(self.slot - 1),
                    parent_blockhash: Set(vec![0; 32]),
                    blockhash: Set(vec![self.slot as u8; 32]),
                    block_height: Set(self.slot),
                    block_time: Set(self.slot * 10),
                })
                .exec(&tx)
                .await
                .unwrap();
                transactions::Entity::insert(transactions::ActiveModel {
                    signature: Set(self.sig.to_vec()),
                    slot: Set(self.slot),
                    error: Set(None),
                })
                .exec(&tx)
                .await
                .unwrap();
                rings_transactions::Entity::insert(rings_transactions::ActiveModel {
                    rings_tx_id: Set(self.tx_id),
                    signature: Set(self.sig.to_vec()),
                    event_index: Set(0),
                    slot: Set(self.slot),
                    ring_config: Set(None),
                    source_instruction_tag: Set(16),
                    output_tree: Set(self.tree.to_vec()),
                    first_output_leaf_index: Set(self.leaf_index as i64),
                    tx_viewing_pk: Set(None),
                    salt: Set(None),
                    proofless: Set(false),
                })
                .exec(&tx)
                .await
                .unwrap();
                rings_outputs::Entity::insert(rings_outputs::ActiveModel {
                    output_id: Set(self.tx_id),
                    rings_tx_id: Set(self.tx_id),
                    slot: Set(self.slot),
                    output_index: Set(0),
                    output_tree: Set(self.tree.to_vec()),
                    leaf_index: Set(self.leaf_index as i64),
                    view_tag: Set(vec![1; 32]),
                    utxo_hash: Set(self.utxo_hash.to_vec()),
                    signature: Set(Some(self.sig.to_vec())),
                    event_index: Set(Some(0)),
                })
                .exec(&tx)
                .await
                .unwrap();
                rings_output_payloads::Entity::insert(rings_output_payloads::ActiveModel {
                    output_id: Set(self.tx_id),
                    payload: Set(vec![self.slot as u8]),
                })
                .exec(&tx)
                .await
                .unwrap();
                if let Some((seq, nf)) = self.nullifier {
                    rings_tx_nullifiers::Entity::insert(rings_tx_nullifiers::ActiveModel {
                        nullifier_id: Default::default(),
                        rings_tx_id: Set(self.tx_id),
                        slot: Set(self.slot),
                        input_index: Set(0),
                        nullifier_tree: Set(self.tree.to_vec()),
                        input_queue_seq: Set(seq),
                        nullifier: Set(nf.to_vec()),
                    })
                    .exec(&tx)
                    .await
                    .unwrap();
                }
                persist_leaf_nodes(
                    &tx,
                    vec![LeafNode {
                        tree: self.tree.to_vec(),
                        tree_kind: RingsTreeKind::State,
                        leaf_index: self.leaf_index,
                        hash: Hash::from(self.utxo_hash),
                        seq: Some(self.slot as u64),
                    }],
                    RingsTreeKind::State.tree_height() + 1,
                )
                .await
                .unwrap();
                let root_row = state_trees::Entity::find()
                    .filter(state_trees::Column::Tree.eq(self.tree.to_vec()))
                    .filter(
                        state_trees::Column::TreeKind
                            .eq(i16::try_from(u16::from(RingsTreeKind::State)).unwrap()),
                    )
                    .filter(
                        state_trees::Column::Level.eq(RingsTreeKind::State.tree_height() as i64),
                    )
                    .filter(state_trees::Column::NodeIdx.eq(1i64))
                    .one(&tx)
                    .await
                    .unwrap()
                    .unwrap();
                let root: [u8; 32] = root_row.hash.try_into().unwrap();
                tx.commit().await.unwrap();
                root
            }
        }

        fn bn254_hash(tag: u8) -> [u8; 32] {
            let mut b = [0u8; 32];
            b[31] = tag;
            b
        }

        #[tokio::test]
        async fn signature_lookup_reads_context_and_rows_from_same_snapshot() {
            let db = open_wal_db("sig").await;
            let tree1 = Pubkey::new_from_array([0x31; 32]);
            let tree2 = Pubkey::new_from_array([0x32; 32]);
            register_tree(&db.writer, tree1, 1, 7).await;
            BlockFixture {
                slot: 7,
                tx_id: 1,
                sig: [1; 64],
                tree: tree1.to_bytes(),
                leaf_index: 0,
                utxo_hash: bn254_hash(1),
                nullifier: None,
            }
            .commit(&db.writer)
            .await;

            // Interleaving A: writer commits slot 10 + tree 2 right after conn.begin().
            // Pre-fix read context=7, output_tree_id=1 outside tx while seeing slot-10 tx.
            let writer_a = db.writer.clone();
            let resp = test_hooks::with_after_begin(
                move || async move {
                    register_tree(&writer_a, tree2, 2, 10).await;
                    BlockFixture {
                        slot: 10,
                        tx_id: 2,
                        sig: [2; 64],
                        tree: tree1.to_bytes(),
                        leaf_index: 1,
                        utxo_hash: bn254_hash(2),
                        nullifier: None,
                    }
                    .commit(&writer_a)
                    .await;
                },
                get_shielded_transactions_by_signature(
                    &db.reader,
                    GetShieldedTransactionsBySignatureRequest {
                        tx_signature: SerializableSignature(Signature::from([2; 64])),
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert_eq!(resp.output_tree_id, Some(2));
            assert_eq!(resp.transactions.len(), 1);
            assert_eq!(resp.transactions[0].transaction.slot, 10);

            // Interleaving B: writer commits slot 11 after extract_context(&tx).
            // The pinned WAL snapshot at slot 10 must not expose slot 11.
            let writer_b = db.writer.clone();
            let resp = test_hooks::with_after_context(
                move || async move {
                    BlockFixture {
                        slot: 11,
                        tx_id: 3,
                        sig: [3; 64],
                        tree: tree1.to_bytes(),
                        leaf_index: 2,
                        utxo_hash: bn254_hash(3),
                        nullifier: None,
                    }
                    .commit(&writer_b)
                    .await;
                },
                get_shielded_transactions_by_signature(
                    &db.reader,
                    GetShieldedTransactionsBySignatureRequest {
                        tx_signature: SerializableSignature(Signature::from([3; 64])),
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert!(resp.transactions.is_empty());
        }

        #[tokio::test]
        async fn merkle_proofs_read_context_and_tree_from_same_snapshot() {
            let tree = Pubkey::new_from_array([0x41; 32]);
            let rpc = RpcClient::new("http://127.0.0.1:1".to_string());

            let (root7, root10) = {
                let scratch = open_wal_db("merkle_precompute").await;
                register_tree(&scratch.writer, tree, 1, 7).await;
                let r7 = BlockFixture {
                    slot: 7,
                    tx_id: 1,
                    sig: [1; 64],
                    tree: tree.to_bytes(),
                    leaf_index: 0,
                    utxo_hash: bn254_hash(11),
                    nullifier: None,
                }
                .commit(&scratch.writer)
                .await;
                let r10 = BlockFixture {
                    slot: 10,
                    tx_id: 2,
                    sig: [2; 64],
                    tree: tree.to_bytes(),
                    leaf_index: 1,
                    utxo_hash: bn254_hash(12),
                    nullifier: None,
                }
                .commit(&scratch.writer)
                .await;
                (r7, r10)
            };

            let db = open_wal_db("merkle_live").await;
            register_tree(&db.writer, tree, 1, 7).await;
            let actual_root7 = BlockFixture {
                slot: 7,
                tx_id: 1,
                sig: [1; 64],
                tree: tree.to_bytes(),
                leaf_index: 0,
                utxo_hash: bn254_hash(11),
                nullifier: None,
            }
            .commit(&db.writer)
            .await;
            assert_eq!(actual_root7, root7);
            let cache = RootIndexCache::with_roots(tree, vec![(1, root7), (2, root10)]);

            let writer_a = db.writer.clone();
            let resp = test_hooks::with_after_begin(
                move || async move {
                    let actual_root10 = BlockFixture {
                        slot: 10,
                        tx_id: 2,
                        sig: [2; 64],
                        tree: tree.to_bytes(),
                        leaf_index: 1,
                        utxo_hash: bn254_hash(12),
                        nullifier: None,
                    }
                    .commit(&writer_a)
                    .await;
                    assert_eq!(actual_root10, root10);
                },
                get_merkle_proofs(
                    &db.reader,
                    &rpc,
                    &cache,
                    GetMerkleProofsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        leaves: vec![Hash::from(bn254_hash(12))],
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert_eq!(resp.proofs[0].root_seq, 10);
            assert_eq!(resp.proofs[0].root_index, 2);

            let writer_b = db.writer.clone();
            let resp = test_hooks::with_after_context(
                move || async move {
                    BlockFixture {
                        slot: 11,
                        tx_id: 3,
                        sig: [3; 64],
                        tree: tree.to_bytes(),
                        leaf_index: 2,
                        utxo_hash: bn254_hash(13),
                        nullifier: None,
                    }
                    .commit(&writer_b)
                    .await;
                },
                get_merkle_proofs(
                    &db.reader,
                    &rpc,
                    &cache,
                    GetMerkleProofsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        leaves: vec![Hash::from(bn254_hash(11))],
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert_eq!(resp.proofs[0].root_seq, 10);
            assert_eq!(resp.proofs[0].root.0, root10);
        }

        #[tokio::test]
        async fn non_inclusion_proofs_read_context_and_nullifiers_from_same_snapshot() {
            let db = open_wal_db("noninc").await;
            let tree = Pubkey::new_from_array([0x51; 32]);
            register_tree(&db.writer, tree, 1, 7).await;
            BlockFixture {
                slot: 7,
                tx_id: 1,
                sig: [1; 64],
                tree: tree.to_bytes(),
                leaf_index: 0,
                utxo_hash: bn254_hash(21),
                nullifier: Some((0, bn254_hash(31))),
            }
            .commit(&db.writer)
            .await;

            let writer_a = db.writer.clone();
            let resp = test_hooks::with_after_begin(
                move || async move {
                    BlockFixture {
                        slot: 10,
                        tx_id: 2,
                        sig: [2; 64],
                        tree: tree.to_bytes(),
                        leaf_index: 1,
                        utxo_hash: bn254_hash(22),
                        nullifier: Some((1, bn254_hash(32))),
                    }
                    .commit(&writer_a)
                    .await;
                },
                get_non_inclusion_proofs(
                    &db.reader,
                    GetNonInclusionProofsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        leaves: vec![Hash::from(bn254_hash(99))],
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);

            let writer_b = db.writer.clone();
            let resp = test_hooks::with_after_context(
                move || async move {
                    BlockFixture {
                        slot: 11,
                        tx_id: 3,
                        sig: [3; 64],
                        tree: tree.to_bytes(),
                        leaf_index: 2,
                        utxo_hash: bn254_hash(23),
                        nullifier: Some((2, bn254_hash(33))),
                    }
                    .commit(&writer_b)
                    .await;
                },
                get_non_inclusion_proofs(
                    &db.reader,
                    GetNonInclusionProofsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        leaves: vec![Hash::from(bn254_hash(33))],
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert_eq!(resp.proofs.len(), 1);

            let err = get_non_inclusion_proofs(
                &db.reader,
                GetNonInclusionProofsRequest {
                    tree_account: SerializablePubkey::from(tree),
                    leaves: vec![Hash::from(bn254_hash(33))],
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, PhotonApiError::ValidationError(_)));
        }

        #[tokio::test]
        async fn nullifier_queue_reads_context_and_elements_from_same_snapshot() {
            let db = open_wal_db("queue").await;
            let tree = Pubkey::new_from_array([0x61; 32]);
            register_tree(&db.writer, tree, 1, 7).await;
            BlockFixture {
                slot: 7,
                tx_id: 1,
                sig: [1; 64],
                tree: tree.to_bytes(),
                leaf_index: 0,
                utxo_hash: bn254_hash(41),
                nullifier: Some((0, bn254_hash(51))),
            }
            .commit(&db.writer)
            .await;

            let writer_a = db.writer.clone();
            let resp = test_hooks::with_after_begin(
                move || async move {
                    BlockFixture {
                        slot: 10,
                        tx_id: 2,
                        sig: [2; 64],
                        tree: tree.to_bytes(),
                        leaf_index: 1,
                        utxo_hash: bn254_hash(42),
                        nullifier: Some((1, bn254_hash(52))),
                    }
                    .commit(&writer_a)
                    .await;
                },
                get_nullifier_queue_elements(
                    &db.reader,
                    GetNullifierQueueElementsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        start_seq: 0,
                        limit: Limit::new(10).unwrap(),
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert_eq!(
                resp.elements.iter().map(|e| e.seq).collect::<Vec<_>>(),
                vec![0, 1]
            );

            let writer_b = db.writer.clone();
            let resp = test_hooks::with_after_context(
                move || async move {
                    BlockFixture {
                        slot: 11,
                        tx_id: 3,
                        sig: [3; 64],
                        tree: tree.to_bytes(),
                        leaf_index: 2,
                        utxo_hash: bn254_hash(43),
                        nullifier: Some((2, bn254_hash(53))),
                    }
                    .commit(&writer_b)
                    .await;
                },
                get_nullifier_queue_elements(
                    &db.reader,
                    GetNullifierQueueElementsRequest {
                        tree_account: SerializablePubkey::from(tree),
                        start_seq: 0,
                        limit: Limit::new(10).unwrap(),
                    },
                ),
            )
            .await
            .unwrap();
            assert_eq!(resp.context.slot, 10);
            assert_eq!(
                resp.elements.iter().map(|e| e.seq).collect::<Vec<_>>(),
                vec![0, 1]
            );
        }
    }
}
