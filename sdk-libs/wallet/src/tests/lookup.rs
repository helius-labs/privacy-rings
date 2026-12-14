use serde_json::{json, Value};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_transaction_status_client_types::EncodedConfirmedTransactionWithStatusMeta;
use spr_client::rpc::{solana_rpc::ConfirmedInstructionGroups, OutputContext, OutputSlot};
use spr_interface::pda;
use spr_transaction::{Mint, SOL_MINT};

use super::{config, rpc_wallet_asked};
use crate::{
    activity, asset::mint_name, lookup::instruction::transact_context, ActivityKind,
    LookupStatus as Status, OutputOpening, TransactionPayment, WalletError,
};

pub(crate) mod fixture;

use self::fixture::*;

#[test]
fn cold_lookup_matches_history_for_sends_withdrawals_and_multiple_assets() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let owner = identity(&sender);
    let recipient_wallet = identity(&recipient);
    for (private, withdrawal) in [(20, 0), (0, 100), (10, 20)] {
        for (assets, cached) in [
            (vec![Mint::SOL], false),
            (vec![Mint::SOL], true),
            (vec![Mint::SOL, Mint::new(Pubkey::new_unique(), 7)], false),
            (vec![Mint::SOL, Mint::new(Pubkey::new_unique(), 7)], true),
        ] {
            let fixture = Fixture::spend_with_cache(
                &sender,
                &recipient_wallet,
                private,
                withdrawal,
                &assets,
                cached,
            );
            let scan = fixture.scan(&owner);
            let mut expected = activity::entries(&scan.history, &scan.asset_registry).unwrap();
            for entry in &mut expected {
                entry.block_time = Some(0);
            }
            let confirmed: EncodedConfirmedTransactionWithStatusMeta =
                serde_json::from_value(fixture.chain.clone()).unwrap();
            let groups = ConfirmedInstructionGroups::try_from(confirmed)
                .expect("fixture instruction groups");
            assert!(
                transact_context(&fixture.events[0], &groups).is_some(),
                "fixture event matches its instruction"
            );
            let signature = fixture.signature.to_string();
            let (wallet, asked) = fixture.open(&sender);
            let result = wallet.transaction(signature, Vec::new()).unwrap();
            assert_eq!(
                result.status,
                Status::Ready,
                "private={private}, withdrawal={withdrawal}, assets={assets:?}, calls={:?}",
                asked.lock().unwrap()
            );
            assert_eq!(result.entries, expected);
            assert!(!result.entries.is_empty());
            assert_eq!(result.indexed_slot, 10);
            assert_eq!(result.block_time, Some(0));
            assert_eq!(result.fee, Some(5000));
            let expected_outputs = assets
                .iter()
                .flat_map(|asset| {
                    let private = (private > 0).then(|| TransactionPayment {
                        recipient: recipient_wallet.owner.to_string(),
                        mint: mint_name(&asset.asset),
                        amount: private,
                        is_public: false,
                    });
                    let public = (withdrawal > 0).then(|| TransactionPayment {
                        recipient: if asset.asset == SOL_MINT {
                            recipient_wallet.owner
                        } else {
                            pda::associated_token_address_with_program(
                                &recipient_wallet.owner,
                                &asset.asset,
                                &pda::spl_token_program_id(),
                            )
                        }
                        .to_string(),
                        mint: mint_name(&asset.asset),
                        amount: withdrawal,
                        is_public: true,
                    });
                    private.into_iter().chain(public)
                })
                .collect::<Vec<_>>();
            assert_eq!(result.payments.len(), expected_outputs.len());
            for output in expected_outputs {
                assert!(result.payments.contains(&output), "missing {output:?}");
            }
            assert!(asked.lock().unwrap().iter().all(|method| [
                "getTransaction",
                "getShieldedTransactionsBySignature",
                "getUserRecords"
            ]
            .contains(&method.as_str())));
        }
    }
}

#[test]
fn payments_variable_collector_fees_and_withdrawals_keep_each_output() {
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let collector = identity(&Keypair::new());
    // A withdrawal with a private fee has only the collector's private
    // output. A mixed payment has two distinct outputs to the same recipient.
    for fee in [1, 7] {
        for send in [false, true] {
            let mut private = vec![(&collector, fee)];
            if send {
                private.extend([(&recipient, 20), (&recipient, 3)]);
            }
            let fixture = Fixture::spend_legs(
                &signer,
                &[(Mint::SOL, &private, &[(&recipient, 30), (&owner, 5)])],
                false,
            );
            let mut expected = private
                .iter()
                .map(|(wallet, amount)| TransactionPayment {
                    recipient: wallet.owner.to_string(),
                    mint: None,
                    amount: *amount,
                    is_public: false,
                })
                .collect::<Vec<_>>();
            expected.extend([
                TransactionPayment {
                    recipient: recipient.owner.to_string(),
                    mint: None,
                    amount: 30,
                    is_public: true,
                },
                TransactionPayment {
                    recipient: owner.owner.to_string(),
                    mint: None,
                    amount: 5,
                    is_public: true,
                },
            ]);
            let result = fixture.read(&signer);
            assert_eq!(result.status, Status::Ready);
            assert_eq!(result.payments, expected);
            assert_eq!(result.entries.len(), 1);
            assert_eq!(
                result.entries[0].amount,
                fee + 35 + if send { 23 } else { 0 }
            );
            assert_eq!(
                result.fee,
                Some(5000),
                "network fee is separate from collector fee"
            );
        }
    }
}

#[test]
fn lookup_recipients_are_signature_wide_like_activity_for_mixed_asset_spends() {
    let signer = Keypair::new();
    let owner = identity(&signer);
    let recipient = identity(&Keypair::new());
    let public = identity(&Keypair::new());
    let token = Mint::new(Pubkey::new_unique(), 7);
    // A private token payment with a public SOL withdrawal in one spend.
    let fixture = Fixture::spend_legs(
        &signer,
        &[
            (Mint::SOL, &[], &[(&public, 30)]),
            (token, &[(&recipient, 20)], &[]),
        ],
        false,
    );
    let scan = fixture.scan(&owner);
    let mut expected = activity::entries(&scan.history, &scan.asset_registry).unwrap();
    assert_eq!(expected.len(), 2);
    for entry in &mut expected {
        entry.block_time = Some(0);
        assert_eq!(entry.recipients, vec![recipient.owner.to_string()]);
    }
    let result = fixture.read(&signer);
    assert_eq!(result.status, Status::Ready);
    assert_eq!(result.entries, expected, "the same rows from every read");
    assert_eq!(result.payments.len(), 2);
}

#[test]
fn an_inconsistent_lookup_response_seeds_no_block_time() {
    let signer = Keypair::new();
    let recipient = identity(&Keypair::new());
    let mut fixture = Fixture::spend(&signer, &recipient, 20, 0, &[Mint::SOL]);
    fixture.events[0].slot = 11;
    let signature = fixture.signature.to_string();
    let (reader, _) = fixture.open(&signer);
    assert!(reader.transaction(signature, Vec::new()).is_err());
    assert!(reader.block_times().slots.is_empty());
}

#[test]
fn incoming_unrelated_and_self_transfers_are_read_without_history() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let owner = identity(&sender);
    let other = identity(&recipient);
    let spend = Fixture::spend(&sender, &other, 20, 0, &[Mint::SOL]);
    let incoming = spend.clone().read(&recipient);
    assert_eq!(incoming.status, Status::Ready);
    assert_eq!(incoming.entries.len(), 1);
    assert!(incoming.payments.is_empty());
    assert!(incoming.entries[0].recipients.is_empty());
    assert_eq!(
        (incoming.entries[0].kind, incoming.entries[0].amount),
        (ActivityKind::Received, 20)
    );

    let unrelated = spend.read(&Keypair::new());
    assert_eq!(unrelated.status, Status::Ready);
    assert!(unrelated.entries.is_empty());
    assert!(unrelated.payments.is_empty());

    let own = Fixture::spend(&sender, &owner, 20, 0, &[Mint::SOL]).read(&sender);
    assert_eq!(own.status, Status::Ready);
    assert!(own.payments.is_empty());
    assert!(own.entries[0].recipients.is_empty());
    assert_eq!(
        (own.entries[0].kind, own.entries[0].amount),
        (ActivityKind::SelfTransfer, 100)
    );
}

#[test]
fn indexing_delay_not_found_and_indexed_empty_are_distinct() {
    let signer = Keypair::new();
    for (chain_slot, indexed_slot, expected) in [
        (Some(10), 9, Status::PendingIndexing),
        (Some(10), 10, Status::Ready),
        (None, 10, Status::NotFound),
    ] {
        let owner = identity(&signer);
        let mut fixture = Fixture::spend(&signer, &owner, 20, 0, &[Mint::SOL]);
        // A transaction that emitted no event of the pool.
        fixture.chain["meta"]["innerInstructions"] = json!([]);
        fixture.events.clear();
        let indexed = fixture.indexer(indexed_slot);
        let signature = fixture.signature.to_string();
        let chain = chain_slot.map_or(Value::Null, |_| fixture.chain);
        let (wallet, asked) = rpc_wallet_asked(&signer, config(), move |method, _| match method {
            "getShieldedTransactionsBySignature" => json!({"result": indexed}),
            "getTransaction" => json!({"result": chain}),
            _ => panic!("unexpected request: {method}"),
        });
        let result = wallet.transaction(signature, Vec::new()).unwrap();
        assert_eq!(result.status, expected);
        assert_eq!(result.slot, chain_slot);
        assert_eq!(result.block_time, chain_slot.map(|_| 0));
        assert_eq!(result.fee, chain_slot.map(|_| 5000));
        assert!(result.entries.is_empty());
        assert!(result.payments.is_empty());
        assert_eq!(asked.lock().unwrap().len(), 2);
    }
}

#[test]
fn bad_signatures_and_network_failures_are_not_empty_results() {
    let signer = Keypair::new();
    let (wallet, asked) = rpc_wallet_asked(
        &signer,
        config(),
        |_, _| json!({"error": {"code": -32603, "message": "unavailable"}}),
    );
    assert_eq!(
        wallet.transaction("not-a-signature".into(), Vec::new()),
        Err(WalletError::SignatureInvalid)
    );
    assert!(asked.lock().unwrap().is_empty());
    assert!(matches!(
        wallet.transaction(Signature::from([12; 64]).to_string(), Vec::new()),
        Err(WalletError::Client { .. })
    ));
}

#[test]
fn missing_metadata_and_corrupt_ciphertexts_never_return_partial_rows() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let other = identity(&recipient);
    type Damage = fn(&mut Fixture);
    let damaged: [(&str, Damage, Option<u64>); 3] = [
        ("no chain metadata", |spend| spend.chain = Value::Null, None),
        (
            "a corrupt ciphertext",
            |spend| spend.events[0].output_slots[0].payload[10] ^= 1,
            Some(5000),
        ),
        (
            "no recipient record",
            |spend| spend.records.clear(),
            Some(5000),
        ),
    ];
    for (what, damage, fee) in damaged {
        let mut fixture = Fixture::spend(&sender, &other, 20, 0, &[Mint::SOL]);
        damage(&mut fixture);
        let result = fixture.read(&sender);
        assert_eq!(result.status, Status::Incomplete, "{what}");
        assert!(result.entries.is_empty());
        assert!(result.payments.is_empty());
        assert_eq!(result.fee, fee);
    }
    // Without the chain's transaction a recipient's UTXOs have no evidence either.
    let mut fixture = Fixture::spend(&sender, &other, 20, 0, &[Mint::SOL]);
    fixture.chain = Value::Null;
    let result = fixture.read(&recipient);
    assert_eq!(result.status, Status::Incomplete);
    assert!(result.entries.is_empty());
}

#[test]
fn an_event_the_chain_does_not_show_is_not_read() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let other = identity(&recipient);
    let mut fixture = Fixture::spend(&sender, &other, 20, 0, &[Mint::SOL]);
    // The indexer adds a payment of another transaction to this signature.
    let mut forged = Fixture::spend(&sender, &other, 30, 0, &[Mint::SOL])
        .events
        .remove(0);
    forged.tx_signature = fixture.signature;
    forged.event_index = Some(1);
    fixture.events.push(forged);
    let result = fixture.read(&recipient);
    assert_eq!(result.status, Status::Incomplete);
    assert!(result.entries.is_empty());
}

#[test]
fn a_transaction_the_signature_did_not_sign_fails() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let other = identity(&recipient);
    type Swap = fn(&mut Fixture, Fixture);
    let swaps: [(&str, Swap); 2] = [
        ("another transaction", |spend, other| {
            spend.chain = other.chain
        }),
        ("an altered message", |spend, _| {
            let encoded = spend.chain["transaction"][0].as_str().unwrap();
            let mut bytes = STANDARD.decode(encoded).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            spend.chain["transaction"][0] = json!(STANDARD.encode(bytes));
        }),
    ];
    for (what, swap) in swaps {
        let mut fixture = Fixture::spend(&sender, &other, 20, 50, &[Mint::SOL]);
        swap(
            &mut fixture,
            Fixture::spend(&sender, &other, 20, 1, &[Mint::SOL]),
        );
        let signature = fixture.signature.to_string();
        let (wallet, _) = fixture.open(&sender);
        assert!(
            matches!(
                wallet.transaction(signature, Vec::new()),
                Err(WalletError::Client { .. })
            ),
            "{what}"
        );
    }
}

#[test]
fn a_spend_a_program_invoked_is_not_one_its_signers_signed() {
    let sender = Keypair::new();
    let fixture = Fixture::spend(&sender, &identity(&Keypair::new()), 20, 0, &[Mint::SOL]);
    let confirmed: EncodedConfirmedTransactionWithStatusMeta =
        serde_json::from_value(fixture.chain).unwrap();
    let mut groups = ConfirmedInstructionGroups::try_from(confirmed).unwrap();
    assert!(
        transact_context(&fixture.events[0], &groups)
            .unwrap()
            .signed
    );
    let group = &mut groups.groups[0];
    group.outer.stack_height = 2;
    group.inner.insert(0, group.outer.clone());
    group.outer.data.clear();
    assert!(
        !transact_context(&fixture.events[0], &groups)
            .unwrap()
            .signed
    );
}

#[test]
fn missing_times_and_fees_are_optional_and_zero_fees_are_preserved() {
    let sender = Keypair::new();
    let receiver = Keypair::new();
    let other = identity(&receiver);
    for fee in [None, Some(0)] {
        let mut fixture = Fixture::spend(&sender, &other, 20, 0, &[Mint::SOL]);
        fixture.chain["blockTime"] = Value::Null;
        if let Some(fee) = fee {
            fixture.chain["meta"]["fee"] = json!(fee);
        } else {
            fixture.chain["meta"] = Value::Null;
        }
        let result = fixture.read(&receiver);
        assert_eq!(result.block_time, None);
        assert_eq!(result.fee, fee);
        // Without its metadata the transaction shows no event.
        if fee.is_none() {
            assert_eq!(result.status, Status::Incomplete);
            continue;
        }
        assert_eq!(result.status, Status::Ready);
        assert_eq!(result.entries[0].block_time, None);
        assert_eq!(result.entries[0].amount, 20);
    }
}

#[test]
fn an_invalid_later_output_discards_all_payment_details() {
    let signer = Keypair::new();
    let recipient = identity(&Keypair::new());
    let collector = identity(&Keypair::new());
    // A record with another key, and one whose key is not a field element.
    let tampered: [fn(&mut [u8; 32]); 2] = [|key| key[31] ^= 1, |key| *key = [0xff; 32]];
    for tamper in tampered {
        let mut fixture = Fixture::spend_legs(
            &signer,
            &[(
                Mint::SOL,
                &[(&recipient, 20), (&collector, 5)],
                &[(&recipient, 10)],
            )],
            false,
        );
        tamper(
            &mut fixture
                .records
                .get_mut(&collector.owner)
                .unwrap()
                .nullifier_pubkey,
        );
        let result = fixture.read(&signer);
        assert_eq!(result.status, Status::Incomplete);
        assert!(result.entries.is_empty());
        assert!(result.payments.is_empty());
        assert_eq!(result.fee, Some(5000));
        assert_eq!(result.block_time, Some(0));
    }
}

#[test]
fn a_cold_wallet_reads_a_merge_as_a_self_transfer() {
    use spr_interface::{
        event::{
            encode_merge_output_data, EventKind, InputTreeSequence, MergeEvent, MergeOutputDataRef,
        },
        instruction::{
            instruction_data::merge_transact::{MergeOutputEncryption, MergeProof},
            tag, MergeTransactIxData,
        },
    };
    use spr_transaction::instructions::merge::{
        merge_output_blinding, merge_output_key, MergeOutputPlaintext,
    };
    let signer = Keypair::new();
    let owner = identity(&signer);
    let mut fixture = Fixture::spend(&signer, &owner, 20, 0, &[Mint::SOL]);
    let first = [1; 32];
    let salt = [3; 16];
    let key = merge_output_key(&owner.keys.nullifier, &first).unwrap();
    let blinding = merge_output_blinding(&owner.keys.nullifier, &first).unwrap();
    let plaintext = MergeOutputPlaintext {
        amount: 50,
        mint: SOL_MINT,
    };
    let ciphertext = plaintext.encrypt(&key, &salt).unwrap();
    let utxo = plaintext.into_utxo(owner.keys.address.signing_pubkey, Mint::SOL, blinding, None);
    let hash = utxo
        .hash(&owner.keys.address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
        .unwrap();
    fixture.events[0].output_slots = vec![OutputSlot {
        view_tag: owner
            .keys
            .address
            .signing_pubkey
            .confidential_view_tag()
            .unwrap(),
        output_context: OutputContext {
            hash,
            tree_id: 0,
            leaf_index: 100,
        },
        payload: encode_merge_output_data(MergeOutputDataRef {
            salt: &salt,
            ciphertext: &ciphertext,
            prefix: &[],
        }),
    }];
    fixture.events[0].tx_viewing_pk = None;
    fixture.events[0].salt = None;
    fixture.events[0].nullifiers = vec![first];
    let merge = MergeTransactIxData {
        expiry_unix_ts: u64::MAX,
        proof: MergeProof::zeroed(),
        output_utxo_hash: hash,
        output_encryption: MergeOutputEncryption::PoseidonCtrV1 { salt, ciphertext },
        private_tx_hash: [0; 32],
        nullifiers: vec![first],
        utxo_tree_root_index: 0,
        nullifier_tree_root_index: 0,
        cache_slot: None,
        attestation: None,
    };
    let emitted = MergeEvent {
        input_trees: vec![InputTreeSequence {
            tree: pda::tree(0).to_bytes(),
            first_input_queue_seq: 0,
        }],
        output_tree: pda::tree(0).to_bytes(),
        output_leaf_index: 100,
        output_view_tag: fixture.events[0].output_slots[0].view_tag,
    };
    let data = [vec![tag::MERGE_TRANSACT], merge.serialize().unwrap()].concat();
    fixture.land(&signer, &pool_instruction(data), EventKind::Merge, &emitted);
    let mut corrupt = fixture.clone();
    corrupt.events[0].output_slots[0].output_context.hash = [0; 32];
    let result = fixture.read(&signer);
    assert_eq!(result.status, Status::Ready);
    assert_eq!(
        (result.entries[0].kind, result.entries[0].amount),
        (ActivityKind::SelfTransfer, 50)
    );
    let result = corrupt.read(&signer);
    assert_eq!(result.status, Status::Incomplete);
    assert!(result.entries.is_empty());
}

#[test]
fn a_full_private_send_with_recipient_tagged_padding_is_explicitly_incomplete() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let fixture = Fixture::spend(&sender, &identity(&recipient), 100, 0, &[Mint::SOL]);
    let result = fixture.read(&sender);
    assert_eq!(result.status, Status::Incomplete);
    assert!(result.entries.is_empty());
}

#[test]
fn padding_openings_resolve_exact_balance_payments_without_history() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    for cached in [false, true] {
        for (private, withdrawal) in [(100, 0), (50, 50)] {
            for mint in [Mint::SOL, Mint::new(Pubkey::new_unique(), 7)] {
                let fixture = Fixture::spend_with_cache(
                    &sender,
                    &identity(&recipient),
                    private,
                    withdrawal,
                    &[mint],
                    cached,
                );
                let signature = fixture.signature.to_string();
                let openings = fixture.openings.clone();
                let result = fixture.read_with(&sender, openings);
                assert_eq!(result.status, Status::Ready);
                assert_eq!(result.entries.len(), 1);
                let entry = &result.entries[0];
                assert_eq!(entry.kind, ActivityKind::Sent);
                assert_eq!(entry.amount, 100);
                assert_eq!(entry.mint, mint_name(&mint.asset));
                assert_eq!(entry.signature, signature);
                assert_eq!(entry.slot, 10);
                assert_eq!(
                    result
                        .payments
                        .iter()
                        .map(|output| output.amount)
                        .sum::<u64>(),
                    100
                );
            }
        }
    }
}

#[test]
fn padding_openings_cannot_hide_missing_or_tampered_details() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let spend = || Fixture::spend(&sender, &identity(&recipient), 100, 0, &[Mint::SOL]);
    let padding = |openings: &[OutputOpening]| {
        openings
            .iter()
            .position(|output| output.owner_signing_key.is_none() && output.amount == 0)
            .unwrap()
    };
    type Damage<'a> = &'a dyn Fn(&mut Fixture, &mut Vec<OutputOpening>);
    let damaged: [(&str, Damage); 6] = [
        ("padding under another blinding", &|_, openings| {
            let padding = padding(openings);
            openings[padding].blinding[31] ^= 1;
        }),
        ("the openings of another spend", &|_, openings| {
            *openings = spend().openings;
        }),
        ("no chain metadata", &|fixture, _| {
            fixture.chain = Value::Null;
        }),
        ("no recipient record", &|fixture, _| {
            fixture.records.clear();
        }),
        // A real output cannot open under the dummy commitment domain.
        (
            "a real output's blinding as padding",
            &|fixture, openings| {
                let real = openings
                    .iter()
                    .find(|output| output.owner_signing_key.is_some())
                    .unwrap();
                let mut false_padding = openings[padding(openings)].clone();
                false_padding.blinding = real.blinding.clone();
                openings.push(false_padding);
                let record = fixture.records.values_mut().next().unwrap();
                record.nullifier_pubkey = [0; 32];
            },
        ),
        ("a corrupt ciphertext", &|fixture, _| {
            fixture.events[0].output_slots[0].payload[10] ^= 1;
        }),
    ];
    for (what, damage) in damaged {
        let mut fixture = spend();
        let mut openings = fixture.openings.clone();
        damage(&mut fixture, &mut openings);
        let result = fixture.read_with(&sender, openings);
        assert_eq!(result.status, Status::Incomplete, "{what}");
        assert!(result.entries.is_empty());
    }
}

#[test]
fn a_padding_opening_for_another_tree_cannot_hide_an_unreadable_slot() {
    let sender = Keypair::new();
    let recipient = Keypair::new();
    let fixture = Fixture::spend(&sender, &identity(&recipient), 100, 0, &[Mint::SOL]);
    let mut openings = fixture.openings.clone();
    for opening in &mut openings {
        opening.tree_id += 1;
    }
    let result = fixture.read_with(&sender, openings);
    assert_eq!(result.status, Status::Incomplete);
    assert!(result.entries.is_empty());
}

#[test]
fn an_unlisted_asset_is_left_out_and_the_other_rows_are_returned_as_incomplete() {
    let sender = Keypair::new();
    let receiver = Keypair::new();
    let token = Mint::new(Pubkey::new_unique(), 7);
    let mut fixture = Fixture::spend(&sender, &identity(&receiver), 10, 20, &[Mint::SOL, token]);
    // The registry listing has no entry for the token.
    fixture
        .utxos
        .retain(|utxo| utxo.utxo.asset.asset == SOL_MINT);
    for (signer, amount, outputs) in [(&sender, 30, 2), (&receiver, 10, 0)] {
        let signature = fixture.signature.to_string();
        let (wallet, _) = fixture.clone().open_without_assets(signer);
        let result = wallet.transaction(signature, Vec::new()).unwrap();
        assert_eq!(result.status, Status::Incomplete);
        assert_eq!(
            result
                .entries
                .iter()
                .map(|row| (row.mint.clone(), row.amount))
                .collect::<Vec<_>>(),
            vec![(None, amount)]
        );
        assert_eq!(result.payments.len(), outputs);
        assert!(result.payments.iter().all(|output| output.mint.is_none()));
    }
}

#[test]
fn a_cold_token_lookup_discovers_only_asset_metadata_and_keeps_existing_mappings() {
    let sender = Keypair::new();
    let receiver = Keypair::new();
    let token = Mint::new(Pubkey::new_unique(), 7);
    let fixture = Fixture::spend(&sender, &identity(&receiver), 10, 20, &[Mint::SOL, token]);
    let signature = fixture.signature.to_string();
    let (wallet, asked) = fixture.open_without_assets(&sender);
    let result = wallet.transaction(signature, Vec::new()).unwrap();
    assert_eq!(result.status, Status::Ready);
    assert_eq!(
        result
            .entries
            .iter()
            .map(|row| (row.index, row.amount))
            .collect::<Vec<_>>(),
        vec![(1, 30), (7, 30)]
    );
    assert_eq!(
        asked
            .lock()
            .unwrap()
            .iter()
            .filter(|method| method.as_str() == "getProgramAccounts")
            .count(),
        1
    );
}

/// The indexer's events are read only when they are the transaction's own:
/// none relabelled, left out, repeated or placed elsewhere in the tree.
#[test]
fn events_that_are_not_the_transactions_own_are_incomplete() {
    let signer = Keypair::new();
    let spend = Fixture::spend(&signer, &identity(&Keypair::new()), 20, 0, &[Mint::SOL]);
    let read = spend.clone().read(&signer);
    assert_eq!(read.status, Status::Ready);
    assert_eq!(read.entries[0].kind, ActivityKind::Sent);

    let altered: [fn(&mut Vec<spr_transaction::ShieldedTransaction>); 5] = [
        |events| events[0].proofless = true,
        |events| events.clear(),
        |events| events.push(events[0].clone()),
        |events| events[0].output_slots[0].output_context.tree_id += 1,
        |events| events[0].output_slots[0].output_context.leaf_index += 1,
    ];
    for alter in altered {
        let mut fixture = spend.clone();
        alter(&mut fixture.events);
        let read = fixture.read(&signer);
        assert_eq!(read.status, Status::Incomplete);
        assert!(read.entries.is_empty());
    }
}

/// A wallet of configured mints reads its rows of a payment that also moves
/// an asset it does not hold.
#[test]
fn a_wallet_of_configured_mints_leaves_another_asset_out() {
    let sender = Keypair::new();
    let receiver = Keypair::new();
    let token = Mint::new(Pubkey::new_unique(), 7);
    let fixture = Fixture::spend(&sender, &identity(&receiver), 10, 20, &[Mint::SOL, token]);
    let signature = fixture.signature.to_string();
    let (mut wallet, _) = fixture.open_without_assets(&receiver);
    wallet.assets = crate::asset::Assets::new(Some(vec![])).unwrap();
    let result = wallet.transaction(signature, Vec::new()).unwrap();
    assert_eq!(result.status, Status::Ready);
    assert_eq!(result.entries.len(), 1, "{result:?}");
    assert_eq!(result.entries[0].mint, None);
    assert_eq!(result.entries[0].amount, 10);
}

/// Only the output of an asset the wallet does not hold is left out: one of
/// its own assets that does not open still leaves the lookup incomplete.
#[test]
fn an_output_that_does_not_open_is_not_left_out_with_another_asset() {
    let sender = Keypair::new();
    let receiver = Keypair::new();
    let other = identity(&receiver);
    let token = Mint::new(Pubkey::new_unique(), 7);
    let (private, withdrawals) = ([(&other, 10)], [(&other, 20)]);
    let legs = [Mint::SOL, token].map(|asset| (asset, &private[..], &withdrawals[..]));
    // The chain and the indexer hold another commitment for one output.
    let read = |output: usize| {
        let fixture = Fixture::spend_altered(&sender, &legs, false, |data| {
            data.outputs[output].utxo_hash[31] ^= 1;
        });
        let signature = fixture.signature.to_string();
        let (mut wallet, _) = fixture.open_without_assets(&receiver);
        wallet.assets = crate::asset::Assets::new(Some(vec![])).unwrap();
        wallet.transaction(signature, Vec::new()).unwrap()
    };
    let outputs = Fixture::spend_legs(&sender, &legs, false).events[0]
        .output_slots
        .len();
    let read: Vec<_> = (0..outputs).map(read).collect();
    let incomplete = |read: &&crate::TransactionLookup| read.status == Status::Incomplete;
    assert_eq!(read.iter().filter(incomplete).count(), 1, "{read:?}");
    for read in read.iter().filter(|read| !incomplete(read)) {
        assert_eq!(read.status, Status::Ready);
        let rows: Vec<_> = read
            .entries
            .iter()
            .map(|row| (row.mint.clone(), row.amount))
            .collect();
        assert_eq!(rows, [(None, 10)]);
    }
}
