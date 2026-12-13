use super::*;

#[test]
fn a_record_with_other_keys_is_a_conflict() {
    let identity = open(&Keypair::new()).unwrap().keys.address;
    let other = open(&Keypair::new()).unwrap().keys.address;
    let status = |published: Option<Result<ShieldedAddress, ()>>| {
        registration_status_of(published, &identity)
    };
    assert_eq!(status(None), RegistrationStatus::NotRegistered);
    assert_eq!(status(Some(Ok(identity))), RegistrationStatus::Registered);
    assert_eq!(status(Some(Ok(other))), RegistrationStatus::Conflict);
    assert_eq!(status(Some(Err(()))), RegistrationStatus::Conflict);
    let owner = Pubkey::new_unique();
    assert_eq!(
        WalletError::from(ClientError::UserRegistryKeysMismatch { owner }),
        WalletError::RegistrationConflict {
            owner: owner.to_string()
        }
    );
}

#[test]
fn registration_enables_merging_only_when_requested() {
    use spr_user_registry_interface::{instruction::discriminator, user_registry_program_id};

    let signer = Keypair::new();
    for enable_merging in [false, true] {
        for fee in [None, Some(7), Some(0)] {
            let (wallet, _) = rpc_wallet_with(
                &signer,
                WalletConfig {
                    priority_fee_lamports: Some(5),
                    ..config()
                },
                |method| match method {
                    "getAccountInfo" => serde_json::json!({"result": {
                        "context": {"slot": 1}, "value": null
                    }}),
                    "getLatestBlockhash" => serde_json::json!({"result": {
                        "context": {"slot": 1}, "value": {
                            "blockhash": "11111111111111111111111111111111",
                            "lastValidBlockHeight": 9
                        }
                    }}),
                    _ => panic!("unexpected request: {method}"),
                },
            );
            let pending = wallet
                .prepare_registration(enable_merging, None, fee)
                .unwrap()
                .unwrap();
            assert_eq!(pending.operation(), Operation::Registration);
            assert_eq!(pending.signers(), [signer.pubkey().to_string()]);
            assert_eq!(pending.last_valid_block_height(), 9);
            let VersionedMessage::V1(message) = &pending.message else {
                panic!("not a v1 message");
            };
            assert_eq!(
                message.instructions.len(),
                if enable_merging { 2 } else { 1 }
            );
            assert_eq!(message.config.priority_fee, Some(fee.unwrap_or(5)));
            assert_eq!(
                message.config.compute_unit_limit,
                Some(if enable_merging { 400_000 } else { 200_000 })
            );
            let keys = &message.account_keys;
            let register = &message.instructions[0];
            assert_eq!(
                keys[usize::from(register.program_id_index)],
                user_registry_program_id()
            );
            let mut data = vec![discriminator::REGISTER];
            data.extend_from_slice(&wallet.keys.address.nullifier_pubkey);
            data.extend_from_slice(wallet.keys.address.viewing_pubkey.as_bytes());
            assert_eq!(register.data, data);
            let record = user_record_pda(&signer.pubkey()).0;
            let accounts = |indices: &[u8]| {
                indices
                    .iter()
                    .map(|&i| keys[usize::from(i)])
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                accounts(&register.accounts),
                [record, signer.pubkey(), signer.pubkey(), Pubkey::default()]
            );
            assert!(pending.message.is_maybe_writable_with_reserved_addresses(
                usize::from(register.accounts[0]),
                Some(&HashSet::<Pubkey>::new()),
            ));
            if enable_merging {
                let merge = &message.instructions[1];
                assert_eq!(
                    keys[usize::from(merge.program_id_index)],
                    user_registry_program_id()
                );
                assert_eq!(
                    merge.data,
                    [
                        discriminator::SET_MERGE_ENCRYPTION,
                        MergeEncryptionScheme::PoseidonCtrV1 as u8
                    ]
                );
                assert_eq!(accounts(&merge.accounts), [record, signer.pubkey()]);
            }
        }
    }
}

#[test]
fn registration_keeps_existing_records_and_refuses_other_keys() {
    let signer = Keypair::new();
    let identity = open(&signer).unwrap();
    let [other_nullifier, other_viewing] = other_keys(&identity);
    for enable_merging in [false, true] {
        for scheme in [MERGING_OFF, MERGING_ON] {
            for keys in [identity.keys.address, other_nullifier, other_viewing] {
                let (_, record) = user_record(signer.pubkey(), &keys, scheme);
                let (wallet, asked) = rpc_wallet(&signer, move |method| {
                    assert_eq!(method, "getAccountInfo");
                    serde_json::json!({"result": {"context": {"slot": 1}, "value": record}})
                });
                let result = wallet.prepare_registration(enable_merging, None, None);
                if keys == identity.keys.address {
                    assert!(result.unwrap().is_none());
                } else {
                    assert_eq!(
                        result.err(),
                        Some(WalletError::RegistrationConflict {
                            owner: signer.pubkey().to_string()
                        })
                    );
                }
                assert_eq!(*asked.lock().unwrap(), ["getAccountInfo"]);
            }
        }
    }
}

#[test]
fn another_fee_payer_pays_the_registration_and_signs_first() {
    let (signer, sponsor) = (Keypair::new(), Pubkey::new_unique());
    let (wallet, _) = rpc_wallet(&signer, |method| match method {
        "getAccountInfo" => serde_json::json!({"result": {"context": {"slot": 1}, "value": null}}),
        "getLatestBlockhash" => serde_json::json!({"result": {
            "context": {"slot": 1}, "value": {
                "blockhash": "11111111111111111111111111111111",
                "lastValidBlockHeight": 9
            }
        }}),
        _ => panic!("unexpected request: {method}"),
    });
    let pending = wallet
        .prepare_registration(true, Some(sponsor.to_string()), None)
        .unwrap()
        .unwrap();
    assert_eq!(pending.fee_payer(), sponsor.to_string());
    assert_eq!(
        pending.signers(),
        [sponsor.to_string(), signer.pubkey().to_string()]
    );
    let VersionedMessage::V1(message) = &pending.message else {
        panic!("not a v1 message");
    };
    // The register instruction's payer account, after the record and the owner.
    let payer = message.instructions[0].accounts[2];
    assert_eq!(message.account_keys[usize::from(payer)], sponsor);
}

#[test]
fn a_recipient_is_paid_only_at_keys_the_rpc_and_the_indexer_both_hold() {
    use spr_user_registry_interface::UserRecord;

    use super::lookup::fixture::user_records;

    let recipient = Pubkey::new_unique();
    let address = open(&Keypair::new()).unwrap().keys.address;
    let other = open(&Keypair::new()).unwrap().keys.address;
    let record = move |address: ShieldedAddress| UserRecord {
        owner: recipient,
        bump: user_record_pda(&recipient).1,
        nullifier_pubkey: address.nullifier_pubkey,
        viewing_pubkey: *address.viewing_pubkey.as_bytes(),
        merge_encryption: MERGING_OFF,
    };
    let mismatch = Err(WalletError::RecipientKeysMismatch {
        recipient: recipient.to_string(),
    });
    let cases = [
        (
            "the same keys",
            Some(address),
            Some(address),
            Ok(vec![address]),
        ),
        (
            "no record on chain",
            None,
            Some(address),
            Err(WalletError::RecipientNotRegistered {
                recipient: recipient.to_string(),
            }),
        ),
        (
            "no record at the indexer",
            Some(address),
            None,
            mismatch.clone(),
        ),
        (
            "another nullifier key at the indexer",
            Some(address),
            Some(ShieldedAddress {
                nullifier_pubkey: other.nullifier_pubkey,
                ..address
            }),
            mismatch.clone(),
        ),
        (
            "another viewing key on chain",
            Some(ShieldedAddress {
                viewing_pubkey: other.viewing_pubkey,
                ..address
            }),
            Some(address),
            mismatch,
        ),
    ];
    for (what, on_chain, indexed, expected) in cases {
        let indexed = indexed.map(|address| (recipient, record(address)));
        let (wallet, asked) = rpc_wallet_asked(&Keypair::new(), config(), move |method, params| {
            let result = match method {
                "getSlot" => serde_json::json!(5),
                "getUserRecords" => user_records(&indexed.iter().cloned().collect(), params),
                "getAccountInfo" => serde_json::json!({
                    "context": {"slot": 5},
                    "value": on_chain.map(|address| user_record(recipient, &address, MERGING_OFF).1),
                }),
                _ => panic!("unexpected request: {method}"),
            };
            serde_json::json!({"result": result})
        });
        let resolved = wallet.registered_addresses(&[recipient]);
        let expected = expected.map(|addresses| {
            addresses
                .into_iter()
                .map(|address| ShieldedAddress {
                    signing_pubkey: PublicKey::from_ed25519(&recipient.to_bytes()),
                    ..address
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(resolved, expected, "{what}");
        // The indexer is asked only about a record the chain holds.
        assert_eq!(
            asked.lock().unwrap().len(),
            if on_chain.is_some() { 3 } else { 1 }
        );
    }
}

/// `signer`'s wallet over a chain that holds its record with `scheme`, or
/// no record.
fn recorded(signer: &Keypair, scheme: Option<MergeEncryptionScheme>) -> Wallet {
    let record = scheme.map(|scheme| registered(&open(signer).unwrap(), scheme));
    proving_wallet(signer, record, OTHER_PROOF).0
}

#[test]
fn merging_is_on_only_when_the_record_says_so() {
    let signer = Keypair::new();
    for (scheme, enabled) in [
        (None, false),
        (Some(MERGING_OFF), false),
        (Some(MERGING_ON), true),
    ] {
        assert_eq!(recorded(&signer, scheme).merging_enabled(), Ok(enabled));
    }
}

#[test]
fn merging_is_changed_by_one_instruction_and_only_when_the_record_differs() {
    use spr_user_registry_interface::instruction::discriminator::SET_MERGE_ENCRYPTION;

    let signer = Keypair::new();
    for (from, to) in [(MERGING_OFF, MERGING_ON), (MERGING_ON, MERGING_OFF)] {
        let wallet = recorded(&signer, Some(from));
        let enabled = to == MERGING_ON;
        assert!(wallet.prepare_merging(!enabled, None).unwrap().is_none());
        let pending = wallet.prepare_merging(enabled, Some(7)).unwrap().unwrap();
        assert_eq!(pending.operation(), Operation::Merging { enabled });
        assert_eq!(pending.signers(), [signer.pubkey().to_string()]);
        let VersionedMessage::V1(message) = &pending.message else {
            panic!("not a v1 message");
        };
        assert_eq!(message.config.priority_fee, Some(7));
        let [change] = &message.instructions[..] else {
            panic!("not one instruction");
        };
        assert_eq!(change.data, [SET_MERGE_ENCRYPTION, to as u8]);
    }
}

/// An account without a record has no merging to change: turning it on
/// would build a transaction the registry refuses.
#[test]
fn merging_is_not_turned_on_before_registration() {
    let wallet = recorded(&Keypair::new(), None);
    assert!(wallet.prepare_merging(false, None).unwrap().is_none());
    let refused = wallet.prepare_merging(true, None).err();
    assert!(
        matches!(&refused, Some(WalletError::Client { message }) if message.contains("register")),
        "{refused:?}"
    );
}
