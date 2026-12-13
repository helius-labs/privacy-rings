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
    use spr_user_registry_interface::{user_registry_program_id, UserRecord};

    let signer = Keypair::new();
    let address = open(&signer).unwrap().keys.address;
    for enable_merging in [false, true] {
        for scheme in [
            MergeEncryptionScheme::Disabled,
            MergeEncryptionScheme::PoseidonCtrV1,
        ] {
            for conflict in [None, Some(0), Some(32)] {
                // UserRecord's discriminator, owner, bump, keys and scheme.
                let mut data = vec![UserRecord::DISCRIMINATOR];
                data.extend_from_slice(signer.pubkey().as_ref());
                data.push(user_record_pda(&signer.pubkey()).1);
                let mut keys = address.nullifier_pubkey.to_vec();
                keys.extend_from_slice(address.viewing_pubkey.as_bytes());
                if let Some(index) = conflict {
                    keys[index] ^= 1;
                }
                data.extend_from_slice(&keys);
                data.push(scheme as u8);
                let record = account(user_registry_program_id(), &data);
                let (wallet, asked) = rpc_wallet(&signer, move |method| {
                    assert_eq!(method, "getAccountInfo");
                    serde_json::json!({"result": {"context": {"slot": 1}, "value": record}})
                });
                let result = wallet.prepare_registration(enable_merging, None, None);
                if conflict.is_some() {
                    assert_eq!(
                        result.err(),
                        Some(WalletError::RegistrationConflict {
                            owner: signer.pubkey().to_string()
                        })
                    );
                } else {
                    assert!(result.unwrap().is_none());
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
    use spr_user_registry_interface::{user_registry_program_id, UserRecord};

    use super::lookup::fixture::user_records;

    let recipient = Pubkey::new_unique();
    let address = open(&Keypair::new()).unwrap().keys.address;
    let other = open(&Keypair::new()).unwrap().keys.address;
    let record = move |address: ShieldedAddress| UserRecord {
        owner: recipient,
        bump: user_record_pda(&recipient).1,
        nullifier_pubkey: address.nullifier_pubkey,
        viewing_pubkey: *address.viewing_pubkey.as_bytes(),
        merge_encryption: MergeEncryptionScheme::Disabled,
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
                "getAccountInfo" => serde_json::json!({"context": {"slot": 5}, "value": on_chain
                .map(|address| {
                    let data = borsh::to_vec(&record(address)).unwrap();
                    account(
                        user_registry_program_id(),
                        &[vec![UserRecord::DISCRIMINATOR], data].concat(),
                    )
                })}),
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
