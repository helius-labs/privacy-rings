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
                .prepare_registration(fee, enable_merging)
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
                let result = wallet.prepare_registration(None, enable_merging);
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
