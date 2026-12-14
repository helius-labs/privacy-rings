use super::*;

/// A send whose confirmation the RPC lost, for a transaction that landed
/// (or did not): the wallet looks for it before it reports a failure.
#[test]
fn a_send_error_is_checked_against_the_signature_status() {
    let signer = Keypair::new();
    let internal = || serde_json::json!({"error": {"code": -32603, "message": "Internal error"}});
    let registration = |signer: &Keypair| PreparedTransaction {
        operation: Operation::Registration,
        ..unsigned(signer)
    };
    let signed = |pending: &PreparedTransaction| {
        vec![signer.sign_message(&pending.message()).as_ref().to_vec()]
    };

    let (wallet, asked) = rpc_wallet(&signer, move |method| match method {
        "sendTransaction" => internal(),
        _ => status(true),
    });
    let pending = registration(&signer);
    let signature = wallet
        .submit(&pending, signed(&pending))
        .expect("it landed");
    assert_eq!(
        signature,
        signer.sign_message(&pending.message()).to_string()
    );
    assert!(asked
        .lock()
        .unwrap()
        .contains(&"getSignatureStatuses".to_string()));

    // Expiry stops waiting, but does not establish whether it landed.
    let (wallet, _) = rpc_wallet(&signer, move |method| match method {
        "sendTransaction" => internal(),
        "getBlockHeight" => serde_json::json!({"result": 10}),
        _ => status(false),
    });
    assert!(matches!(
        wallet.submit(&pending, signed(&pending)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
}

#[test]
fn retries_missing_processed_and_failed_history_lookups() {
    let mut processed = status(true);
    processed["result"]["value"][0]["confirmationStatus"] = "processed".into();
    let failure = serde_json::json!({"error": {"code": -32603, "message": "lookup timed out"}});
    for first in [status(false), processed, failure] {
        let (wallet, asked) = recovery_wallet(vec![first, status(true)], 99);
        assert_eq!(
            reconcile(&wallet.client, Signature::from([3; 64]), Some(100), QUICK),
            Ok(5)
        );
        assert_eq!(
            asked
                .lock()
                .unwrap()
                .iter()
                .filter(|method| *method == "getSignatureStatuses")
                .count(),
            2
        );
    }
}

#[test]
fn inconclusive_history_remains_unknown() {
    let mut processed = status(true);
    processed["result"]["value"][0]["confirmationStatus"] = "processed".into();
    let failure = serde_json::json!({"error": {"code": -32603, "message": "lookup timed out"}});
    for (status, height, message) in [
        (status(false), 101, "not found"),
        (status(false), 99, "not found"),
        (processed, 99, "not confirmed"),
        (failure, 99, "lookup timed out"),
    ] {
        let (wallet, _) = recovery_wallet(vec![status], height);
        assert!(matches!(
            wallet.wait_for_transaction(Signature::from([3; 64]).to_string(), Some(100)),
            Err(WalletError::TransactionOutcomeUnknown { message: actual, .. }) if actual.contains(message)
        ));
    }
}

/// A send refused in simulation was never sent and settles at once; one
/// found already processed may have landed and is looked up.
#[test]
fn only_an_already_processed_simulation_is_looked_up() {
    let preflight = |err: &str| {
        let result: solana_rpc_client_api::response::RpcSimulateTransactionResult =
            serde_json::from_str(&format!(r#"{{"err":"{err}"}}"#)).unwrap();
        ClientError::SolanaRpcTransaction {
            operation: "process_transaction",
            source: solana_rpc_client_api::request::RpcError::RpcResponseError {
                code: -32002,
                message: "Transaction simulation failed".into(),
                data: solana_rpc_client_api::request::RpcResponseErrorData::SendTransactionPreflightFailure(result),
            }
            .into(),
        }
    };
    assert!(settles_the_send(&preflight("InsufficientFundsForFee")));
    assert!(settles_the_send(&preflight("BlockhashNotFound")));
    assert!(!settles_the_send(&preflight("AlreadyProcessed")));
    assert!(!settles_the_send(&ClientError::Rpc(
        "connection reset".into()
    )));
}

/// The chain's refusal settles a transaction never sent before. One that may
/// have gone out has the outcome its history shows, and none without it.
#[test]
fn a_refusal_of_a_transaction_sent_before_is_read_from_its_history() {
    let signer = Keypair::new();
    let signed = |pending: &PreparedTransaction| {
        vec![signer.sign_message(&pending.message()).as_ref().to_vec()]
    };
    let sent_before = || {
        let pending = unsigned(&signer);
        pending.sent.mark();
        pending
    };

    let (wallet, asked) = rpc_wallet(&signer, |method| match method {
        "sendTransaction" => refused(),
        _ => status(true),
    });
    let pending = unsigned(&signer);
    let error = wallet.submit(&pending, signed(&pending)).unwrap_err();
    assert!(
        matches!(&error, WalletError::Client { message } if message.contains("Blockhash")),
        "{error:?}"
    );
    assert_eq!(*asked.lock().unwrap(), ["sendTransaction"]);
    let pending = sent_before();
    wallet
        .submit(&pending, signed(&pending))
        .expect("the earlier send landed");

    let failure = serde_json::json!({"error": {"code": -32603, "message": "lookup timed out"}});
    for history in [status(false), failure] {
        let (wallet, _) = rpc_wallet(&signer, move |method| match method {
            "sendTransaction" => refused(),
            _ => history.clone(),
        });
        let spend = wallet.reserve(sent_before(), vec![[1; 32]]).unwrap();
        assert!(matches!(
            wallet.submit(&spend, signed(&spend)),
            Err(WalletError::TransactionOutcomeUnknown { .. })
        ));
        assert_eq!(wallet.reservations().reserved.len(), 1);
    }
}

/// A spend of a UTXO the chain already spent fails as such, at once: the
/// node refused it, so it cannot have landed.
#[test]
fn a_spent_utxo_is_utxos_already_spent() {
    let signer = Keypair::new();
    let (wallet, asked) = rpc_wallet(&signer, |method| match method {
        "sendTransaction" => nullifier_queued(),
        _ => status(true),
    });
    let pending = unsigned(&signer);
    let signatures = vec![signer.sign_message(&pending.message()).as_ref().to_vec()];
    assert_eq!(
        wallet.submit(&pending, signatures).unwrap_err(),
        WalletError::UtxosAlreadySpent
    );
    assert_eq!(*asked.lock().unwrap(), ["sendTransaction"]);
}

#[test]
fn submit_checks_every_signature_before_sending() {
    let signer = Keypair::new();
    let mut wallet = open(&signer).unwrap();
    let pending = || unsigned(&signer);
    assert_eq!(pending().signers(), vec![signer.pubkey().to_string()]);
    let valid = signer.sign_message(&pending().message());
    let wrong_signer = Keypair::new().sign_message(&pending().message());
    let count = |got| WalletError::SignatureCountMismatch { expected: 1, got };
    for (signatures, expected) in [
        (vec![], count(0)),
        (vec![valid.as_ref().to_vec(); 2], count(2)),
        (
            vec![wrong_signer.as_ref().to_vec()],
            WalletError::SignatureInvalid,
        ),
        (
            vec![valid.as_ref()[..63].to_vec()],
            WalletError::SignatureInvalid,
        ),
    ] {
        assert_eq!(wallet.submit(&pending(), signatures).err(), Some(expected));
    }
    // A valid signature gets as far as the transport, which answers
    // neither the send nor the lookups after it.
    wallet.settings.send_lookup = QUICK;
    let error = wallet
        .submit(&pending(), vec![valid.as_ref().to_vec()])
        .unwrap_err();
    assert!(
        matches!(error, WalletError::TransactionOutcomeUnknown { .. }),
        "{error:?}"
    );
}

#[test]
fn a_signed_transaction_keeps_an_empty_slot_for_a_signer_without_a_signature() {
    let signer = Keypair::new();
    let sponsor = Keypair::new();
    // A message the sponsor pays for and the account signs beside it.
    let instruction = Instruction {
        program_id: Pubkey::new_unique(),
        accounts: vec![AccountMeta::new_readonly(signer.pubkey(), true)],
        data: vec![1],
    };
    let message = compile_message(
        &sponsor.pubkey(),
        &[instruction],
        Default::default(),
        ComputeBudgetConfig::new(10_000),
    )
    .unwrap();
    let pending = PreparedTransaction {
        message,
        ..unsigned(&sponsor)
    };
    let message = pending.message();
    let by = |signer: &Keypair, message: &[u8]| TransactionSignature {
        signer: signer.pubkey().to_string(),
        signature: signer.sign_message(message).as_ref().to_vec(),
    };

    let wire = pending
        .signed_transaction(vec![by(&signer, &message)])
        .unwrap();
    let transaction: VersionedTransaction = wincode::deserialize(&wire).unwrap();
    assert_eq!(transaction.message.serialize(), message);
    assert_eq!(transaction.signatures[0], Signature::default());
    assert!(transaction.signatures[1].verify(signer.pubkey().as_ref(), &message));

    // A signature of other bytes, and one of an account that does not sign.
    assert_eq!(
        pending.signed_transaction(vec![by(&signer, b"another message")]),
        Err(WalletError::SignatureInvalid)
    );
    let stranger = pending.signed_transaction(vec![by(&Keypair::new(), &message)]);
    assert!(
        matches!(stranger, Err(WalletError::Client { .. })),
        "{stranger:?}"
    );
}

#[test]
fn confirm_accepts_only_the_fee_payer_signature() {
    let signer = Keypair::new();
    let mut wallet = open(&signer).unwrap();
    wallet.settings.send_lookup = QUICK;
    let pending = unsigned(&signer);
    let other = Keypair::new().sign_message(&pending.message());
    for signature in ["not-a-signature".to_string(), other.to_string()] {
        assert_eq!(
            wallet.confirm(&pending, signature).err(),
            Some(WalletError::SignatureInvalid)
        );
    }
    // The fee payer's signature gets as far as the transport.
    let signature = signer.sign_message(&pending.message()).to_string();
    let error = wallet.confirm(&pending, signature).unwrap_err();
    assert_ne!(error, WalletError::SignatureInvalid);
}

#[test]
fn waits_for_a_transaction_by_its_signature() {
    let mut wallet = open(&Keypair::new()).unwrap();
    wallet.settings.send_lookup = QUICK;
    assert_eq!(
        wallet
            .wait_for_transaction("not-a-signature".to_string(), None)
            .unwrap_err(),
        WalletError::SignatureInvalid
    );
    // A real signature gets as far as the transport, which answers no
    // lookup.
    let error = wallet
        .wait_for_transaction(Signature::default().to_string(), Some(100))
        .unwrap_err();
    assert!(
        matches!(error, WalletError::TransactionOutcomeUnknown { .. }),
        "{error:?}"
    );

    // Missing history does not prove that an old transaction never landed.
    let signer = Keypair::new();
    let (wallet, _) = rpc_wallet(&signer, |method| match method {
        "getBlockHeight" => serde_json::json!({"result": 10}),
        _ => status(false),
    });
    assert!(matches!(
        wallet.wait_for_transaction(Signature::default().to_string(), Some(5)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
}

#[test]
fn recovers_a_success_missing_from_the_recent_status_cache() {
    let signature = Signature::from([3; 64]);
    let (mut wallet, asked) =
        rpc_wallet_asked(
            &Keypair::new(),
            config(),
            move |method, params| match method {
                "getSignatureStatuses" => {
                    assert_eq!(params[0], serde_json::json!([signature.to_string()]));
                    status(params[1]["searchTransactionHistory"] == true)
                }
                "getBlockHeight" => serde_json::json!({"result": 10}),
                "getShieldedTransactionsBySignature" => indexed(Some(signature)),
                _ => panic!("unexpected request: {method}"),
            },
        );
    wallet.settings.send_lookup = QUICK;
    assert_eq!(
        wallet.wait_for_transaction(signature.to_string(), Some(5)),
        Ok(())
    );
    assert_eq!(
        *asked.lock().unwrap(),
        ["getSignatureStatuses", "getShieldedTransactionsBySignature"]
    );
}

#[test]
fn historical_failure_takes_precedence_over_indexed_events() {
    let signature = Signature::from([3; 64]);
    let (wallet, asked) = rpc_wallet_asked(&Keypair::new(), config(), move |method, params| {
        assert_eq!(method, "getSignatureStatuses");
        assert_eq!(params[1]["searchTransactionHistory"], true);
        let mut failed = status(true);
        failed["result"]["value"][0]["err"] = "InsufficientFundsForFee".into();
        failed["result"]["value"][0]["status"] =
            serde_json::json!({"Err": "InsufficientFundsForFee"});
        failed
    });
    assert!(
        matches!(wallet.wait_for_transaction(signature.to_string(), Some(5)),
            Err(WalletError::Client { message }) if message.contains("Insufficient funds for fee")
        )
    );
    assert_eq!(*asked.lock().unwrap(), ["getSignatureStatuses"]);
}

/// The indexer has what its operator says it has: only the RPC's confirmed
/// status settles a transaction.
#[test]
fn an_indexers_event_does_not_settle_a_transaction() {
    let signature = Signature::from([3; 64]);
    for history in [
        status(false),
        serde_json::json!({"error": {"code": -32603, "message": "history unavailable"}}),
    ] {
        let (mut wallet, _) = rpc_wallet(&Keypair::new(), move |method| match method {
            "getSignatureStatuses" => history.clone(),
            "getBlockHeight" => serde_json::json!({"result": 10}),
            "getShieldedTransactionsBySignature" => indexed(Some(signature)),
            _ => panic!("unexpected request: {method}"),
        });
        wallet.settings.send_lookup = QUICK;
        assert!(matches!(
            wallet.wait_for_transaction(signature.to_string(), Some(5)),
            Err(WalletError::TransactionOutcomeUnknown { .. })
        ));
    }
}

#[test]
fn historical_success_still_waits_for_indexing() {
    let signature = Signature::from([3; 64]);
    let (mut wallet, asked) = rpc_wallet(&Keypair::new(), |method| match method {
        "getSignatureStatuses" => status(true),
        "getShieldedTransactionsBySignature" => indexed(None),
        _ => panic!("unexpected request: {method}"),
    });
    wallet.settings.send_lookup = QUICK;
    assert_eq!(
        wallet.wait_for_transaction(signature.to_string(), Some(5)),
        Err(WalletError::TransactionNotIndexed {
            signature: signature.to_string(),
            message: ClientError::IndexerTimeout.to_string(),
        })
    );
    let asked = asked.lock().unwrap();
    assert_eq!(
        asked
            .iter()
            .filter(|method| *method == "getSignatureStatuses")
            .count(),
        1
    );
    assert_eq!(
        asked
            .iter()
            .filter(|method| *method == "getShieldedTransactionsBySignature")
            .count(),
        QUICK.num_retries as usize + 1
    );
}

#[test]
fn a_transaction_never_seen_without_its_height_is_unknown() {
    let (wallet, asked) = recovery_wallet(vec![status(false)], 1_000);
    assert!(matches!(
        wallet.wait_for_transaction(Signature::from([3; 64]).to_string(), None),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(
        asked
            .lock()
            .unwrap()
            .iter()
            .filter(|method| *method == "getSignatureStatuses")
            .count(),
        QUICK.num_retries as usize + 1
    );
}

/// A refusal releases UTXOs. Missing history leaves reservations alone,
/// through both `submit` and `confirm`.
#[test]
fn a_failed_send_releases_its_utxos_unless_the_outcome_is_unknown() {
    let signer = Keypair::new();
    let internal = || serde_json::json!({"error": {"code": -32603, "message": "Internal error"}});
    let spend = |wallet: &Wallet| {
        let pending = PreparedTransaction {
            operation: Operation::Spend {
                mint: None,
                payments: Vec::new(),
                created_token_accounts: Vec::new(),
            },
            last_valid_block_height: 5,
            ..unsigned(&signer)
        };
        wallet.reserve(pending, vec![[1; 32]]).unwrap()
    };
    let signed = |pending: &PreparedTransaction| {
        vec![signer.sign_message(&pending.message()).as_ref().to_vec()]
    };
    let held = |wallet: &Wallet| wallet.reservations().reserved.len();

    let (wallet, _) = rpc_wallet(&signer, |method| match method {
        "sendTransaction" => nullifier_queued(),
        _ => status(true),
    });
    let pending = spend(&wallet);
    assert_eq!(held(&wallet), 1);
    assert_eq!(
        wallet.submit(&pending, signed(&pending)).unwrap_err(),
        WalletError::UtxosAlreadySpent
    );
    assert_eq!(held(&wallet), 0, "refused: the UTXOs are free");

    let expired = move |method: &str| match method {
        "sendTransaction" => internal(),
        "getBlockHeight" => serde_json::json!({"result": 10}),
        _ => status(false),
    };
    let (wallet, _) = rpc_wallet(&signer, expired);
    let pending = spend(&wallet);
    assert!(matches!(
        wallet.submit(&pending, signed(&pending)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(
        held(&wallet),
        1,
        "expired with missing history: the outcome is unknown"
    );

    let (wallet, _) = rpc_wallet(&signer, expired);
    let pending = spend(&wallet);
    let signature = signer.sign_message(&pending.message()).to_string();
    assert!(matches!(
        wallet.confirm(&pending, signature),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(held(&wallet), 1, "missing history after the app sent it");

    let (mut wallet, _) = rpc_wallet(&signer, move |_| internal());
    wallet.settings.send_lookup = QUICK;
    let pending = spend(&wallet);
    assert!(matches!(
        wallet.submit(&pending, signed(&pending)),
        Err(WalletError::TransactionOutcomeUnknown { .. })
    ));
    assert_eq!(held(&wallet), 1, "unknown: the UTXOs stay reserved");
}

/// A spend that went out with two blockhashes frees its UTXOs once the chain
/// ran and refused both: the refusal of one leaves the other open.
#[test]
fn a_spend_frees_its_utxos_once_the_chain_refused_every_blockhash_it_went_out_with() {
    let signer = Keypair::new();
    let (wallet, _) = rpc_wallet(&signer, |method| match method {
        "getBlockHeight" => serde_json::json!({"result": 1}),
        _ => {
            let mut failed = status(true);
            failed["result"]["value"][0]["err"] = "InsufficientFundsForFee".into();
            failed["result"]["value"][0]["status"] =
                serde_json::json!({"Err": "InsufficientFundsForFee"});
            failed
        }
    });
    let first = wallet.reserve(unsigned(&signer), vec![[1; 32]]).unwrap();
    let mut second = unsigned(&signer);
    second.message.set_recent_blockhash([8; 32].into());
    second.sent = send_state(&second.message);
    let second = wallet.reserve_again(&first, second).unwrap();
    let sent = |pending: &PreparedTransaction| {
        let signature = signer.sign_message(&pending.message()).to_string();
        let outcome = wallet.confirm(pending, signature);
        assert!(
            matches!(&outcome, Err(WalletError::Client { message }) if message.contains("fee")),
            "{outcome:?}"
        );
        wallet.reservations().reserved.len()
    };
    second.sent.mark();
    assert_eq!(sent(&first), 1, "the second may still land");
    assert_eq!(sent(&second), 0);
}

/// A deposit signed and never sent, which the indexer claims to have.
#[test]
fn an_indexers_event_does_not_confirm_a_transaction_never_sent() {
    let signer = Keypair::new();
    let (mut wallet, _) = rpc_wallet_asked(&signer, config(), |method, params| match method {
        "getLatestBlockhash" => latest_blockhash(),
        "getSignatureStatuses" => status(false),
        "getShieldedTransactionsBySignature" => {
            let signature = params["txSignature"].as_str().unwrap().parse().unwrap();
            indexed(Some(signature))
        }
        "getBlockHeight" => serde_json::json!({"result": 10}),
        _ => panic!("unexpected request {method}"),
    });
    wallet.settings.send_lookup = QUICK;
    let pending = wallet.prepare_deposit(None, 100, None).unwrap();
    let signature = signer.sign_message(&pending.message());
    let outcome = wallet.confirm(&pending, signature.to_string());
    assert!(
        matches!(outcome, Err(WalletError::TransactionOutcomeUnknown { .. })),
        "{outcome:?}"
    );
}

/// A send whose response was lost, sent again past its blockhash: the
/// refusal of the second says nothing of the first.
#[test]
fn a_retry_refused_for_its_blockhash_leaves_the_first_send_unknown() {
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let attempts = AtomicUsize::new(0);
    let signer = Keypair::new();
    let (wallet, _) = rpc_wallet(&signer, move |m| match m {
        "getLatestBlockhash" => latest_blockhash(),
        "getBlockHeight" => json!({"result": 10}),
        "sendTransaction" if attempts.fetch_add(1, Ordering::Relaxed) == 0 => {
            json!({"error": {"code": -32603, "message": "lost response"}})
        }
        "sendTransaction" => refused(),
        "getSignatureStatuses" => status(false),
        "getShieldedTransactionsBySignature" => {
            json!({"error": {"code": -32603, "message": "unavailable"}})
        }
        _ => panic!("unexpected request {m}"),
    });
    let pending = wallet.prepare_deposit(None, 100, None).unwrap();
    for _ in 0..2 {
        let signed = signer.sign_message(&pending.message());
        let result = wallet.submit(&pending, vec![signed.as_ref().to_vec()]);
        assert!(
            matches!(result, Err(WalletError::TransactionOutcomeUnknown { .. })),
            "{result:?}"
        );
    }
}

/// The RPC's refusal of a send for its blockhash.
fn refused() -> serde_json::Value {
    serde_json::json!({"error": {
        "code": -32002,
        "message": "Transaction simulation failed: Blockhash not found",
        "data": {
            "err": "BlockhashNotFound",
            "logs": [], "accounts": null, "unitsConsumed": 0,
            "returnData": null, "innerInstructions": null
        }
    }})
}

/// The blockhash the RPC gives every prepared transaction.
fn latest_blockhash() -> serde_json::Value {
    serde_json::json!({"result": {"context": {"slot": 1}, "value": {
        "blockhash": "11111111111111111111111111111111", "lastValidBlockHeight": 9,
    }}})
}

/// A wallet whose RPC refuses every send for its blockhash and has no
/// history of any signature.
fn refusing_wallet() -> (Wallet, Keypair) {
    let signer = Keypair::new();
    let (wallet, _) = rpc_wallet(&signer, |method| match method {
        "getLatestBlockhash" => latest_blockhash(),
        "getBlockHeight" => serde_json::json!({"result": 10}),
        "sendTransaction" => refused(),
        "getSignatureStatuses" => status(false),
        _ => panic!("unexpected request {method}"),
    });
    (wallet, signer)
}

/// What a refused `submit` of `pending` says.
fn refused_submit(wallet: &Wallet, signer: &Keypair, pending: &PreparedTransaction) -> WalletError {
    let signature = signer.sign_message(&pending.message());
    wallet
        .submit(pending, vec![signature.as_ref().to_vec()])
        .unwrap_err()
}

/// A transaction the application may have sent itself keeps an unknown
/// outcome when the chain refuses the wallet's send of it.
#[test]
fn a_refused_send_of_a_transaction_the_application_sent_is_unknown() {
    let (wallet, signer) = refusing_wallet();
    let unknown = |error| matches!(error, WalletError::TransactionOutcomeUnknown { .. });
    let signature = |pending: &PreparedTransaction| signer.sign_message(&pending.message());

    let never_sent = wallet.prepare_deposit(None, 100, None).unwrap();
    assert!(!unknown(refused_submit(&wallet, &signer, &never_sent)));
    assert!(!unknown(refused_submit(&wallet, &signer, &never_sent)));

    let confirmed = wallet.prepare_deposit(None, 101, None).unwrap();
    let outcome = wallet.confirm(&confirmed, signature(&confirmed).to_string());
    assert!(unknown(outcome.unwrap_err()));
    assert!(unknown(refused_submit(&wallet, &signer, &confirmed)));

    let signed = wallet.prepare_deposit(None, 102, None).unwrap();
    let by_signer = TransactionSignature {
        signer: signer.pubkey().to_string(),
        signature: signature(&signed).as_ref().to_vec(),
    };
    signed.signed_transaction(vec![by_signer]).unwrap();
    assert!(unknown(refused_submit(&wallet, &signer, &signed)));
}

/// One message is one transaction: prepared again, refreshed to the same
/// blockhash or restored, it may have gone out as soon as any of them may,
/// in any wallet of the process and whether or not that one is still held.
#[test]
fn the_transactions_of_one_message_share_what_was_sent() {
    let (wallet, signer) = refusing_wallet();
    let unknown = |pending: &PreparedTransaction| {
        let error = refused_submit(&wallet, &signer, pending);
        matches!(error, WalletError::TransactionOutcomeUnknown { .. })
    };
    let by_signer = |pending: &PreparedTransaction| TransactionSignature {
        signer: signer.pubkey().to_string(),
        signature: signer.sign_message(&pending.message()).as_ref().to_vec(),
    };
    let original = wallet.prepare_deposit(None, 100, None).unwrap();
    let again = wallet.prepare_deposit(None, 100, None).unwrap();
    let refreshed = wallet.refresh(&original).unwrap();
    for same in [&again, &refreshed] {
        assert_eq!(same.message(), original.message());
        assert!(!unknown(same));
    }
    let signature = signer.sign_message(&original.message());
    assert!(wallet.confirm(&original, signature.to_string()).is_err());
    assert!(unknown(&again) && unknown(&refreshed));

    // A restored transaction may have been sent before the restart.
    let saved = wallet.prepare_deposit(None, 101, None).unwrap();
    let snapshot = wallet.export_prepared_transaction(&saved).unwrap();
    let restored = wallet.restore_prepared_transaction(snapshot).unwrap();
    assert!(unknown(&wallet.refresh(&restored).unwrap()) && unknown(&saved));

    // One handed out for sending, and no longer held.
    let dropped = wallet.prepare_deposit(None, 102, None).unwrap();
    dropped
        .signed_transaction(vec![by_signer(&dropped)])
        .unwrap();
    drop(dropped);
    assert!(unknown(&wallet.prepare_deposit(None, 102, None).unwrap()));

    // One the application sent, which the account's earlier wallet prepared.
    let (earlier, _) = rpc_wallet(&signer, |_| latest_blockhash());
    let old = earlier.prepare_deposit(None, 103, None).unwrap();
    drop(earlier);
    let signature = signer.sign_message(&old.message());
    assert!(wallet.confirm(&old, signature.to_string()).is_err());
    assert!(unknown(&wallet.prepare_deposit(None, 103, None).unwrap()));
}

/// A send waits for another send of the transaction, and then knows of it.
#[test]
fn a_send_waits_for_another_send_of_the_transaction() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    let (arrived, at_rpc) = mpsc::channel();
    let first = AtomicBool::new(true);
    let signer = Keypair::new();
    let (wallet, _) = rpc_wallet_asked(&signer, config(), move |method, params| match method {
        "getLatestBlockhash" => latest_blockhash(),
        // The first send lands, and its response is lost after a while.
        "sendTransaction" if first.swap(false, Ordering::SeqCst) => {
            arrived.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            serde_json::json!({"error": {"code": -32603, "message": "lost response"}})
        }
        "sendTransaction" => refused(),
        "getSignatureStatuses" => status(true),
        "getShieldedTransactionsBySignature" => indexed(Some(
            params["txSignature"].as_str().unwrap().parse().unwrap(),
        )),
        _ => panic!("unexpected request {method}"),
    });
    let pending = wallet.prepare_deposit(None, 100, None).unwrap();
    let signature = signer.sign_message(&pending.message());
    let send = || wallet.submit(&pending, vec![signature.as_ref().to_vec()]);
    std::thread::scope(|scope| {
        let ongoing = scope.spawn(send);
        at_rpc.recv_timeout(Duration::from_secs(3)).unwrap();
        let other = send();
        assert_eq!(other, Ok(ongoing.join().unwrap().unwrap()));
    });
}

/// The indexer has a transaction once it has it in the slot the RPC
/// confirmed it in, however the wallet came to wait for it.
#[test]
fn the_indexer_has_a_transaction_only_in_its_confirmed_slot() {
    use std::sync::OnceLock;
    let signer = Keypair::new();
    let sent = Arc::new(OnceLock::new());
    let accepted = Arc::clone(&sent);
    let (mut wallet, _) = rpc_wallet_asked(&signer, config(), move |method, params| match method {
        "getLatestBlockhash" => latest_blockhash(),
        "sendTransaction" => serde_json::json!({"result": accepted.get().unwrap()}),
        // Confirmed in slot 5.
        "getSignatureStatuses" => status(true),
        "getShieldedTransactionsBySignature" => {
            let signature = params["txSignature"].as_str().unwrap().parse().unwrap();
            let mut page = indexed(Some(signature));
            page["result"]["context"]["slot"] = 4.into();
            page["result"]["transactions"][0]["transaction"]["slot"] = 4.into();
            page
        }
        _ => panic!("unexpected request {method}"),
    });
    wallet.settings.send_lookup = QUICK;
    let pending = wallet.prepare_deposit(None, 100, None).unwrap();
    let signature = signer.sign_message(&pending.message());
    sent.set(signature.to_string()).unwrap();
    let outcomes = [
        wallet.wait_for_transaction(signature.to_string(), None),
        wallet.confirm(&pending, signature.to_string()),
        wallet
            .submit(&pending, vec![signature.as_ref().to_vec()])
            .map(drop),
    ];
    for outcome in outcomes {
        assert!(
            matches!(outcome, Err(WalletError::TransactionNotIndexed { .. })),
            "{outcome:?}"
        );
    }
}

/// A send the RPC confirmed is settled by that status, landed or run and
/// refused: history is not asked, even for a transaction sent before.
#[test]
fn a_confirmed_send_does_not_read_history() {
    use std::sync::OnceLock;
    let execution_error = serde_json::json!({"InstructionError": [0, {"Custom": 42}]});
    for failure in [None, Some(execution_error)] {
        let signer = Keypair::new();
        let sent = Arc::new(OnceLock::new());
        let accepted = Arc::clone(&sent);
        let refused = failure.clone();
        let (mut wallet, _) =
            rpc_wallet_asked(&signer, config(), move |method, params| match method {
                "sendTransaction" => serde_json::json!({"result": accepted.get().unwrap()}),
                "getSignatureStatuses" if params[1]["searchTransactionHistory"] == true => {
                    panic!("history was read")
                }
                "getSignatureStatuses" => {
                    let mut confirmed = status(true);
                    if let Some(error) = &refused {
                        confirmed["result"]["value"][0]["err"] = error.clone();
                        confirmed["result"]["value"][0]["status"] =
                            serde_json::json!({"Err": error});
                    }
                    confirmed
                }
                "getShieldedTransactionsBySignature" => indexed(Some(
                    params["txSignature"].as_str().unwrap().parse().unwrap(),
                )),
                _ => panic!("unexpected request {method}"),
            });
        wallet.settings.send_lookup = QUICK;
        let spend = PreparedTransaction {
            operation: Operation::Spend {
                mint: None,
                payments: Vec::new(),
                created_token_accounts: Vec::new(),
            },
            spends: vec![[1; 32]],
            last_valid_block_height: 9,
            ..unsigned(&signer)
        };
        // Restored: it may have been sent before.
        let snapshot = wallet.export_prepared_transaction(&spend).unwrap();
        let restored = wallet.restore_prepared_transaction(snapshot).unwrap();
        let signature = signer.sign_message(&restored.message());
        sent.set(signature.to_string()).unwrap();
        let outcome = wallet.submit(&restored, vec![signature.as_ref().to_vec()]);
        match failure {
            None => assert_eq!(outcome, Ok(signature.to_string())),
            Some(_) => assert!(
                matches!(outcome, Err(WalletError::Client { .. })),
                "{outcome:?}"
            ),
        }
        assert!(wallet.reservations().reserved.is_empty());
    }
}

/// What is known of sending a message lasts while a prepared transaction of
/// it does, and after it may have gone out for as long as its blockhash can
/// be prepared again.
#[test]
fn what_is_known_of_a_send_is_kept_while_it_can_be_sent() {
    use crate::submission::Sends;
    use std::time::Instant;
    let message = unsigned(&Keypair::new()).message;
    let mut sends = Sends::new();
    let start = Instant::now();
    let later = start + Duration::from_secs(600);

    // Never sent: gone with its prepared transaction.
    let unsent = sends.of(&message, start);
    let again = sends.of(&message, later);
    assert!(Arc::ptr_eq(&unsent, &again));
    drop((unsent, again));
    assert_eq!(sends.known(later), 0);

    // It may have gone out: known without one, then forgotten.
    let sent = sends.of(&message, start);
    sends.keep(Arc::clone(&sent), start);
    drop(sent);
    assert_eq!(sends.known(start + Duration::from_secs(60)), 1);
    assert_eq!(sends.known(later), 0);
}
