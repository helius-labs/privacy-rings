use super::*;

#[test]
fn a_merge_expires_ten_minutes_after_it_is_prepared() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expiry = merge_expiry();
    assert!(
        (now + 600..=now + 601).contains(&expiry),
        "{expiry} vs {now}"
    );
}

/// A prepared transaction pays the priority fee its call names, or else
/// the config's, in its v1 header, and keeps it through `refresh`.
#[test]
fn a_transaction_pays_the_priority_fee_its_call_or_the_config_names() {
    let signer = Keypair::new();
    let blockhash = |method: &str| match method {
        "getLatestBlockhash" => serde_json::json!({"result": {
            "context": {"slot": 1},
            "value": {
                "blockhash": "11111111111111111111111111111111",
                "lastValidBlockHeight": 9
            }
        }}),
        _ => serde_json::json!({"error": {"code": -32603, "message": "unexpected"}}),
    };
    let fee_in_header = |pending: &PreparedTransaction| {
        let VersionedMessage::V1(message) =
            wincode::deserialize::<VersionedMessage>(&pending.message()).expect("a message")
        else {
            panic!("not a v1 message");
        };
        message.config.priority_fee
    };

    let (wallet, _) = rpc_wallet(&signer, blockhash);
    let pending = wallet.prepare_deposit(None, 100, None).unwrap();
    assert_eq!(pending.priority_fee_lamports(), 0);
    assert_eq!(fee_in_header(&pending), None);

    let config = WalletConfig {
        priority_fee_lamports: Some(5_000),
        ..config()
    };
    let (wallet, _) = rpc_wallet_with(&signer, config, blockhash);
    let pending = wallet.prepare_deposit(None, 100, None).unwrap();
    assert_eq!(pending.priority_fee_lamports(), 5_000);
    assert_eq!(fee_in_header(&pending), Some(5_000));
    let named = wallet.prepare_deposit(None, 100, Some(12_000)).unwrap();
    assert_eq!(named.priority_fee_lamports(), 12_000);
    let refreshed = wallet.refresh(&named).unwrap();
    assert_eq!(fee_in_header(&refreshed), Some(12_000));
    let free = wallet.prepare_deposit(None, 100, Some(0)).unwrap();
    assert_eq!(fee_in_header(&free), Some(0));
}

/// A spend past its last valid block height loses its UTXOs to the next
/// spend, and a refresh does not take them back.
#[test]
fn a_refresh_leaves_the_utxos_another_spend_took() {
    let signer = Keypair::new();
    let (wallet, _) = rpc_wallet(&signer, |method| match method {
        "getBlockHeight" => serde_json::json!({"result": 20}),
        _ => serde_json::json!({"result": {
            "context": {"slot": 5}, "value": {
                "blockhash": "11111111111111111111111111111111", "lastValidBlockHeight": 250
            }
        }}),
    });
    let prepared = |id, payer: &Keypair, until| {
        let pending = PreparedTransaction {
            id,
            ..unsigned(payer)
        };
        wallet.reserve_until(pending, vec![[1; 32]], until).unwrap()
    };
    let expired = prepared(1, &signer, 10);
    let next = prepared(2, &Keypair::new(), 100);
    assert!(matches!(
        wallet.refresh(&expired),
        Err(WalletError::Client { message }) if message.contains("another prepared transaction")
    ));
    wallet.release(&next);
    let refreshed = wallet.refresh(&expired).unwrap();
    assert_eq!(refreshed.last_valid_block_height(), 250);
    assert_eq!(wallet.reserved().unwrap(), reserved(&[1]));
}

/// A reservation without an end takes no block height to read, and one that
/// expires takes the last read with it.
#[test]
fn the_block_height_is_read_only_for_reservations_that_expire() {
    let signer = Keypair::new();
    let (mut wallet, asked) = rpc_wallet(&signer, |_| serde_json::json!({"result": 20}));
    hold(&mut wallet, Vec::new());
    let reserve = |id: u8, until| {
        let pending = PreparedTransaction {
            id: id.into(),
            ..unsigned(&Keypair::new())
        };
        wallet
            .reserve_until(pending, vec![[id; 32]], until)
            .unwrap();
    };
    reserve(1, u64::MAX);
    assert_eq!(wallet.reserved().unwrap(), reserved(&[1]));
    assert!(asked.lock().unwrap().is_empty());
    assert!(wallet.recent().utxos.is_some());

    reserve(2, 10);
    assert_eq!(wallet.reserved().unwrap(), reserved(&[1]));
    assert_eq!(*asked.lock().unwrap(), ["getBlockHeight"]);
    assert!(
        wallet.recent().utxos.is_none(),
        "a read from before the expiry may hold what it spent"
    );
}

/// No RPC takes a message past 4,096 bytes: it is refused when prepared.
#[test]
fn a_spend_past_the_transaction_limits_is_refused() {
    let payer = Pubkey::new_unique();
    let message = |data: usize| {
        let instruction = Instruction {
            program_id: Pubkey::new_unique(),
            accounts: vec![],
            data: vec![0; data],
        };
        compile_message(
            &payer,
            &[instruction],
            Default::default(),
            ComputeBudgetConfig::new(10_000),
        )
        .unwrap()
    };
    assert_eq!(check_size(&message(3_000)), Ok(()));
    assert!(matches!(
        check_size(&message(4_096)),
        Err(WalletError::Client { message }) if message.contains("transaction limits")
    ));
}

/// The fee goes into a built message, a proved one included, and changes
/// nothing else of it.
#[test]
fn the_priority_fee_changes_only_the_header() {
    let wallet = open(&Keypair::new()).unwrap();
    let built = compile_message(
        &wallet.owner,
        &[set_merge_encryption_instruction(
            wallet.owner,
            MergeEncryptionScheme::PoseidonCtrV1,
        )],
        Default::default(),
        ComputeBudgetConfig::new(450_000),
    )
    .unwrap();
    let priced = wallet
        .settings
        .with_priority_fee(built.clone(), Some(7))
        .unwrap();
    let (VersionedMessage::V1(built), VersionedMessage::V1(priced)) = (built, priced) else {
        panic!("not v1 messages");
    };
    assert_eq!(priced.config.priority_fee, Some(7));
    assert_eq!(priced.config.compute_unit_limit, Some(450_000));
    assert_eq!(
        v1::Message {
            config: built.config.with_priority_fee(7),
            ..built.clone()
        },
        priced
    );
    assert_eq!(
        wallet
            .settings
            .with_priority_fee(VersionedMessage::V1(built.clone()), None)
            .unwrap(),
        VersionedMessage::V1(built)
    );
}

/// The outputs are checked before anything is asked of the network: no
/// outputs, a zero amount and a total past `u64` each fail at once.
#[test]
fn a_spend_checks_its_outputs_before_the_network() {
    let signer = Keypair::new();
    let (wallet, asked) = rpc_wallet(
        &signer,
        |_| serde_json::json!({"error": {"code": -32603, "message": "unexpected"}}),
    );
    let recipient = Keypair::new().pubkey().to_string();
    let spend = |wallet: &Wallet, outputs| {
        wallet
            .prepare_spend(outputs, None, None, None)
            .err()
            .expect("fails before the network")
    };
    assert_eq!(spend(&wallet, vec![]), WalletError::NoPayments);
    assert_eq!(
        spend(&wallet, vec![private(&recipient, 1), public(&recipient, 0)]),
        WalletError::AmountZero
    );
    let overflow = spend(
        &wallet,
        vec![private(&recipient, u64::MAX), public(&recipient, 1)],
    );
    assert!(
        matches!(&overflow, WalletError::Client { message } if message.contains("overflow")),
        "{overflow:?}"
    );
    assert!(asked.lock().unwrap().is_empty());
}

/// Private outputs and the change take the proof's output slots, public
/// outputs none; the slots pick the widest keys, and with them the UTXOs
/// a spend can take.
#[test]
fn private_outputs_and_the_change_take_the_proof_slots() {
    let recipient = Pubkey::new_unique().to_string();
    let slots = |payments: &[Payment]| proof_outputs(payments);
    assert_eq!(slots(&[public(&recipient, 1)]), 2);
    assert_eq!(slots(&[public(&recipient, 1), public(&recipient, 1)]), 2);
    assert_eq!(slots(&[private(&recipient, 1)]), 2);
    assert_eq!(slots(&[private(&recipient, 1), public(&recipient, 1)]), 2);
    assert_eq!(slots(&[private(&recipient, 1), private(&recipient, 1)]), 3);
    assert_eq!(
        slots(&[
            public(&recipient, 1),
            private(&recipient, 1),
            private(&recipient, 1),
            private(&recipient, 1),
        ]),
        4
    );
    // One private output and change: the 2-output keys, up to the SDK's
    // cap. Two or three: the 4-output keys, which stop at 24 UTXOs.
    assert_eq!(max_spend_inputs(2), MAX_SPEND_INPUTS);
    assert_eq!(max_spend_inputs(3), 24);
    assert_eq!(max_spend_inputs(4), 24);
    assert_eq!(max_spend_inputs(5), 16);
    assert_eq!(max_spend_inputs(9), 8);
    assert!(canonical_shape(24, 3).is_ok());
    assert!(canonical_shape(25, 3).is_err());
}

#[test]
fn rejects_malformed_keys_before_the_network() {
    let wallet = open(&Keypair::new()).unwrap();
    let recipient = Keypair::new().pubkey().to_string();
    let bad = "not-a-pubkey".to_string();
    let invalid = Some(WalletError::InvalidPubkey { value: bad.clone() });
    let error = |result: Result<PreparedTransaction, WalletError>| result.err();
    assert_eq!(
        error(wallet.prepare_spend(vec![private(&bad, 1)], None, None, None)),
        invalid
    );
    assert_eq!(
        error(wallet.prepare_spend(vec![public(&bad, 1)], None, None, None)),
        invalid
    );
    assert_eq!(
        error(wallet.prepare_spend(vec![private(&recipient, 1)], None, Some(bad), None)),
        invalid
    );
}

/// A wallet, a registered wallet it can pay privately, and the requests it
/// sends.
fn spender(proof: Proved) -> (Wallet, Wallet, Requests) {
    spender_on(None, proof)
}

/// [`spender`] on the prover wire `wire`.
fn spender_on(wire: Option<ProverWire>, proof: Proved) -> (Wallet, Wallet, Requests) {
    let recipient = open(&Keypair::new()).unwrap();
    let record = registered(&recipient, MERGING_OFF);
    let config = WalletConfig {
        prover_wire: wire,
        ..config()
    };
    let (wallet, requests) =
        proving_wallet_over(config, &Keypair::new(), [record], proof, witnesses);
    (wallet, recipient, requests)
}

/// The amounts of the UTXOs a private payment of `amount` asks the prover
/// to spend, or why it asks nothing.
fn inputs_of(
    wallet: &Wallet,
    recipient: &Wallet,
    amount: u64,
    requests: &Requests,
) -> Result<Vec<u64>, WalletError> {
    requests.lock().unwrap().clear();
    let payments = vec![private(&recipient.owner.to_string(), amount)];
    let failure = wallet.prepare_spend(payments, None, None, None).err();
    match proof_requests(requests).pop() {
        Some((_, witness)) => Ok(amounts(&witness["inputs"])),
        None => Err(failure.expect("no proof, no transaction")),
    }
}

/// A field element as a witness writes it.
fn field(bytes: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(bytes).trim_start_matches('0'))
}

#[test]
fn a_spend_asks_the_prover_for_its_largest_utxos_its_payments_and_the_change() {
    let (mut wallet, recipient, requests) = spender(OTHER_PROOF);
    hold_sol(&mut wallet, &[20, 50, 30]);
    let to = recipient.owner.to_string();
    let payments = vec![private(&to, 60), public(&to, 5)];
    assert_eq!(
        wallet.prepare_spend(payments, None, None, None).err(),
        Some(WalletError::ProofInvalid)
    );
    let (route, witness) = proof_requests(&requests).pop().unwrap();
    assert_eq!(route, "/prove/transfer_confidential_2_2");
    assert_eq!(amounts(&witness["inputs"]), [50, 30]);
    // The public payment takes no output: 60 for the recipient, 15 back.
    assert_eq!(amounts(&witness["outputs"]), [60, 15]);
    for (output, owner) in [&recipient, &wallet].into_iter().enumerate() {
        assert_eq!(
            witness["outputs"][output]["nullifierPk"],
            field(&owner.keys.address.nullifier_pubkey)
        );
    }
}

/// Without a proof that verifies there is no transaction, and the UTXOs
/// stay free for the next spend.
#[test]
fn a_spend_without_a_valid_proof_fails_and_reserves_nothing() {
    let failure = |proof: Proved| {
        let (mut wallet, recipient, requests) = spender(proof);
        hold_sol(&mut wallet, &[50]);
        let payments = vec![private(&recipient.owner.to_string(), 40)];
        let failure = wallet.prepare_spend(payments, None, None, None).err();
        assert_eq!(proof_requests(&requests).len(), 1);
        assert!(wallet.reservations().reserved.is_empty());
        failure.expect("no proof, no transaction")
    };
    assert_eq!(failure(OTHER_PROOF), WalletError::ProofInvalid);
    assert_eq!(failure((200, b"{}")), WalletError::ProofMalformed);
    assert_eq!(failure((200, b"no proof")), WalletError::ProofMalformed);
    let refused = failure((500, b"out of memory"));
    assert!(
        matches!(&refused, WalletError::Client { message } if message.contains("out of memory")),
        "{refused:?}"
    );
}

#[test]
fn a_private_payment_to_an_unregistered_account_is_refused_before_the_proof() {
    let (mut wallet, _, requests) = spender(OTHER_PROOF);
    hold_sol(&mut wallet, &[50]);
    let stranger = Pubkey::new_unique().to_string();
    assert_eq!(
        wallet
            .prepare_spend(vec![private(&stranger, 40)], None, None, None)
            .err(),
        Some(WalletError::RecipientNotRegistered {
            recipient: stranger.clone()
        })
    );
    assert!(proof_requests(&requests).is_empty());
    // A public payment needs no registration.
    assert_eq!(
        wallet
            .prepare_spend(vec![public(&stranger, 40)], None, None, None)
            .err(),
        Some(WalletError::ProofInvalid)
    );
}

/// A prepared spend holds its UTXOs until it is released or can no longer
/// land.
#[test]
fn a_spend_selects_around_the_utxos_a_prepared_spend_holds() {
    let (mut wallet, recipient, requests) = spender(OTHER_PROOF);
    let utxos = hold_sol(&mut wallet, &[50, 30]);
    let largest = utxos[0].nullifier;
    let inputs = |wallet: &Wallet, amount| inputs_of(wallet, &recipient, amount, &requests);
    // A prepared spend of the largest UTXO, on a chain at block height 1.
    let prepared = |wallet: &Wallet, until| {
        let pending = PreparedTransaction {
            id: wallet.reservations().next_id(),
            ..unsigned(&Keypair::new())
        };
        wallet.reserve_until(pending, vec![largest], until).unwrap()
    };

    let held = prepared(&wallet, 5);
    assert_eq!(inputs(&wallet, 20), Ok(vec![30]));
    assert_eq!(
        inputs(&wallet, 40),
        Err(WalletError::UtxosReserved { amount: 40 })
    );
    wallet.release(&held);
    assert_eq!(inputs(&wallet, 40), Ok(vec![50]));

    // Held until block height 0: that spend can no longer land, and the
    // read from before it is not selected from.
    prepared(&wallet, 0);
    assert!(wallet.reserved().unwrap().is_empty());
    assert!(wallet.recent().utxos.is_none());
    hold(&mut wallet, utxos);
    assert_eq!(inputs(&wallet, 40), Ok(vec![50]));
}

#[test]
fn a_spend_takes_at_most_the_utxos_its_outputs_and_the_config_allow() {
    let (mut wallet, recipient, requests) = spender(OTHER_PROOF);
    hold_sol(&mut wallet, &[1; 25]);
    // One private payment and the change prove with two outputs, which
    // take 40 UTXOs; two payments prove with four, which take 24.
    assert_eq!(
        inputs_of(&wallet, &recipient, 25, &requests),
        Ok(vec![1; 25])
    );
    let to = recipient.owner.to_string();
    assert_eq!(
        wallet
            .prepare_spend(vec![private(&to, 20), private(&to, 5)], None, None, None)
            .err(),
        Some(WalletError::MergeRequired {
            amount: 25,
            max_inputs: 24
        })
    );
    wallet.settings.max_spend_inputs = 2;
    assert_eq!(inputs_of(&wallet, &recipient, 2, &requests), Ok(vec![1, 1]));
    assert_eq!(
        inputs_of(&wallet, &recipient, 3, &requests),
        Err(WalletError::MergeRequired {
            amount: 3,
            max_inputs: 2
        })
    );
}

/// A spend that would not fit a transaction fails before the prover is
/// asked, so no proof is paid for it: here 40 token UTXOs on two trees,
/// another fee payer and a token account to create for every recipient.
/// A wallet takes the proofs of its wire version alone: by default the
/// attested ones of version 2.
#[test]
fn a_proof_of_another_wire_version_is_refused() {
    let proof = |attestation| spr_client::Proof {
        a: [0; 64],
        b: [0; 128],
        c: [0; 64],
        commitment: None,
        attestation,
    };
    for (wire, attested) in [
        (None, true),
        (Some(ProverWire::V2), true),
        (Some(ProverWire::V1), false),
    ] {
        let config = WalletConfig {
            prover_wire: wire,
            ..config()
        };
        let prover = open_with(&Keypair::new(), config).unwrap().prover;
        let takes = |attestation| prover.accept(proof(attestation)).is_ok();
        assert_eq!(
            takes(Some(spr_interface::attester::ProofAttestation::zeroed())),
            attested
        );
        assert_eq!(takes(None), !attested);
    }
}

/// The limit is measured as the wallet's wire version writes the proof: an
/// attestation is 66 bytes that version 1 does not carry.
#[test]
fn a_spend_past_the_transaction_limits_asks_for_no_proof() {
    let (refused, proofs) = token_spend_of_40(None, OTHER_PROOF, &[1, 1, 38]);
    assert!(
        matches!(&refused, Some(WalletError::Client { message }) if message.contains("transaction limits")),
        "{refused:?}"
    );
    assert_eq!(proofs, 0);
    for (wire, proof, amounts) in [
        (None, OTHER_PROOF, &[1, 39][..]),
        (Some(ProverWire::V1), unattested_proof(), &[1, 1, 38]),
    ] {
        assert_eq!(
            token_spend_of_40(wire, proof, amounts),
            (Some(WalletError::ProofInvalid), 1)
        );
    }
}

/// How a spend of 40 token UTXOs on two trees fails, another account paying
/// its fee and each of `amounts` a public payment to a new token account,
/// and the proofs it asked for.
fn token_spend_of_40(
    wire: Option<ProverWire>,
    proof: Proved,
    amounts: &[u64],
) -> (Option<WalletError>, usize) {
    let (mut wallet, _, requests) = spender_on(wire, proof);
    wallet.assets = Assets::new(Some(vec![MintConfig {
        mint: MINT.to_string(),
        token_program: pda::spl_token_program_id().to_string(),
    }]))
    .unwrap();
    let mut registry = AssetRegistry::default();
    registry.insert(7, MINT).unwrap();
    wallet.assets.remember_registry(registry);
    let tokens = (1..=40)
        .map(|nonce| {
            let mut held = utxo(1, nonce, u16::from(nonce % 2));
            held.utxo.asset = spr_transaction::Mint::new(MINT, 7);
            own(&wallet, held)
        })
        .collect();
    hold(&mut wallet, tokens);
    let payments = amounts
        .iter()
        .map(|&amount| public(&Pubkey::new_unique().to_string(), amount))
        .collect();
    let payer = Some(Pubkey::new_unique().to_string());
    let failure = wallet.prepare_spend(payments, Some(MINT.to_string()), payer, None);
    (failure.err(), proof_requests(&requests).len())
}

/// A token spend pays in its mint. A public recipient without a token
/// account gets one created, once however often the spend pays it.
#[test]
fn a_token_spend_pays_in_its_mint_and_creates_each_missing_token_account_once() {
    let wallet = open(&Keypair::new()).unwrap();
    let recipient = open(&Keypair::new()).unwrap();
    let token = Asset {
        mint: MINT,
        token_program: Some(pda::spl_token_program_id()),
    };
    let mut held = utxo(100, 1, 0);
    held.utxo.asset = spr_transaction::Mint::new(MINT, 7);
    let mut transaction =
        ConfidentialTransaction::new(vec![own(&wallet, held)], wallet.owner).unwrap();
    let (without, with) = (Pubkey::new_unique(), Pubkey::new_unique());
    let public = |recipient, creates_token_account| Leg::Public {
        recipient,
        amount: 1,
        creates_token_account,
    };
    let legs = vec![
        Leg::Private {
            address: recipient.keys.address,
            amount: 10,
        },
        public(without, true),
        public(with, false),
        public(without, true),
    ];

    let (settlements, created) = add_legs(&mut transaction, token, legs).unwrap();
    assert_eq!(settlements.len(), 3);
    assert_eq!(created, [without]);
    let create = CreateAssociatedTokenAccount {
        payer: wallet.owner,
        owner: without,
        mint: MINT,
        token_program: pda::spl_token_program_id(),
    };
    assert_eq!(
        create_token_accounts(token, wallet.owner, &created),
        [create.instruction()]
    );
    let outputs = transaction
        .encrypt(&wallet.keys.shielded)
        .unwrap()
        .output_utxos;
    let paid: Vec<_> = outputs
        .iter()
        .map(|output| (output.asset.asset, output.amount))
        .collect();
    assert_eq!(paid, [(MINT, 10), (MINT, 87)]);
}
