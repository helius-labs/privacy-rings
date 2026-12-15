//! A spend as far as it goes without a prover server: read, selected,
//! encrypted, its witnesses fetched and its proof asked for, through the
//! application's transport, with nothing on the network.
//!
//! The prover is the test's own. A wallet opened through the exported API
//! sends its proofs only to a server that attests to a network's signed
//! policy, which no test server can: so these tests open the wallet as the
//! API does and hand it a prover, as the SDK's client lets a caller do.
//!
//! They stop at the proof. The SDK's client checks every proof against the
//! circuit's verifying key before it builds the message, so a test prover's
//! bytes are refused there, and a proof that verifies takes the circuit's
//! proving key. What these tests pin is everything the bindings decide up
//! to that point, and that an unverified proof makes no transaction.

#[path = "../tests/support/mod.rs"]
mod support;

use std::sync::{Arc, Mutex};

use http::{HeaderMap, StatusCode};
use serde_json::json;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_api::{ApiError, BlockingHttpClient, HttpRequest, HttpResponse};
use spr_client::{prover::known_proving_keys, ProofDataSource, ProverClient};
use spr_transaction::Mint;
use spr_user_registry_interface::user_record_pda;
use support::{config, deposit_page, deposit_page_of, signature, user_record, Transport};

use crate::{
    error::WalletError,
    types::{TransferRecipient, UnsignedTransaction, WalletConfig, WalletKeys},
    wallet::Wallet,
};

/// Answers every HTTP proof request with bytes that are no valid Groth16
/// proof, and keeps the name of the proving key each asked for.
#[derive(Clone, Debug, Default)]
struct RecordingProver(Arc<Mutex<Vec<String>>>);

impl RecordingProver {
    fn asked(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl BlockingHttpClient for RecordingProver {
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, ApiError> {
        let stem = request
            .url
            .rsplit_once("/prove/")
            .map(|(_, rest)| rest.split('?').next().unwrap_or(rest))
            .expect("prove URL");
        let name = format!("{stem}.key");
        let sha256 = known_proving_keys()
            .find(|(known, _)| *known == name)
            .map(|(_, sha256)| hex::encode(sha256))
            .expect("known proving key");
        self.0.lock().unwrap().push(name);
        let body = json!({
            "proof": {
                "ar": ["0x1", "0x2"],
                "bs": [["0x0", "0x0"], ["0x0", "0x0"]],
                "krs": ["0x1", "0x2"],
                "provingKeySha256": sha256,
            }
        })
        .to_string()
        .into_bytes();
        Ok(HttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body,
        })
    }
}

/// A spend that reached the prover and whose proof the SDK then refused:
/// as far as a spend goes here.
fn refused_at_the_proof(outcome: Result<UnsignedTransaction, WalletError>) {
    let Err(WalletError::Client { reason }) = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(reason.contains("proof verification failed"), "{reason}");
}

/// The wallet of `signer` as `SprWallet.open` opens it, proving with a
/// [`RecordingProver`].
fn open(
    signer: &Keypair,
    transport: &Arc<Transport>,
    config: WalletConfig,
) -> (Wallet, WalletKeys, RecordingProver) {
    let prover = RecordingProver::default();
    let prover_client = ProverClient::with_client("http://127.0.0.1:1".into(), prover.clone())
        .with_proof_data_source(ProofDataSource::Client);
    let wallet = Wallet::open(
        config.clone(),
        &signer.pubkey().to_string(),
        &signature(signer),
        Arc::clone(transport) as _,
    )
    .unwrap()
    .proving_with(config, Arc::clone(transport) as _, prover_client)
    .unwrap();
    let keys = wallet.export_keys().unwrap();
    (wallet, keys, prover)
}

/// Registers `recipient` in the user registry the transport serves, with the
/// keys of its own wallet.
fn registered(transport: &Arc<Transport>, recipient: &Keypair) {
    let (_, keys, _) = open(recipient, &Transport::empty(), config());
    let record = user_record(
        recipient,
        &keys.nullifier_public_key,
        &keys.viewing_public_key,
        true,
    );
    let address = user_record_pda(&recipient.pubkey()).0.to_string();
    transport.accounts.lock().unwrap().insert(address, record);
}

#[test]
fn a_transfer_reaches_the_prover_with_what_the_wallet_holds() {
    let signer = Keypair::new();
    let sponsor = Keypair::new().pubkey().to_string();
    let recipient = Keypair::new();
    let transport = Transport::empty();
    let fee = WalletConfig {
        priority_fee_lamports: Some(7_000),
        ..config()
    };
    let (wallet, keys, prover) = open(&signer, &transport, fee);
    registered(&transport, &recipient);
    let to = TransferRecipient::Account {
        address: recipient.pubkey().to_string(),
    };

    // A wallet that holds nothing holds too little, said the same way.
    assert_eq!(
        wallet.transfer(&sponsor, &to, None, 1_000),
        Err(WalletError::InsufficientBalance {
            requested: 1_000,
            available: 0
        })
    );
    *transport.deposits.lock().unwrap() = Some(deposit_page(&signer, &keys, 1_500, 3));
    // The priority fee the wallet was opened with is the SDK client's, which
    // writes it into the header of every spend it compiles.
    assert_eq!(
        wallet.client.compute_budget().priority_fee_lamports,
        Some(7_000)
    );

    // More than the wallet holds is refused as that, with both figures,
    // before any witness is read or anything is proved.
    assert_eq!(
        wallet.transfer(&sponsor, &to, None, 2_000),
        Err(WalletError::InsufficientBalance {
            requested: 2_000,
            available: 1_500
        })
    );
    assert!(prover.asked().is_empty());
    let asked = transport.methods(true);
    assert!(!asked.contains(&"getMerkleProofs".to_string()), "{asked:?}");

    // What it holds covers this one: the UTXO's witnesses are read from the
    // indexer, through the application's transport, and one proof is asked
    // for, of the transfer circuit that takes the wallet's one UTXO.
    refused_at_the_proof(wallet.transfer(&sponsor, &to, None, 1_000));
    let asked = transport.methods(true);
    for method in ["getMerkleProofs", "getNonInclusionProofs"] {
        assert!(asked.contains(&method.to_string()), "{asked:?}");
    }
    let proved = prover.asked();
    assert_eq!(proved.len(), 1, "{proved:?}");
    assert!(proved[0].starts_with("transfer"), "{proved:?}");
}

#[test]
fn a_token_withdrawal_reaches_the_prover_and_names_its_token_program() {
    let signer = Keypair::new();
    let sponsor = Keypair::new().pubkey().to_string();
    let recipient = Keypair::new().pubkey().to_string();
    let transport = Transport::empty();
    let (wallet, keys, prover) = open(&signer, &transport, config());
    let token = Mint::new(Keypair::new().pubkey(), 2);
    let mint = token.asset.to_string();
    let token_program = spr_interface::pda::spl_token_program_id().to_string();
    *transport.deposits.lock().unwrap() = Some(deposit_page_of(&signer, &keys, token, 1_500, 3));
    *transport.registrations.lock().unwrap() = vec![(token.asset, token.asset_id)];

    // A token without its program, and SOL with one, are refused before
    // the wallet is read.
    for (mint, token_program) in [(Some(mint.as_str()), None), (None, Some(mint.as_str()))] {
        let refused = wallet.withdraw(&sponsor, &recipient, mint, token_program, 1_000);
        assert!(
            matches!(refused, Err(WalletError::InvalidRequest { .. })),
            "{refused:?}"
        );
    }
    assert!(transport.methods(true).is_empty());

    // The token the wallet holds, found through the pool's registrations,
    // goes on to its proof.
    refused_at_the_proof(wallet.withdraw(
        &sponsor,
        &recipient,
        Some(&mint),
        Some(&token_program),
        1_000,
    ));
    assert_eq!(prover.asked().len(), 1);
    assert_eq!(transport.asked_of_rpc("getProgramAccounts"), 1);
}
