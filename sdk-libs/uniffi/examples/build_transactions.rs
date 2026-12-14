//! Reads a wallet and prepares its transactions against real endpoints, and
//! prints them, for a check outside this crate: a sponsor's shape rules, a
//! simulation, a comparison with another SDK's bytes. Nothing is sent.
//!
//!   SPR_RPC_URL=... SPR_INDEXER_URL=... SPR_PROVER_URL=... \
//!     cargo run -p spr-uniffi --example build_transactions
//!
//! `SPR_PROVER_NETWORK` (`mainnet` or `devnet`) names the prover's signed
//! policy; leave it out for a loopback prover. `SPR_OWNER_SEED` (64 hex
//! characters) names the account; a new one is made without it.
//! `SPR_PRIORITY_FEE` (lamports) is the wallet's priority fee. Prints one
//! JSON object; every transaction in it is signed by the account alone.
//! `SPR_TRACE=1` lists each request on stderr with the time its answer took.
//!
//! A spend needs UTXOs, which a new account has none of. With an account
//! that holds some, `SPR_TRANSFER_TO` (a registered account) and
//! `SPR_TRANSFER_AMOUNT` (base units of SOL) add a private transfer, read,
//! proved by the prover and built, and still not sent. `SPR_FEE_PAYER` pays
//! its fee when set; its slot is left empty.

use std::{collections::HashMap, sync::Arc};

use base64::Engine;
use futures::executor::block_on;
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_uniffi::{
    derivation_message, sdk_version, Payment, PreparedTransaction, ProverTeeNetwork, SprTransport,
    SprWallet, TransactionSignature, TransportError, TransportRequest, TransportResponse,
    WalletConfig,
};

/// The application's HTTP client: reqwest on a runtime of its own.
struct Http {
    client: reqwest::Client,
    runtime: tokio::runtime::Runtime,
}

#[async_trait::async_trait]
impl SprTransport for Http {
    async fn send(&self, request: TransportRequest) -> Result<TransportResponse, TransportError> {
        let failed = |reason: String| TransportError::Failed {
            reason,
            status: None,
        };
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|failure| failed(failure.to_string()))?;
        // SPR_TRACE=1 says on stderr what each request was and how long its
        // answer took: where a read's time goes. Never the URL.
        let traced = std::env::var_os("SPR_TRACE").map(|_| {
            let call: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let asked = call["method"].as_str().unwrap_or("?").to_string();
            (asked, std::time::Instant::now())
        });
        let mut outgoing = self.client.request(method, &request.url).body(request.body);
        for (name, value) in &request.headers {
            outgoing = outgoing.header(name, value);
        }
        let sent = self.runtime.spawn(async move {
            let response = outgoing.send().await?;
            let status = response.status().as_u16();
            let headers: HashMap<String, String> = response
                .headers()
                .iter()
                .filter_map(|(name, value)| {
                    Some((name.to_string(), value.to_str().ok()?.to_string()))
                })
                .collect();
            let body = response.bytes().await?.to_vec();
            Ok::<_, reqwest::Error>(TransportResponse {
                status,
                headers,
                body,
            })
        });
        let sent = sent.await;
        if let Some((asked, started)) = traced {
            let status = match &sent {
                Ok(Ok(response)) => response.status.to_string(),
                _ => "failed".to_string(),
            };
            eprintln!("{asked}: {status} in {} ms", started.elapsed().as_millis());
        }
        match sent {
            // Without the URL: it holds the API key.
            Ok(Ok(response)) => Ok(response),
            Ok(Err(failure)) => Err(failed(failure.without_url().to_string())),
            Err(failure) => Err(failed(failure.to_string())),
        }
    }
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn main() {
    let owner = match std::env::var("SPR_OWNER_SEED") {
        Ok(seed) => {
            let seed: [u8; 32] = hex::decode(seed)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .expect("SPR_OWNER_SEED is 64 hex characters");
            Keypair::new_from_array(seed)
        }
        Err(_) => Keypair::new(),
    };
    let transport = Arc::new(Http {
        client: reqwest::Client::new(),
        runtime: tokio::runtime::Runtime::new().expect("a runtime"),
    });
    let account = owner.pubkey().to_string();
    let message = derivation_message(account.clone()).expect("a derivation message");
    let wallet = block_on(SprWallet::open(
        WalletConfig {
            rpc_url: env("SPR_RPC_URL"),
            indexer_url: env("SPR_INDEXER_URL"),
            prover_url: env("SPR_PROVER_URL"),
            prover_tee_network: std::env::var("SPR_PROVER_NETWORK").ok().map(
                |network| match network.as_str() {
                    "mainnet" => ProverTeeNetwork::Mainnet,
                    "devnet" => ProverTeeNetwork::Devnet,
                    _ => panic!("SPR_PROVER_NETWORK is mainnet or devnet"),
                },
            ),
            prover_wire: None,
            prover_sync_only: None,
            max_spend_inputs: None,
            reuse_utxos_ms: None,
            mints: None,
            priority_fee_lamports: std::env::var("SPR_PRIORITY_FEE")
                .ok()
                .map(|fee| fee.parse().expect("SPR_PRIORITY_FEE is lamports")),
        },
        account.clone(),
        owner.sign_message(&message).as_ref().to_vec(),
        transport,
    ))
    .expect("the wallet opens");

    // Signed by the account alone: a fee payer's slot stays empty.
    let built = |pending: &PreparedTransaction| {
        let message = pending.message();
        let signature = TransactionSignature {
            signer: account.clone(),
            signature: owner.sign_message(&message).as_ref().to_vec(),
        };
        let wire = pending.signed_transaction(vec![signature]);
        serde_json::json!({
            "operation": format!("{:?}", pending.operation()),
            "transaction": base64(&wire.expect("a wire")),
            "signers": pending.signers(),
            "lastValidBlockHeight": pending.last_valid_block_height(),
        })
    };

    let mut out = serde_json::Map::new();
    out.insert("version".into(), sdk_version().into());
    out.insert("owner".into(), account.clone().into());
    out.insert("shieldedAddress".into(), wallet.shielded_address().into());

    let overview = block_on(wallet.overview()).expect("an overview");
    out.insert("balances".into(), overview.balances.len().into());
    out.insert("activity".into(), overview.activity.len().into());

    let registration = block_on(wallet.prepare_registration(true, None, None));
    let registration = registration.expect("a registration");
    out.insert(
        "registration".into(),
        registration.as_deref().map(&built).into(),
    );

    if let (Ok(recipient), Ok(amount)) = (
        std::env::var("SPR_TRANSFER_TO"),
        std::env::var("SPR_TRANSFER_AMOUNT"),
    ) {
        let amount = amount.parse().expect("SPR_TRANSFER_AMOUNT is base units");
        let payments = vec![Payment::Private { recipient, amount }];
        let fee_payer = std::env::var("SPR_FEE_PAYER").ok();
        match block_on(wallet.prepare_spend(payments, None, fee_payer, None)) {
            Ok(transfer) => {
                out.insert("transfer".into(), built(&transfer));
            }
            Err(failure) => {
                out.insert("transferError".into(), format!("{failure:?}").into());
            }
        }
    }

    println!("{}", serde_json::Value::Object(out));
}
