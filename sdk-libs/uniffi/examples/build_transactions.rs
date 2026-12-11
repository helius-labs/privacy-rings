//! Builds the wallet's transactions against real endpoints and prints them,
//! for a check outside this crate: a sponsor's shape rules, a simulation, a
//! comparison with another SDK's bytes. Nothing is sent.
//!
//!   SPR_RPC_URL=... SPR_INDEXER_URL=... SPR_PROVER_URL=... SPR_FEE_PAYER=... \
//!     cargo run -p spr-uniffi --example build_transactions
//!
//! `SPR_OWNER_SEED` (64 hex characters) names the account; a new one is made
//! without it. `SPR_USDC_MINT` and `SPR_TOKEN_PROGRAM` add a token deposit.
//! Prints one JSON object; every transaction in it is signed by the account
//! alone, the fee payer's slot left empty. `SPR_TRACE=1` lists each request
//! on stderr with the time its answer took.
//!
//! A spend needs a proof for notes the account holds, which a new account
//! has none of. So the three `shape*` entries are the pool's `transact`
//! built by the SDK's own instruction builder around placeholder data, laid
//! out as the wallet lays a spend out: for a reader of the accounts and the
//! data's fixed fields, never for the chain.

use std::{collections::HashMap, sync::Arc};

use base64::Engine;
use futures::executor::block_on;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::{compile_message, ComputeBudgetConfig, DEFAULT_TRANSACT_CU_LIMIT};
use spr_instruction::instruction::{
    CreateAssociatedTokenAccount, Transact, TransactInterfaceTransferAccounts,
    TransactSolTransferAccounts, TransactSplWithdrawalAccounts,
};
use spr_interface::{
    instruction::{
        CircuitId, InputUtxo, InterfaceTransfer, TransactIxData, TransactProof, TreeContext,
    },
    pda,
};
use spr_uniffi::{
    asset_registry_address, derivation_message, sdk_version, signed_transaction, DepositRequest,
    ProverConfig, ProverNetwork, ReadFrom, SprTransport, SprWallet, TransactionSignature,
    TransportError, TransportRequest, TransportResponse, UnsignedTransaction, WalletConfig,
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

/// The pool's `transact` as the wallet's spends lay it out, around
/// placeholder data: `fee_payer` its payer, `owner` its one signing owner.
fn transact_shape(
    fee_payer: Pubkey,
    owner: Pubkey,
    transfer: Option<(InterfaceTransfer, TransactInterfaceTransferAccounts)>,
    leading: Option<CreateAssociatedTokenAccount>,
) -> UnsignedTransaction {
    let (interface_transfers, interface_transfer_accounts) = match transfer {
        Some((transfer, accounts)) => (vec![transfer], vec![accounts]),
        None => (Vec::new(), Vec::new()),
    };
    let transact = Transact {
        payer: fee_payer,
        input_trees: vec![pda::tree(0)],
        output_tree: pda::tree(0),
        owner_signers: vec![owner],
        interface_transfer_accounts,
        data: TransactIxData {
            proof: TransactProof::zeroed(),
            expiry_unix_ts: u64::MAX,
            private_tx_hash: [0; 32],
            circuit: CircuitId::ConfidentialSigner(1, 2, 0),
            tx_viewing_pk: [0; 33],
            salt: [0; 16],
            inputs: vec![InputUtxo {
                nullifier_hash: [1; 32],
                tree_index: 0,
            }],
            interface_transfers,
            data_hash: None,
            ring_data_hash: None,
            outputs: Vec::new(),
            messages: Vec::new(),
            tree_contexts: vec![TreeContext {
                utxo_tree_root_index: 0,
                nullifier_tree_root_index: 0,
            }],
        },
    }
    .instruction();
    let mut instructions: Vec<_> = leading.iter().map(|create| create.instruction()).collect();
    instructions.push(transact);
    let message = compile_message(
        &fee_payer,
        &instructions,
        // Any blockhash: nothing here is sent.
        Default::default(),
        ComputeBudgetConfig::new(DEFAULT_TRANSACT_CU_LIMIT),
    )
    .expect("a message");
    UnsignedTransaction {
        signers: message.static_account_keys()[..2]
            .iter()
            .map(ToString::to_string)
            .collect(),
        message: message.serialize(),
    }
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
    let fee_payer = env("SPR_FEE_PAYER");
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
            prover: std::env::var("SPR_PROVER_URL")
                .ok()
                .map(|url| ProverConfig {
                    url,
                    network: ProverNetwork::Mainnet,
                }),
        },
        account.clone(),
        owner.sign_message(&message).as_ref().to_vec(),
        transport,
    ))
    .expect("the wallet opens");

    // Signed by the account alone: the fee payer's slot stays empty.
    let wire = |built: &UnsignedTransaction| {
        let signature = TransactionSignature {
            signer: account.clone(),
            signature: owner.sign_message(&built.message).as_ref().to_vec(),
        };
        base64(&signed_transaction(built.message.clone(), vec![signature]).expect("a wire"))
    };
    let sol = |amount| DepositRequest {
        mint: None,
        token_program: None,
        amount,
        create_interface: false,
    };

    let mut out = serde_json::Map::new();
    out.insert("version".into(), sdk_version().into());
    out.insert("owner".into(), account.clone().into());
    out.insert("shieldedAddress".into(), wallet.shielded_address().into());

    let overview = block_on(wallet.overview(ReadFrom::default())).expect("an overview");
    out.insert("transactions".into(), overview.transactions.into());
    out.insert("balances".into(), overview.balances.len().into());
    // A second read, from what the first returned: what an application's
    // every read after its first is.
    let again = block_on(wallet.overview(ReadFrom {
        state: Some(overview.state),
        landed_slot: None,
    }))
    .expect("a read from the state");
    out.insert("resumed".into(), again.resumed.into());
    // Where the indexer says outputs go: the tree the deposits below name.
    let tree = again.output_tree_id;
    out.insert("outputTreeId".into(), tree.into());
    out.insert(
        "readMs".into(),
        serde_json::json!({
            "slot": again.timing.slot_ms,
            "indexer": again.timing.indexer_ms,
            "indexerRequests": again.timing.indexer_requests,
            "registry": again.timing.registry_ms,
            "local": again.timing.local_ms,
        }),
    );

    match block_on(wallet.registration_step(fee_payer.clone())).expect("a registration step") {
        Some(step) => {
            out.insert("registrationStep".into(), format!("{:?}", step.step).into());
            out.insert("registration".into(), wire(&step.transaction).into());
        }
        None => {
            out.insert("registrationStep".into(), serde_json::Value::Null);
        }
    }

    let deposit = block_on(wallet.deposit(fee_payer.clone(), None, vec![sol(1_000_000)], tree))
        .expect("a SOL deposit");
    out.insert("depositSol".into(), wire(&deposit).into());

    let instruction = block_on(wallet.deposit_instruction(account.clone(), sol(1_000_000), tree))
        .expect("an instruction");
    out.insert(
        "depositSolInstruction".into(),
        serde_json::json!({
            "program": instruction.program,
            "accounts": instruction.accounts.iter().map(|account| serde_json::json!({
                "address": account.address, "signer": account.signer, "writable": account.writable,
            })).collect::<Vec<_>>(),
            "data": base64(&instruction.data),
        }),
    );

    if let (Ok(mint), Ok(token_program)) = (
        std::env::var("SPR_USDC_MINT"),
        std::env::var("SPR_TOKEN_PROGRAM"),
    ) {
        let token = DepositRequest {
            mint: Some(mint.clone()),
            token_program: Some(token_program),
            amount: 1_000_000,
            create_interface: false,
        };
        out.insert(
            "assetRegistered".into(),
            block_on(wallet.asset_registered(mint.clone()))
                .expect("a registry read")
                .into(),
        );
        out.insert(
            "assetRegistryAddress".into(),
            asset_registry_address(mint).expect("an address").into(),
        );
        let deposit = block_on(wallet.deposit(fee_payer.clone(), None, vec![token.clone()], tree))
            .expect("a token deposit");
        out.insert("depositToken".into(), wire(&deposit).into());
        let both =
            block_on(wallet.deposit(fee_payer.clone(), None, vec![sol(1_000_000), token], tree))
                .expect("a deposit of two assets");
        out.insert("depositBoth".into(), wire(&both).into());
    }

    // A private send, and a withdrawal of SOL and of a token to another
    // account, as shapes (see the top of this file).
    {
        let payer: Pubkey = fee_payer.parse().expect("SPR_FEE_PAYER is an address");
        let recipient = Keypair::new().pubkey();
        out.insert("shapeRecipient".into(), recipient.to_string().into());
        out.insert(
            "shapeSend".into(),
            wire(&transact_shape(payer, owner.pubkey(), None, None)).into(),
        );
        out.insert(
            "shapeWithdrawSol".into(),
            wire(&transact_shape(
                payer,
                owner.pubkey(),
                Some((
                    InterfaceTransfer::SolWithdrawal { amount: 1_000_000 },
                    TransactInterfaceTransferAccounts::Sol(TransactSolTransferAccounts {
                        recipient,
                    }),
                )),
                None,
            ))
            .into(),
        );
        if let (Ok(mint), Ok(token_program)) = (
            std::env::var("SPR_USDC_MINT"),
            std::env::var("SPR_TOKEN_PROGRAM"),
        ) {
            let mint: Pubkey = mint.parse().expect("a mint");
            let token_program: Pubkey = token_program.parse().expect("a token program");
            let create = CreateAssociatedTokenAccount {
                payer,
                owner: recipient,
                mint,
                token_program,
            };
            let accounts = TransactSplWithdrawalAccounts {
                mint,
                spl_interface: pda::spl_interface(&mint),
                user_token_account: create.address(),
                token_program,
            };
            out.insert(
                "shapeWithdrawToken".into(),
                wire(&transact_shape(
                    payer,
                    owner.pubkey(),
                    Some((
                        InterfaceTransfer::SplWithdrawal {
                            amount: 1_000_000,
                            spl_interface_bump: 255,
                        },
                        TransactInterfaceTransferAccounts::SplWithdrawal(accounts),
                    )),
                    Some(create),
                ))
                .into(),
            );
        }
    }

    match block_on(wallet.attest_prover()) {
        Ok(attested) => {
            out.insert(
                "prover".into(),
                serde_json::json!({ "platform": attested.platform, "image": attested.image }),
            );
        }
        Err(failure) => {
            out.insert("proverError".into(), failure.to_string().into());
        }
    }

    println!("{}", serde_json::Value::Object(out));
}
