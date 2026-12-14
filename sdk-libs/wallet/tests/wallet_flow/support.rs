//! Shared helpers for live wallet flows.

use std::env;

use solana_keypair::Keypair;
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_signer::Signer;
use spr_client::{
    prover::tee::{SignedTeePolicy, TeeNetwork, WireVersion},
    ProofDataSource, ProverClient, SolanaRpc, SprClient, SprIndexer,
};
use spr_interface::{
    instruction::{tag, MergeTransactIxData, TransactIxData},
    PROGRAM_ID_PUBKEY,
};
use spr_wallet::{
    derivation_message, HistoryKind, Operation, Payment, PreparedTransaction, RegistrationStatus,
    TransactionOutcome, Wallet, SOL_MINT,
};

pub const FUNDING: u64 = 1_000_000_000;
pub const DEPOSIT: u64 = 50_000_000;
pub const TRANSFER: u64 = 20_000_000;
pub const WITHDRAWAL: u64 = 10_000_000;
pub const WITHDRAWAL_FEE: u64 = 500_000;
pub const SPLIT: u64 = 1_000_000;
pub const FEES: u64 = 20_000_000;

pub type LiveWallet = Wallet<SolanaRpc>;

pub fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

pub fn account(seed_var: &str) -> Keypair {
    let Ok(seed) = env::var(seed_var) else {
        return Keypair::new();
    };
    let bytes: Vec<u8> = (0..seed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&seed[i..i + 2], 16).expect("hex seed"))
        .collect();
    Keypair::new_from_array(bytes.try_into().expect("32-byte seed"))
}

fn wire() -> Option<WireVersion> {
    (env::var("ZOLANA_E2E_ATTESTED").as_deref() == Ok("false")).then_some(WireVersion::V1)
}

pub fn client() -> SprClient<SolanaRpc> {
    let rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    let indexer = SprIndexer::new(required("ZOLANA_E2E_INDEXER_URL"));
    let mut prover = ProverClient::new(required("ZOLANA_E2E_PROVER_URL"));
    if let Ok(network) = env::var("ZOLANA_E2E_TEE_NETWORK") {
        let network = match network.as_str() {
            "mainnet" => TeeNetwork::Mainnet,
            "devnet" => TeeNetwork::Devnet,
            _ => panic!("ZOLANA_E2E_TEE_NETWORK must be mainnet or devnet"),
        };
        let wire = wire().unwrap_or(WireVersion::V2);
        prover = prover.with_tee(SignedTeePolicy::for_network(network).only(wire));
    }
    let mut client =
        SprClient::new(rpc, indexer, prover).with_proof_data_source(ProofDataSource::Client);
    if let Ok(fee) = env::var("ZOLANA_E2E_PRIORITY_FEE") {
        client = client.with_priority_fee(fee.parse().expect("priority fee in lamports"));
    }
    client
}

pub fn open(signer: &Keypair) -> LiveWallet {
    let owner = signer.pubkey();
    let signature = signer.sign_message(&derivation_message(&owner));
    Wallet::from_derivation_signature(owner, signature.as_ref(), client()).expect("open wallet")
}

fn attested(message: &VersionedMessage) -> Option<bool> {
    let VersionedMessage::V1(message) = message else {
        panic!("expected a v1 message");
    };
    message.instructions.iter().find_map(|instruction| {
        let program = message.account_keys[usize::from(instruction.program_id_index)];
        let (tag, data) = instruction.data.split_first()?;
        if program.to_bytes() != PROGRAM_ID_PUBKEY.to_bytes() {
            return None;
        }
        match *tag {
            tag::TRANSACT => TransactIxData::deserialize(data)
                .ok()
                .map(|data| data.attestation.is_some()),
            tag::MERGE_TRANSACT => MergeTransactIxData::deserialize(data)
                .ok()
                .map(|data| data.attestation.is_some()),
            _ => None,
        }
    })
}

pub fn submit(
    wallet: &LiveWallet,
    signers: &[&Keypair],
    pending: PreparedTransaction,
) -> Signature {
    let expected: Vec<Pubkey> = signers.iter().map(|s| s.pubkey()).collect();
    assert_eq!(pending.signers(), expected.as_slice());
    let message = pending.message_bytes();
    let signatures: Vec<Signature> = signers.iter().map(|s| s.sign_message(&message)).collect();
    let proved = matches!(
        pending.operation(),
        Operation::Spend { .. } | Operation::Merge { .. }
    );
    if proved {
        assert_eq!(attested(pending.message()), Some(wire().is_none()));
    }
    let outcome = wallet.submit(pending.id(), &signatures).expect("submit");
    assert!(
        outcome.is_final(),
        "expected final outcome, got {outcome:?}"
    );
    match outcome {
        TransactionOutcome::Confirmed { signature, .. }
        | TransactionOutcome::Indexed { signature, .. } => signature,
        other => panic!("unexpected outcome: {other:?}"),
    }
}

pub fn private_balance(wallet: &LiveWallet, mint: Pubkey) -> u64 {
    wallet.scan().expect("scan").balance(mint)
}

pub fn private_sol(wallet: &LiveWallet) -> u64 {
    private_balance(wallet, SOL_MINT)
}

pub fn newest(wallet: &LiveWallet, signature: Signature, kind: HistoryKind, amount: u64) {
    newest_of(wallet, signature, kind, SOL_MINT, amount);
}

pub fn newest_of(
    wallet: &LiveWallet,
    signature: Signature,
    kind: HistoryKind,
    mint: Pubkey,
    amount: u64,
) {
    let activity = wallet.scan().expect("scan").activity();
    let entry = activity.first().expect("an activity entry");
    assert_eq!(
        (entry.tx_signature, entry.kind, entry.mint, entry.amount),
        (signature, kind, mint, amount)
    );
}

pub fn private(recipient: &Keypair, amount: u64) -> Payment {
    Payment::Private {
        recipient: recipient.pubkey(),
        amount,
    }
}

pub fn public(recipient: &Keypair, amount: u64) -> Payment {
    Payment::Public {
        recipient: recipient.pubkey(),
        amount,
    }
}

pub fn private_transfer(
    wallet: &LiveWallet,
    recipient: &Keypair,
    amount: u64,
) -> PreparedTransaction {
    wallet
        .prepare_spend(None, vec![private(recipient, amount)], None, None)
        .expect("prove transfer")
}

pub fn register(wallet: &LiveWallet, signer: &Keypair) {
    if let Some(pending) = wallet
        .prepare_registration(false, None, None)
        .expect("prepare registration")
    {
        submit(wallet, &[signer], pending);
    }
    assert!(matches!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Registered { .. }
    ));
}
