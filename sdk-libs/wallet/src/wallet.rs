//! The wallet: what it is opened with and what it holds while it is open.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

use sha2::{Digest, Sha256};
use solana_message::VersionedMessage;
use solana_pubkey::Pubkey;
use spr_client::{
    prover::{ProveRequest, ProvingKeySet},
    ClientError, IndexerPollConfig, InstructionProof, Proof, Prover, ProverClient, SolanaRpc,
    SprClient,
};
use spr_interface::attester::ProofAttestation;
use spr_transaction::instructions::transact::MAX_SPEND_INPUTS;
use zeroize::Zeroizing;

use crate::{
    asset::{parse_pubkey, Asset, Assets, MintConfig},
    block_time::BlockTimes,
    error::{invalid, WalletError},
    keys::{Keys, WalletKeys},
    prepared::PreparedTransaction,
    reservations::Reservations,
    scan::RecentRead,
    spend::max_spend_inputs,
    submission::{SendStates, SEND_LOOKUP},
    transport::{ProverTeeNetwork, ProverWire, Transport},
};

/// Where the wallet reads chain state and has its transactions proved.
pub struct WalletConfig {
    pub rpc_url: String,
    pub indexer_url: String,
    /// The prover of every spend and merge, asked through the transport: the
    /// network's prover, or the application's backend as a proxy of its
    /// routes. It receives each witness, the wallet's nullifier secret
    /// included, encrypted to the enclave the network's signed policy pins
    /// once the prover attests to it; only a loopback prover gets it in
    /// plaintext.
    pub prover_url: String,
    /// The network whose signed prover policy the wallet fetches and verifies
    /// with the SDK's pinned signers. The Rust client owns policy refresh,
    /// expiry and re-attestation. Required unless `prover_url` is loopback:
    /// opening fails with [`WalletError::ProverPolicyMissing`] without it.
    pub prover_tee_network: Option<ProverTeeNetwork>,
    /// The prover's wire version, [`ProverWire::V2`] when `None`. The wallet
    /// takes the signed policy and the proofs of this version alone.
    pub prover_wire: Option<ProverWire>,
    /// Refuse queue fallback and status polling for proofs.
    pub prover_sync_only: Option<bool>,
    /// The most UTXOs a spend takes, 1 to 40; 40 when `None`. A spend that
    /// needs more fails with [`WalletError::MergeRequired`] naming this cap,
    /// before proving.
    pub max_spend_inputs: Option<u32>,
    /// For how many milliseconds a spend may take its UTXOs from the last
    /// read ([`Wallet::balances`], [`Wallet::overview`],
    /// [`Wallet::private_balance`], [`Wallet::spendable_utxos`] or
    /// [`Wallet::activity`])
    /// instead of reading the indexer again; `None` reads before every
    /// spend. A send or a confirmation ends the reuse. A UTXO spent
    /// elsewhere since the read fails the spend when it is sent, with
    /// [`WalletError::UtxosAlreadySpent`], as a UTXO spent right after a
    /// read would.
    pub reuse_utxos_ms: Option<u64>,
    /// The SPL mints the wallet holds, each with its token program. A call
    /// that names another mint fails with [`WalletError::MintNotConfigured`],
    /// and [`Wallet::balances`] reports SOL and these only; UTXOs in
    /// other mints are left out. `None` holds every mint the shielded pool
    /// registered: the wallet looks up a mint a call names, and the mints of
    /// UTXOs a read meets.
    pub mints: Option<Vec<MintConfig>>,
    /// Default total priority fee per transaction, in lamports. Each prepare
    /// call can override it, including with zero. `None` adds no priority fee.
    pub priority_fee_lamports: Option<u64>,
}

/// A private wallet. It holds its keys, the asset ids of the mints it has
/// named and the UTXOs its prepared spends reserve, and reads everything else
/// from the chain and the indexer when asked.
///
/// Every call takes `&self` and may run beside the others. A call that
/// selects UTXOs (a spend, a merge) holds them from its selection on, so
/// calls that prepare at the same time take different UTXOs.
pub struct Wallet {
    /// The Solana account the wallet belongs to.
    pub(crate) owner: Pubkey,
    pub(crate) keys: Keys,
    pub(crate) settings: Settings,
    pub(crate) client: SprClient<SolanaRpc>,
    /// The SDK's prover client of [`WalletConfig::prover_url`], the client's too.
    pub(crate) prover: WalletProver,
    /// SOL and the mints the wallet knows.
    pub(crate) assets: Assets,
    /// What its prepared transactions carry, see [`origin`].
    pub(crate) origin: Origin,
    reservations: Mutex<Reservations>,
    /// What is known of sending the prepared transactions still held.
    pub(crate) sent: Mutex<SendStates>,
    /// The last read, for the spends within [`Settings::reuse_utxos`] of it.
    recent: Mutex<RecentRead>,
    /// Confirmed block timestamps, and the slots the RPC had none for,
    /// shared by activity and lookup.
    block_times: Mutex<BlockTimes>,
}

/// What [`WalletConfig`] fixes for as long as the wallet is open.
pub(crate) struct Settings {
    /// [`WalletConfig::max_spend_inputs`].
    pub max_spend_inputs: usize,
    /// [`WalletConfig::reuse_utxos_ms`]; zero reads before every spend.
    pub reuse_utxos: Duration,
    /// [`WalletConfig::priority_fee_lamports`].
    pub priority_fee: Option<u64>,
    /// How a send whose response was lost is looked up.
    pub send_lookup: IndexerPollConfig,
}

impl Settings {
    pub(crate) fn new(config: &WalletConfig) -> Result<Self, WalletError> {
        let max_spend_inputs = match config.max_spend_inputs {
            None => MAX_SPEND_INPUTS,
            Some(max) => usize::try_from(max)
                .ok()
                .filter(|max| (1..=MAX_SPEND_INPUTS).contains(max))
                .ok_or(WalletError::InvalidMaxSpendInputs {
                    max_inputs: max.into(),
                    limit: MAX_SPEND_INPUTS as u64,
                })?,
        };
        Ok(Self {
            max_spend_inputs,
            reuse_utxos: Duration::from_millis(config.reuse_utxos_ms.unwrap_or(0)),
            priority_fee: config.priority_fee_lamports,
            send_lookup: SEND_LOOKUP,
        })
    }

    /// The call's priority fee, or the wallet's default.
    pub(crate) fn fee(&self, given: Option<u64>) -> Option<u64> {
        given.or(self.priority_fee)
    }

    /// `message` with the call's priority fee, or the wallet's default, in
    /// its header. The header is not part of a proof.
    pub(crate) fn with_priority_fee(
        &self,
        mut message: VersionedMessage,
        given: Option<u64>,
    ) -> Result<VersionedMessage, WalletError> {
        let Some(fee) = self.fee(given) else {
            return Ok(message);
        };
        let VersionedMessage::V1(v1) = &mut message else {
            return Err(ClientError::UnsupportedTransactionVersion.into());
        };
        v1.config.priority_fee = Some(fee);
        Ok(message)
    }

    /// The most UTXOs a spend with `outputs` outputs takes: the configured
    /// cap, within what the pinned shapes allow.
    pub(crate) fn input_cap(&self, outputs: usize) -> usize {
        self.max_spend_inputs.min(max_spend_inputs(outputs))
    }
}

/// `url` without its query and fragment, where an API key goes.
fn without_query(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or(url)
}

/// The wallet a transaction was prepared by: a digest of its account, its
/// shielded address and the RPC and indexer URLs, without their queries.
pub(crate) type Origin = [u8; 32];

fn origin(owner: &Pubkey, keys: &Keys, config: &WalletConfig) -> Origin {
    Sha256::new()
        .chain_update(owner)
        .chain_update(keys.address.to_string())
        .chain_update("\n")
        .chain_update(without_query(&config.rpc_url))
        .chain_update("\n")
        .chain_update(without_query(&config.indexer_url))
        .finalize()
        .into()
}

impl Wallet {
    /// Open the wallet of `solana_pubkey` from its signature over
    /// [`derivation_message`](crate::derivation_message). Every request of
    /// the wallet goes through `transport`; it opens no connection itself.
    pub fn open(
        config: WalletConfig,
        solana_pubkey: String,
        derivation_signature: Vec<u8>,
        transport: Transport,
    ) -> Result<Self, WalletError> {
        // The seed of the keys: wiped once they are derived.
        let derivation_signature = Zeroizing::new(derivation_signature);
        let owner = parse_pubkey(&solana_pubkey)?;
        let keys = Keys::derive(&owner, &derivation_signature)?;
        Self::connect(config, owner, keys, transport)
    }

    /// Open the wallet of `solana_pubkey` from keys [`Self::export_keys`]
    /// returned. Fails with [`WalletError::InvalidWalletKeys`] unless each
    /// private key yields its public key. `transport` works as in
    /// [`Self::open`].
    pub fn open_with_keys(
        config: WalletConfig,
        solana_pubkey: String,
        keys: WalletKeys,
        transport: Transport,
    ) -> Result<Self, WalletError> {
        let owner = parse_pubkey(&solana_pubkey)?;
        let keys = Keys::import(&owner, keys)?;
        Self::connect(config, owner, keys, transport)
    }

    /// The wallet of `owner` and `keys`, its SDK clients over `transport`.
    fn connect(
        config: WalletConfig,
        owner: Pubkey,
        keys: Keys,
        transport: Transport,
    ) -> Result<Self, WalletError> {
        let settings = Settings::new(&config)?;
        let origin = origin(&owner, &keys, &config);
        let assets = Assets::new(config.mints)?;
        let wire = config.prover_wire.unwrap_or(ProverWire::V2);
        let prover = WalletProver {
            client: Arc::new(transport.prover(
                config.prover_url,
                config.prover_tee_network,
                wire,
                config.prover_sync_only.unwrap_or(false),
            )?),
            wire,
        };
        // As a custom prover the client fetches every Merkle proof from the
        // indexer itself and sends the prover only complete witnesses.
        let client = SprClient::with_prover(
            transport.solana_rpc(config.rpc_url)?,
            transport.indexer(&config.indexer_url),
            prover.clone(),
        );
        Ok(Self {
            owner,
            keys,
            settings,
            client,
            prover,
            assets,
            origin,
            reservations: Mutex::default(),
            sent: Mutex::default(),
            recent: Mutex::default(),
            block_times: Mutex::default(),
        })
    }

    pub fn shielded_address(&self) -> String {
        self.keys.address.to_string()
    }

    /// The keys [`Self::open_with_keys`] opens this wallet from.
    pub fn export_keys(&self) -> WalletKeys {
        self.keys.export()
    }

    /// SOL for `None`, otherwise a configured or discovered mint.
    pub(crate) fn asset(&self, mint: Option<String>) -> Result<Asset, WalletError> {
        self.assets.resolve(&self.client, mint.as_deref())
    }

    /// Fails a transaction another wallet prepared: of another account, of
    /// other keys, or over other servers.
    pub(crate) fn own(&self, pending: &PreparedTransaction) -> Result<(), WalletError> {
        if pending.origin != self.origin {
            return Err(invalid("another wallet prepared this transaction"));
        }
        Ok(())
    }

    pub(crate) fn reservations(&self) -> MutexGuard<'_, Reservations> {
        lock(&self.reservations)
    }

    pub(crate) fn recent(&self) -> MutexGuard<'_, RecentRead> {
        lock(&self.recent)
    }

    pub(crate) fn block_times(&self) -> MutexGuard<'_, BlockTimes> {
        lock(&self.block_times)
    }
}

/// The guard of `mutex` whether or not a holder panicked: every holder
/// leaves the wallet's state whole.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Both, `first` on a thread of its own while `second` runs here: the
/// network calls of a spend that need nothing from each other.
pub(crate) fn beside<A: Send, B>(
    first: impl FnOnce() -> A + Send,
    second: impl FnOnce() -> B,
) -> (A, B) {
    thread::scope(|scope| {
        let first = scope.spawn(first);
        let second = second();
        let first = first
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        (first, second)
    })
}

/// The wallet's prover and its client's, so both prove through one. It
/// takes only the proofs of its wire version.
#[derive(Clone)]
pub(crate) struct WalletProver {
    pub(crate) client: Arc<ProverClient>,
    wire: ProverWire,
}

impl WalletProver {
    /// `proof` as an instruction of this wire version carries it, to size a
    /// message before its proof.
    pub(crate) fn placeholder<P>(&self, proof: P) -> InstructionProof<P> {
        InstructionProof {
            proof,
            attestation: self.attested().then(ProofAttestation::zeroed),
        }
    }

    /// `proof`, unless its attestation is not what this wire version carries.
    pub(crate) fn accept(&self, proof: Proof) -> Result<Proof, ClientError> {
        if proof.attestation.is_some() != self.attested() {
            return Err(ClientError::ProofParse(format!(
                "the proof is not of prover wire {:?}",
                self.wire
            )));
        }
        Ok(proof)
    }

    fn attested(&self) -> bool {
        self.wire == ProverWire::V2
    }
}

impl Prover for WalletProver {
    fn prove(&self, request: &dyn ProveRequest) -> Result<Proof, ClientError> {
        self.accept(self.client.prove(request)?)
    }

    fn key_set(&self) -> Option<&ProvingKeySet> {
        self.client.key_set()
    }
}
