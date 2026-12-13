//! The wallet under concurrent use, at scale and over time, on a chain in
//! memory. The heavy variants are ignored: run them with
//! `cargo nextest run -p spr-wallet --run-ignored ignored-only stress`.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    },
    thread::{self, sleep},
};

use spr_transaction::Mint;

use super::*;

mod chain;
mod concurrency;
mod scale;
mod soak;

use self::chain::{Chain, Faults, NONCE, SPENDER};

/// A seeded xorshift generator: the same seed, the same run.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    /// Once in `rate` draws; never for zero.
    pub(crate) fn one_in(&mut self, rate: u64) -> bool {
        rate != 0 && self.below(rate) == 0
    }
}

/// The size a heavy variant reads from the environment.
fn size(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// A second mint the pool has registered, beside [`MINT`].
const OTHER_MINT: Pubkey = Pubkey::new_from_array([8; 32]);

/// A wallet on a chain of its own, shared as a binding shares it: a call that
/// selects UTXOs runs alone, the others beside each other.
struct Shared {
    chain: Arc<Chain>,
    signer: Keypair,
    wallet: RwLock<Wallet>,
    tokens: [Mint; 2],
}

impl Shared {
    fn new(seed: u64, faults: Faults, config: WalletConfig) -> Arc<Self> {
        let chain = Chain::new(seed, faults);
        let signer = Keypair::new();
        let mut wallet = open_over(&signer, config, chain.transport()).unwrap();
        wallet.settings.send_lookup = QUICK;
        Arc::new(Self {
            tokens: [chain.register(MINT, 7), chain.register(OTHER_MINT, 8)],
            chain,
            signer,
            wallet: RwLock::new(wallet),
        })
    }

    /// The wallet with `utxos` UTXOs.
    fn funded(seed: u64, faults: Faults, config: WalletConfig, utxos: u64) -> Arc<Self> {
        let shared = Self::new(seed, faults, config);
        shared.deposit(utxos);
        shared
    }

    /// `count` more UTXOs, one in four of them a token's. Returns their
    /// nullifiers.
    fn deposit(&self, count: u64) -> Vec<[u8; 32]> {
        let wallet = self.read();
        (0..count)
            .map(|index| {
                let asset = match index % 8 {
                    3 => self.tokens[0],
                    7 => self.tokens[1],
                    _ => Mint::SOL,
                };
                self.chain.deposit(&wallet, asset, 10 + index % 7)
            })
            .collect()
    }

    fn read(&self) -> RwLockReadGuard<'_, Wallet> {
        self.wallet.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Wallet> {
        self.wallet.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The signer's signature of `pending`'s message.
    fn signature(&self, pending: &PreparedTransaction) -> Signature {
        self.signer.sign_message(&pending.message())
    }

    fn signatures(&self, pending: &PreparedTransaction) -> Vec<Vec<u8>> {
        vec![self.signature(pending).as_ref().to_vec()]
    }

    /// How many prepared transactions hold UTXOs.
    fn reservations(&self) -> usize {
        self.read().reservations().reserved.len()
    }
}

/// A wallet that reuses a read for a minute.
fn reusing() -> WalletConfig {
    WalletConfig {
        reuse_utxos_ms: Some(60_000),
        ..config()
    }
}

/// What `prepare_spend` does around its proof: select UTXOs of `mint` that
/// cover `amount`, build the message and reserve them.
fn prepare_spend(
    wallet: &mut Wallet,
    mint: Pubkey,
    amount: u64,
) -> Result<PreparedTransaction, WalletError> {
    let spendable = wallet.recent_utxos()?;
    let reserved = wallet.reserved()?;
    let inputs = select_spend_excluding(spendable.utxos(), mint, amount, &reserved)
        .map_err(|failure| spend_failure(amount, failure))?;
    let inputs = within_cap(inputs, amount, wallet.settings.input_cap(2))?;
    spend_of(wallet, nullifiers(&inputs))
}

/// A prepared spend of the UTXOs with `spends`, which it reserves. Its
/// message names them for the chain, and no two are the same.
fn spend_of(wallet: &Wallet, spends: Vec<[u8; 32]>) -> Result<PreparedTransaction, WalletError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut data = NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes().to_vec();
    assert_eq!(data.len(), NONCE);
    data.extend(spends.iter().flatten());
    let spend = Instruction {
        program_id: SPENDER,
        accounts: Vec::new(),
        data,
    };
    let message = crate::prepared::message(&wallet.owner, &[spend])?;
    let operation = Operation::Spend {
        mint: None,
        payments: Vec::new(),
        created_token_accounts: Vec::new(),
    };
    wallet.reserve(wallet.pending(operation, message)?, spends)
}

/// A UTXO of a read the test plants: of SOL, with a nullifier of its own.
fn planted(index: u64) -> WalletUtxo {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&index.to_le_bytes());
    WalletUtxo {
        utxo_hash: id,
        nullifier: id,
        ..utxo(10, 0, 0)
    }
}

/// `utxos` as the wallet's last read, just made.
fn plant(wallet: &Wallet, utxos: Vec<WalletUtxo>) {
    wallet.recent().utxos = Some((Instant::now(), spendable(utxos)));
}

/// What `work` returns on each of `threads` threads. A thread still running
/// after `limit` fails the test instead of hanging it.
fn on_threads<T: Send + 'static>(
    threads: usize,
    limit: Duration,
    work: impl Fn(usize) -> T + Send + Sync + 'static,
) -> Vec<T> {
    let work = Arc::new(work);
    let handles: Vec<_> = (0..threads)
        .map(|index| {
            let work = Arc::clone(&work);
            thread::spawn(move || work(index))
        })
        .collect();
    let deadline = Instant::now() + limit;
    handles
        .into_iter()
        .map(|handle| {
            while !handle.is_finished() {
                assert!(
                    Instant::now() < deadline,
                    "a call has not returned after {limit:?}: deadlock"
                );
                sleep(Duration::from_millis(1));
            }
            handle
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
        .collect()
}
