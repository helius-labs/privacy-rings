//! The whole wallet flow against a live cluster, indexer and prover: register,
//! deposit, private transfer sent with a refreshed blockhash, the recipient's
//! balance, a spend that pays the sender's public account and the recipient's
//! wallet in one proof from a session opened before the transfer from the
//! sender's saved keys, with its network fee paid by another account, and two
//! transfers prepared before either is sent. Each step is the newest entry of
//! its wallets' history. Another test merges UTXOs, and another
//! deposits, transfers and withdraws an SPL token: `ZOLANA_E2E_MINT`, a mint
//! the sender is the mint authority of, or a new mint whose first deposit
//! registers it with the shielded pool, on a cluster that allows that without
//! the protocol authority, as devnet does.
//!
//! Run against a localnet (`just` in this repository starts surfpool, Photon,
//! the prover and the programs), or any cluster that runs this revision's
//! programs:
//!
//! ```sh
//! ZOLANA_E2E_RPC_URL=http://127.0.0.1:8899 \
//! ZOLANA_E2E_INDEXER_URL=http://127.0.0.1:8784 \
//! ZOLANA_E2E_PROVER_URL=http://127.0.0.1:3001 \
//! cargo test -p spr-wallet --test wallet_flow -- --ignored --nocapture
//! ```
//!
//! Every proof comes from the prover at `ZOLANA_E2E_PROVER_URL`, such as
//! devnet's attested prover (`https://devnet.helius-rpc.com/v1/spr?api-key=...`),
//! asked through the test's transport. Unless it is loopback, set
//! `ZOLANA_E2E_TEE_NETWORK` (`mainnet` or `devnet`) for the signed policy the
//! SDK pins.
//!
//! `ZOLANA_E2E_ATTESTED=true` requires the prover's attestation in every
//! proved transaction, as a prover of wire version 2 signs it. `false` hides
//! the network's wire version 2 policy from the wallet, which then asks over
//! version 1, and requires that no proved transaction carries one: for a
//! network that serves both versions, as devnet does.
//!
//! `ZOLANA_E2E_PRIORITY_FEE` gives every transaction that priority fee, in
//! lamports.
//! `ZOLANA_E2E_SENDER_SEED` / `ZOLANA_E2E_RECIPIENT_SEED` (32-byte hex) reuse
//! funded accounts, such as the example's demo accounts, where airdrops are
//! rate limited; otherwise fresh accounts are airdropped.

mod merge;
mod recovery;
mod sol;
mod sponsored_cache;
mod support;
mod token;
