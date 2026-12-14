//! Live end-to-end wallet flows against a cluster, indexer, and prover.
//!
//! ```sh
//! ZOLANA_E2E_RPC_URL=http://127.0.0.1:8899 \
//! ZOLANA_E2E_INDEXER_URL=http://127.0.0.1:8784 \
//! ZOLANA_E2E_PROVER_URL=http://127.0.0.1:3001 \
//! cargo test -p spr-wallet --test wallet_flow -- --ignored --nocapture
//! ```

mod merge;
mod recovery;
mod sol;
mod support;
mod token;
