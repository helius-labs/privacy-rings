//! Live hardware test for Ledger devices (Nano S/S+/X, Stax, Flex) running
//! the Solana app.
//!
//! Run with a connected, unlocked Ledger with the Solana app open:
//! ```bash
//! cargo test -p hw-wallet-tests --features ledger --test ledger -- --ignored --nocapture
//! ```
//! Override the derivation path with `LEDGER_DERIVATION_PATH` (default `44'/501'/0'/0'`).

use std::sync::Mutex;

use hw_wallet_tests::{
    assert_derivation_deterministic, assert_derivation_flow,
    ledger::{LedgerWallet, DEFAULT_DERIVATION_PATH},
};

/// USB HID devices are opened exclusively by macOS IOKit (`0xE00002C5`), so
/// serialize live tests when `cargo test` runs them in parallel.
static DEVICE_LOCK: Mutex<()> = Mutex::new(());

fn with_ledger<F: FnOnce(&LedgerWallet)>(f: F) {
    let _guard = DEVICE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = std::env::var("LEDGER_DERIVATION_PATH")
        .unwrap_or_else(|_| DEFAULT_DERIVATION_PATH.to_string());
    let wallet = LedgerWallet::connect(&path)
        .expect("connect to Ledger over USB HID (is it unlocked with the Solana app open?)");
    let config = wallet.app_config().expect("read Ledger Solana app config");
    println!(
        "[ledger] Solana app v{}.{}.{} | blind_signing={} | path={}",
        config.version.0, config.version.1, config.version.2, config.blind_signing_enabled, path
    );
    f(&wallet);
    // Drop the HidDevice before releasing `DEVICE_LOCK` so the next test can
    // open it cleanly.
    drop(wallet);
}

#[test]
#[ignore = "requires a connected, unlocked Ledger with the Solana app open"]
fn ledger_derives_viewing_and_nullifier_keys() {
    with_ledger(|wallet| {
        println!("[ledger] Confirm the off-chain derivation message on your Ledger screen...");
        let identity = assert_derivation_flow(wallet).expect("Ledger derivation flow succeeded");
        println!("[ledger] solana_address:  {}", identity.solana_address);
        println!(
            "[ledger] viewing_pubkey:  {}",
            hex::encode(identity.viewing_pubkey.as_bytes())
        );
        println!("[ledger] shielded_addr:   {}", identity.shielded_address);
    });
}

#[test]
#[ignore = "requires a connected, unlocked Ledger with the Solana app open (2 confirmations)"]
fn ledger_derivation_is_deterministic() {
    with_ledger(|wallet| {
        println!(
            "[ledger] Confirm the off-chain derivation message TWICE on your Ledger screen..."
        );
        let identity = assert_derivation_deterministic(wallet)
            .expect("Ledger derivation is deterministic across signatures");
        println!(
            "[ledger] deterministic viewing_pubkey: {}",
            hex::encode(identity.viewing_pubkey.as_bytes())
        );
    });
}
