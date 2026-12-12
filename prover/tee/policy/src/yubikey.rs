//! The PC/SC transport to a YubiKey that is plugged in, and the PIN prompt of
//! its signer.

use anyhow::{bail, Context as _, Result};
use pcsc::{Card, Context, Disposition, Protocols, Scope, ShareMode, Transaction, MAX_BUFFER_SIZE};
use zeroize::Zeroizing;

use crate::piv::{self, Connection, PivSigner, Slot, Transport};

/// The system's own smart card services stay connected to a YubiKey, so the
/// connection is shared and a card transaction keeps them off it.
impl Connection for Card {
    fn exclusive<R>(
        &mut self,
        exchange: impl FnOnce(&mut dyn Transport) -> Result<R>,
    ) -> Result<R> {
        let mut transaction = self
            .transaction()
            .context("take the YubiKey for a signature")?;
        exchange(&mut transaction)
    }
}

impl Transport for Transaction<'_> {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let mut answer = [0u8; MAX_BUFFER_SIZE];
        let card: &Card = self;
        let answer = card
            .transmit(command, &mut answer)
            .context("talk to the YubiKey")?;
        Ok(answer.to_vec())
    }
}

/// A slot of a YubiKey, which asks for its PIN on the terminal.
pub type YubiKeySigner = PivSigner<Card>;

/// The Ed25519 key in `slot` of the YubiKey with the serial number `serial`,
/// or of the only one that is plugged in.
pub fn open(slot: Slot, serial: Option<u32>) -> Result<YubiKeySigner> {
    let context = Context::establish(Scope::User).context("reach the smart card service")?;
    let readers = context
        .list_readers_owned()
        .context("list the smart card readers")?;
    let mut yubikeys = Vec::new();
    // A YubiKey another program holds to itself; it may still not be the one asked for.
    let mut closed = Vec::new();
    for name in &readers {
        let shown = name.to_string_lossy();
        if !shown.to_ascii_lowercase().contains("yubikey") {
            continue;
        }
        let mut card = match context.connect(name, ShareMode::Shared, Protocols::T1) {
            Ok(card) => card,
            Err(error) => {
                closed.push(format!("{shown} ({error})"));
                continue;
            }
        };
        match piv::serial(&mut card) {
            Ok(serial) => yubikeys.push((serial, card)),
            Err(error) => {
                closed.push(format!("{shown} ({error:#})"));
                leave(card);
            }
        }
    }
    let found = match (yubikeys.is_empty(), closed.is_empty()) {
        (true, true) => bail!("no YubiKey is plugged in"),
        (_, true) => format!("found {}", serials(&yubikeys)),
        (true, false) => format!("could not open {}", closed.join(", ")),
        (false, false) => format!(
            "found {}, could not open {}",
            serials(&yubikeys),
            closed.join(", ")
        ),
    };
    let chosen = match serial {
        Some(wanted) => yubikeys.iter().position(|(serial, _)| *serial == wanted),
        None => (yubikeys.len() == 1 && closed.is_empty()).then_some(0),
    };
    let reader = chosen.map(|index| yubikeys.swap_remove(index).1);
    for (_, card) in yubikeys {
        leave(card);
    }
    let reader = match (reader, serial) {
        (Some(reader), _) => reader,
        (None, Some(wanted)) => bail!("YubiKey {wanted} is not available: {found}"),
        (None, None) => bail!("name the YubiKey that signs as yubikey:<slot>@<serial>: {found}"),
    };
    PivSigner::new(reader, slot, prompt_pin)
}

/// Lets go of a YubiKey that does not sign. Dropping the connection would
/// reset the card and with it what other programs have set up on it.
fn leave(card: Card) {
    // A card that cannot be left alone is reset by the drop, as before.
    let _ = card.disconnect(Disposition::LeaveCard);
}

fn serials(yubikeys: &[(u32, Card)]) -> String {
    let serials: Vec<_> = yubikeys
        .iter()
        .map(|(serial, _)| serial.to_string())
        .collect();
    serials.join(", ")
}

fn prompt_pin() -> Result<Zeroizing<String>> {
    rpassword::prompt_password("YubiKey PIV PIN: ")
        .map(Zeroizing::new)
        .context("read the PIN")
}
