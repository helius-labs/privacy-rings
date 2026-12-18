//! Minimal Ledger Solana HID transport (`INS_GET_CONFIG`, `INS_GET_PUBKEY`,
//! `INS_SIGN_OFFCHAIN`) using only `hidapi`.

use std::sync::{mpsc, OnceLock};

use hidapi::{HidApi, HidDevice};
use zeroize::Zeroizing;

use crate::{HardwareWallet, HwWalletError};

const LEDGER_VID: u16 = 0x2c97;
const LEDGER_USAGE_PAGE: u16 = 0xffa0;
const HID_PACKET_SIZE: usize = 64;
const HID_CHANNEL: [u8; 2] = [0x01, 0x01];
const TAG_APDU: u8 = 0x05;

const CLA: u8 = 0xe0;
const INS_GET_CONFIG: u8 = 0x04;
const INS_GET_PUBKEY: u8 = 0x05;
const INS_SIGN_OFFCHAIN: u8 = 0x07;

const P1_NON_CONFIRM: u8 = 0x00;
const P1_CONFIRM: u8 = 0x01;
const P2_INIT: u8 = 0x00;
const P2_EXTEND: u8 = 0x01;
const P2_MORE: u8 = 0x02;
const MAX_APDU_CHUNK: usize = 255;

const SW_OK: u16 = 0x9000;
const SW_LOCKED_DEVICE: u16 = 0x5515;
const SW_BLIND_SIGNING_REQUIRED: u16 = 0x6808;
const SW_USER_REJECTED: u16 = 0x6985;
const SW_INS_NOT_SUPPORTED: u16 = 0x6d00;
const SW_CLA_NOT_SUPPORTED: u16 = 0x6e00;

pub const DEFAULT_DERIVATION_PATH: &str = "44'/501'/0'/0'";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub blind_signing_enabled: bool,
    pub pubkey_display_mode: u8,
    pub version: (u8, u8, u8),
}

pub struct LedgerWallet {
    device: HidDevice,
    derivation_path: Vec<u8>,
}

impl LedgerWallet {
    /// Connects to the first Ledger device over USB HID using `path`
    /// (e.g. `"44'/501'/0'/0'"`).
    pub fn connect(path: &str) -> Result<Self, HwWalletError> {
        let derivation_path = serialize_bip32_path(path)?;
        let device = open_ledger_hid_device()?;

        Ok(Self {
            device,
            derivation_path,
        })
    }

    /// Queries the Solana app configuration and version (`0xe0 0x04`).
    pub fn app_config(&self) -> Result<AppConfig, HwWalletError> {
        let resp = self.send_chunked(INS_GET_CONFIG, P1_NON_CONFIRM, &[])?;
        if resp.len() < 5 {
            return Err(HwWalletError::Protocol(format!(
                "expected >= 5 config bytes, got {}",
                resp.len()
            )));
        }
        Ok(AppConfig {
            blind_signing_enabled: resp[0] != 0,
            pubkey_display_mode: resp[1],
            version: (resp[2], resp[3], resp[4]),
        })
    }

    fn send_chunked(&self, ins: u8, p1: u8, payload: &[u8]) -> Result<Vec<u8>, HwWalletError> {
        if payload.is_empty() {
            return self.exchange_apdu(ins, p1, P2_INIT, &[]);
        }

        let mut offset = 0;
        let mut p2 = P2_INIT;
        while payload.len() - offset > MAX_APDU_CHUNK {
            let chunk = &payload[offset..offset + MAX_APDU_CHUNK];
            self.exchange_apdu(ins, p1, p2 | P2_MORE, chunk)?;
            offset += MAX_APDU_CHUNK;
            p2 |= P2_EXTEND;
        }
        self.exchange_apdu(ins, p1, p2, &payload[offset..])
    }

    fn exchange_apdu(
        &self,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
    ) -> Result<Vec<u8>, HwWalletError> {
        if data.len() > MAX_APDU_CHUNK {
            return Err(HwWalletError::Protocol(
                "APDU chunk exceeds 255 bytes".into(),
            ));
        }

        let mut apdu = Vec::with_capacity(5 + data.len());
        apdu.extend_from_slice(&[CLA, ins, p1, p2, data.len() as u8]);
        apdu.extend_from_slice(data);

        self.write_hid_apdu(&apdu)?;
        let raw = self.read_hid_apdu()?;
        if raw.len() < 2 {
            return Err(HwWalletError::Protocol(
                "APDU response shorter than 2 bytes".into(),
            ));
        }

        let split = raw.len() - 2;
        let sw = u16::from_be_bytes([raw[split], raw[split + 1]]);
        match sw {
            SW_OK => Ok(raw[..split].to_vec()),
            SW_LOCKED_DEVICE => Err(HwWalletError::LockedDevice),
            SW_USER_REJECTED => Err(HwWalletError::UserRejected),
            SW_BLIND_SIGNING_REQUIRED => Err(HwWalletError::BlindSigningRequired),
            SW_CLA_NOT_SUPPORTED | SW_INS_NOT_SUPPORTED => Err(HwWalletError::AppNotOpen(sw)),
            other => Err(HwWalletError::StatusWord(other)),
        }
    }

    fn write_hid_apdu(&self, apdu: &[u8]) -> Result<(), HwWalletError> {
        let total_len: u16 = apdu
            .len()
            .try_into()
            .map_err(|_| HwWalletError::Protocol("APDU exceeds u16 length".into()))?;

        let mut offset = 0usize;
        let mut seq = 0u16;
        while offset < apdu.len() || seq == 0 {
            // Byte 0 is the HID report ID (0x00) required by hidapi::write.
            let mut packet = [0u8; 1 + HID_PACKET_SIZE];
            packet[1] = HID_CHANNEL[0];
            packet[2] = HID_CHANNEL[1];
            packet[3] = TAG_APDU;
            packet[4..6].copy_from_slice(&seq.to_be_bytes());

            let header_end = if seq == 0 {
                packet[6..8].copy_from_slice(&total_len.to_be_bytes());
                8
            } else {
                6
            };

            let space = packet.len() - header_end;
            let take = space.min(apdu.len().saturating_sub(offset));
            packet[header_end..header_end + take].copy_from_slice(&apdu[offset..offset + take]);

            self.device
                .write(&packet)
                .map_err(|e| HwWalletError::Transport(e.to_string()))?;

            offset += take;
            seq = seq
                .checked_add(1)
                .ok_or_else(|| HwWalletError::Protocol("HID sequence overflow".into()))?;
        }
        Ok(())
    }

    fn read_hid_apdu(&self) -> Result<Vec<u8>, HwWalletError> {
        let mut response = Vec::new();
        let mut expected_len = 0usize;
        let mut seq = 0u16;

        loop {
            let mut buf = [0u8; HID_PACKET_SIZE];
            let n = self
                .device
                .read(&mut buf)
                .map_err(|e| HwWalletError::Transport(e.to_string()))?;
            if n < 5 {
                return Err(HwWalletError::Protocol(format!(
                    "short HID packet: {n} bytes"
                )));
            }
            if buf[0..2] != HID_CHANNEL || buf[2] != TAG_APDU {
                return Err(HwWalletError::Protocol(format!(
                    "unexpected HID frame header: {:02x?}",
                    &buf[0..3]
                )));
            }
            let got_seq = u16::from_be_bytes([buf[3], buf[4]]);
            if got_seq != seq {
                return Err(HwWalletError::Protocol(format!(
                    "out-of-order HID packet: expected {seq}, got {got_seq}"
                )));
            }

            let data_start = if seq == 0 {
                if n < 7 {
                    return Err(HwWalletError::Protocol(
                        "initial HID packet missing length".into(),
                    ));
                }
                expected_len = usize::from(u16::from_be_bytes([buf[5], buf[6]]));
                response.reserve(expected_len);
                7
            } else {
                5
            };

            response.extend_from_slice(&buf[data_start..n]);
            if response.len() >= expected_len {
                response.truncate(expected_len);
                return Ok(response);
            }
            seq = seq
                .checked_add(1)
                .ok_or_else(|| HwWalletError::Protocol("HID response sequence overflow".into()))?;
        }
    }
}

impl HardwareWallet for LedgerWallet {
    fn name(&self) -> &'static str {
        "Ledger (Solana app)"
    }

    fn pubkey(&self) -> Result<[u8; 32], HwWalletError> {
        let resp = self.send_chunked(INS_GET_PUBKEY, P1_NON_CONFIRM, &self.derivation_path)?;
        resp.try_into().map_err(|v: Vec<u8>| {
            HwWalletError::Protocol(format!("expected 32-byte pubkey, got {}", v.len()))
        })
    }

    fn sign_offchain_message(&self, message: &[u8]) -> Result<Zeroizing<[u8; 64]>, HwWalletError> {
        // Ledger Solana app expects a single-signer path prefix: [1u8] || path || message.
        let mut payload = Vec::with_capacity(1 + self.derivation_path.len() + message.len());
        payload.push(1);
        payload.extend_from_slice(&self.derivation_path);
        payload.extend_from_slice(message);

        let resp = Zeroizing::new(self.send_chunked(INS_SIGN_OFFCHAIN, P1_CONFIRM, &payload)?);
        let sig: [u8; 64] = resp.as_slice().try_into().map_err(|_| {
            HwWalletError::Protocol(format!("expected 64-byte signature, got {}", resp.len()))
        })?;
        Ok(Zeroizing::new(sig))
    }
}

/// Opens the Ledger HID interface on one dedicated long-lived thread.
///
/// On macOS, `hidapi`'s `hid_init()` binds the global `IOHIDManager` to the
/// calling thread's `CFRunLoop`. If a `cargo test` worker thread initializes
/// `HidApi` and exits, a subsequent test thread touching `IOHIDManager` traps
/// (`SIGTRAP`). Running all `HidApi` enumeration/open calls on one thread that
/// stays alive avoids tearing down that `CFRunLoop`.
fn open_ledger_hid_device() -> Result<HidDevice, HwWalletError> {
    type OpenReply = mpsc::Sender<Result<HidDevice, HwWalletError>>;

    static OPENER: OnceLock<mpsc::Sender<OpenReply>> = OnceLock::new();
    let tx = OPENER.get_or_init(|| {
        let (req_tx, req_rx) = mpsc::channel::<OpenReply>();
        std::thread::Builder::new()
            .name("ledger-hid-opener".into())
            .spawn(move || {
                for reply_tx in req_rx {
                    let res = HidApi::new()
                        .map_err(|e| HwWalletError::Transport(e.to_string()))
                        .and_then(|api| {
                            let info = api
                                .device_list()
                                .find(|dev| {
                                    dev.vendor_id() == LEDGER_VID
                                        && (dev.usage_page() == LEDGER_USAGE_PAGE
                                            || (dev.usage_page() == 0
                                                && dev.interface_number() == 0))
                                })
                                .ok_or(HwWalletError::DeviceNotFound)?;
                            info.open_device(&api)
                                .map_err(|e| HwWalletError::Transport(e.to_string()))
                        });
                    let _ = reply_tx.send(res);
                }
            })
            .expect("spawn ledger-hid-opener thread");
        req_tx
    });

    let (reply_tx, reply_rx) = mpsc::channel();
    tx.send(reply_tx)
        .map_err(|_| HwWalletError::Transport("HID opener thread terminated".into()))?;
    reply_rx
        .recv()
        .map_err(|_| HwWalletError::Transport("HID opener thread dropped reply".into()))?
}

/// Serializes a BIP32 path in Ledger Solana format: `[depth] || u32_be(idx | 0x80000000)*`.
/// All components are promoted to hardened indices per SLIP-0010 for Ed25519.
fn serialize_bip32_path(path: &str) -> Result<Vec<u8>, HwWalletError> {
    let trimmed = path.strip_prefix("m/").unwrap_or(path);
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || parts.len() > u8::MAX as usize {
        return Err(HwWalletError::InvalidPath(path.to_string()));
    }

    let mut out = Vec::with_capacity(1 + parts.len() * 4);
    out.push(parts.len() as u8);
    for part in parts {
        let digits = part
            .strip_suffix('\'')
            .or_else(|| part.strip_suffix('h'))
            .or_else(|| part.strip_suffix('H'))
            .unwrap_or(part);
        let index: u32 = digits
            .parse()
            .map_err(|_| HwWalletError::InvalidPath(path.to_string()))?;
        if index >= 0x8000_0000 {
            return Err(HwWalletError::InvalidPath(path.to_string()));
        }
        out.extend_from_slice(&(index | 0x8000_0000).to_be_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip32_path_encoding_promotes_to_hardened() {
        let encoded = serialize_bip32_path("44'/501'/0'/0'").unwrap();
        assert_eq!(
            encoded,
            [
                4, 0x80, 0x00, 0x00, 44, 0x80, 0x00, 0x01, 0xf5, 0x80, 0x00, 0x00, 0, 0x80, 0x00,
                0x00, 0,
            ]
        );
        assert_eq!(serialize_bip32_path("m/44/501/0/0").unwrap(), encoded);
    }
}
