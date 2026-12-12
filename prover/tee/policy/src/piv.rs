//! An Ed25519 signer in a PIV slot of a YubiKey (firmware 5.7 or later), over
//! any transport that carries command APDUs. The `yubikey` feature adds the
//! PC/SC transport; the exchange is always built, so its tests need no reader.

use std::{fmt, str::FromStr, sync::Mutex};

use anyhow::{anyhow, bail, ensure, Context, Result};
use zeroize::Zeroizing;

use crate::kms::Ed25519Signer;

const PIV_AID: [u8; 5] = [0xa0, 0x00, 0x00, 0x03, 0x08];
const INS_VERIFY: u8 = 0x20;
const INS_GENERAL_AUTHENTICATE: u8 = 0x87;
const INS_SELECT: u8 = 0xa4;
const INS_GET_RESPONSE: u8 = 0xc0;
/// YubiKey extensions to PIV.
const INS_GET_METADATA: u8 = 0xf7;
const INS_GET_SERIAL: u8 = 0xf8;
const ALGORITHM_ED25519: u8 = 0xe0;
/// Marks a command whose data continues in the next one.
const CLA_CHAINED: u8 = 0x10;
/// The most data bytes one short command carries.
const MAX_COMMAND_DATA: usize = 255;
const PIN_LEN: usize = 8;
/// More than any answer to a command here; a card that keeps announcing more is refused.
const MAX_ANSWER: usize = 4096;

const SW_OK: u16 = 0x9000;
const SW_SECURITY_STATUS: u16 = 0x6982;
const SW_PIN_BLOCKED: u16 = 0x6983;
const SW_NOT_FOUND: u16 = 0x6a82;
const SW_NO_REFERENCE_DATA: u16 = 0x6a88;
const SW_UNKNOWN_INSTRUCTION: u16 = 0x6d00;

const TAG_DYNAMIC_AUTHENTICATION: u8 = 0x7c;
const TAG_CHALLENGE: u8 = 0x81;
const TAG_RESPONSE: u8 = 0x82;
const TAG_METADATA_ALGORITHM: u8 = 0x01;
const TAG_METADATA_POLICY: u8 = 0x02;
const TAG_METADATA_PUBLIC_KEY: u8 = 0x04;
const TAG_PUBLIC_POINT: u8 = 0x86;
/// The policy value of a slot that asks for no PIN, or for no touch.
const POLICY_NEVER: u8 = 0x01;

/// Carries one command APDU to the card and returns its answer, the two
/// status bytes last.
pub trait Transport {
    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}

/// A connection to a card that other programs may be using too.
pub trait Connection {
    /// Runs `exchange` with the card to this program alone, so nothing
    /// selects another application between the PIN and the signature.
    fn exclusive<R>(&mut self, exchange: impl FnOnce(&mut dyn Transport) -> Result<R>)
        -> Result<R>;
}

/// The serial number of the YubiKey behind `card`, which tells several that
/// are plugged in apart.
pub fn serial(card: &mut impl Connection) -> Result<u32> {
    card.exclusive(|card| Piv::select(card)?.serial())
}

/// A PIV slot that can hold a signing key: `9a`, `9c`, `9d`, `9e` or a
/// retired slot, `82` to `95`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot(u8);

impl Slot {
    /// The digital signature slot, which asks for the PIN before every signature.
    pub const SIGNATURE: Self = Self(0x9c);
}

impl FromStr for Slot {
    type Err = anyhow::Error;

    fn from_str(slot: &str) -> Result<Self> {
        match u8::from_str_radix(slot, 16) {
            Ok(id @ (0x9a | 0x9c | 0x9d | 0x9e | 0x82..=0x95)) if slot.len() == 2 => Ok(Self(id)),
            _ => bail!("{slot:?} is no PIV key slot: use 9a, 9c, 9d, 9e or 82 to 95"),
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}", self.0)
    }
}

/// The Ed25519 key of a slot and what the YubiKey asks for before it signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotKey {
    pub public_key: [u8; 32],
    pub pin_required: bool,
    pub touch_required: bool,
}

/// The PIV application of one card.
struct Piv<'a> {
    transport: &'a mut dyn Transport,
}

impl<'a> Piv<'a> {
    fn select(transport: &'a mut dyn Transport) -> Result<Self> {
        let mut piv = Self { transport };
        let (_, status) = piv.exchange(INS_SELECT, 0x04, 0x00, &PIV_AID)?;
        ensure!(
            status == SW_OK,
            "the card has no PIV application ({status:04x})"
        );
        Ok(piv)
    }

    fn serial(&mut self) -> Result<u32> {
        let (serial, status) = self.exchange(INS_GET_SERIAL, 0x00, 0x00, &[])?;
        ensure!(
            status == SW_OK,
            "the YubiKey names no serial number ({status:04x})"
        );
        let serial: [u8; 4] = serial
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("the YubiKey's serial number is not 4 bytes"))?;
        Ok(u32::from_be_bytes(serial))
    }

    fn slot_key(&mut self, slot: Slot) -> Result<SlotKey> {
        let (metadata, status) = self.exchange(INS_GET_METADATA, 0x00, slot.0, &[])?;
        match status {
            SW_OK => {}
            SW_NOT_FOUND | SW_NO_REFERENCE_DATA => bail!("slot {slot} holds no key"),
            SW_UNKNOWN_INSTRUCTION => {
                bail!("the YubiKey's firmware reports no key metadata: Ed25519 needs 5.7 or later")
            }
            _ => bail!("the YubiKey refused to describe slot {slot} ({status:04x})"),
        }
        let malformed = || anyhow!("the YubiKey's description of slot {slot} is malformed");
        match find(&metadata, TAG_METADATA_ALGORITHM).ok_or_else(malformed)? {
            [ALGORITHM_ED25519] => {}
            algorithm => bail!(
                "slot {slot} holds a key of algorithm {}, not Ed25519",
                hex::encode(algorithm)
            ),
        }
        let &[pin, touch] = find(&metadata, TAG_METADATA_POLICY).ok_or_else(malformed)? else {
            return Err(malformed());
        };
        let public_key = find(&metadata, TAG_METADATA_PUBLIC_KEY)
            .and_then(|key| find(key, TAG_PUBLIC_POINT))
            .and_then(|point| point.try_into().ok())
            .ok_or_else(malformed)?;
        Ok(SlotKey {
            public_key,
            pin_required: pin != POLICY_NEVER,
            touch_required: touch != POLICY_NEVER,
        })
    }

    fn verify_pin(&mut self, pin: &str) -> Result<()> {
        ensure!(
            (6..=PIN_LEN).contains(&pin.len()),
            "a PIV PIN has 6 to {PIN_LEN} characters"
        );
        let mut padded = Zeroizing::new([0xff; PIN_LEN]);
        for (padded, byte) in padded.iter_mut().zip(pin.bytes()) {
            *padded = byte;
        }
        let (_, status) = self.exchange(INS_VERIFY, 0x00, 0x80, padded.as_slice())?;
        match status {
            SW_OK => Ok(()),
            SW_PIN_BLOCKED => bail!("the PIN is blocked: unblock it with the PUK"),
            status if status & 0xfff0 == 0x63c0 => {
                bail!("wrong PIN, {} tries left", status & 0x000f)
            }
            _ => bail!("the YubiKey refused the PIN ({status:04x})"),
        }
    }

    /// The slot's Ed25519 signature over `message`, which the card signs as
    /// it is: nothing hashes it first.
    fn sign(&mut self, slot: Slot, message: &[u8]) -> Result<[u8; 64]> {
        let request = [tlv(TAG_RESPONSE, &[])?, tlv(TAG_CHALLENGE, message)?].concat();
        let command = tlv(TAG_DYNAMIC_AUTHENTICATION, &request)?;
        let (answer, status) = self.exchange(
            INS_GENERAL_AUTHENTICATE,
            ALGORITHM_ED25519,
            slot.0,
            &command,
        )?;
        match status {
            SW_OK => {}
            SW_SECURITY_STATUS => {
                bail!("the YubiKey did not sign: the PIN was not verified or nobody touched it")
            }
            _ => bail!("the YubiKey refused to sign with slot {slot} ({status:04x})"),
        }
        find(&answer, TAG_DYNAMIC_AUTHENTICATION)
            .and_then(|answer| find(answer, TAG_RESPONSE))
            .and_then(|signature| signature.try_into().ok())
            .context("the YubiKey's answer holds no 64-byte signature")
    }

    /// Sends one command, chained over as many APDUs as its data needs, and
    /// collects an answer the card returns in parts.
    fn exchange(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<(Vec<u8>, u16)> {
        let mut rest = data;
        while rest.len() > MAX_COMMAND_DATA {
            let (chunk, tail) = rest.split_at(MAX_COMMAND_DATA);
            let (_, status) = self.command(CLA_CHAINED, [ins, p1, p2], chunk)?;
            ensure!(
                status == SW_OK,
                "the YubiKey refused part of a command ({status:04x})"
            );
            rest = tail;
        }
        let (mut answer, mut status) = self.command(0x00, [ins, p1, p2], rest)?;
        while status >> 8 == 0x61 {
            let (more, next) = self.command(0x00, [INS_GET_RESPONSE, 0x00, 0x00], &[])?;
            answer.extend_from_slice(&more);
            ensure!(answer.len() <= MAX_ANSWER, "the card's answer does not end");
            status = next;
        }
        Ok((answer, status))
    }

    /// One APDU: its answer and its status.
    fn command(&mut self, class: u8, header: [u8; 3], data: &[u8]) -> Result<(Vec<u8>, u16)> {
        let [ins, p1, p2] = header;
        // The data of a VERIFY is the PIN.
        let mut command = Zeroizing::new(vec![class, ins, p1, p2, u8::try_from(data.len())?]);
        command.extend_from_slice(data);
        let mut answer = self.transport.transmit(&command)?;
        let status = answer
            .len()
            .checked_sub(2)
            .map(|data_len| answer.split_off(data_len))
            .and_then(|status| <[u8; 2]>::try_from(status).ok())
            .context("the card's answer has no status")?;
        Ok((answer, u16::from_be_bytes(status)))
    }
}

/// A BER-TLV with a length of up to two bytes.
fn tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![tag];
    match value.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend_from_slice(&[0x81, len as u8]),
        len => {
            let len = u16::try_from(len).context("the message is too long for one command")?;
            out.push(0x82);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
    out.extend_from_slice(value);
    Ok(out)
}

/// The value of the first BER-TLV in `input` tagged `wanted`.
fn find(mut input: &[u8], wanted: u8) -> Option<&[u8]> {
    loop {
        let (&tag, rest) = input.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => {
                let (&len, rest) = rest.split_first()?;
                (usize::from(len), rest)
            }
            0x82 => {
                let (len, rest) = rest.split_first_chunk::<2>()?;
                (usize::from(u16::from_be_bytes(*len)), rest)
            }
            _ => return None,
        };
        let (value, rest) = rest.split_at_checked(len)?;
        if tag == wanted {
            return Some(value);
        }
        input = rest;
    }
}

/// Asks the signer for the PIV PIN.
pub type PinPrompt = fn() -> Result<Zeroizing<String>>;

/// An Ed25519 key in a PIV slot. The key never leaves the card; `pin` is
/// asked for the PIN before each signature of a slot that requires one.
pub struct PivSigner<C> {
    card: Mutex<C>,
    slot: Slot,
    key: SlotKey,
    serial: u32,
    pin: PinPrompt,
}

impl<C: Connection> PivSigner<C> {
    /// Refuses a card without PIV and a slot that holds no Ed25519 key.
    pub fn new(mut card: C, slot: Slot, pin: PinPrompt) -> Result<Self> {
        let (serial, key) = card.exclusive(|card| {
            let mut piv = Piv::select(card)?;
            Ok((piv.serial()?, piv.slot_key(slot)?))
        })?;
        Ok(Self {
            card: Mutex::new(card),
            slot,
            key,
            serial,
            pin,
        })
    }

    pub fn key(&self) -> SlotKey {
        self.key
    }

    pub fn serial(&self) -> u32 {
        self.serial
    }
}

impl<C: Connection + Send> Ed25519Signer for PivSigner<C> {
    fn public_key(&self) -> [u8; 32] {
        self.key.public_key
    }

    async fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let mut card = self
            .card
            .lock()
            .map_err(|_| anyhow!("an earlier use of the YubiKey panicked"))?;
        // Asked before the card is taken, so no transaction waits on a person.
        let pin = self.key.pin_required.then(self.pin).transpose()?;
        // Another program may have selected another application since `new`.
        card.exclusive(|card| {
            let mut piv = Piv::select(card)?;
            if let Some(pin) = &pin {
                piv.verify_pin(pin)?;
            }
            piv.sign(self.slot, message)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ed25519_dalek::{Signer, SigningKey, Verifier};

    use super::*;

    /// The most bytes the card returns at once, so longer answers come in parts.
    const ANSWER_PART: usize = 40;
    const PIN: &str = "123456";

    /// A card that speaks the commands above for one slot.
    struct Card {
        key: SigningKey,
        algorithm: u8,
        pin_policy: u8,
        touch_policy: u8,
        held: bool,
        verified: bool,
        tries: u16,
        chained: Vec<u8>,
        unsent: Vec<u8>,
        commands: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Card {
        fn new() -> Self {
            Self {
                key: SigningKey::from_bytes(&[7; 32]),
                algorithm: ALGORITHM_ED25519,
                pin_policy: 0x03,
                touch_policy: 0x02,
                held: true,
                verified: false,
                tries: 3,
                chained: Vec::new(),
                unsent: Vec::new(),
                commands: Arc::default(),
            }
        }

        fn answer(&mut self, ins: u8, p2: u8, data: &[u8]) -> (Vec<u8>, u16) {
            match ins {
                INS_SELECT if data == PIV_AID => {
                    // Selecting the application forgets a verified PIN.
                    self.verified = false;
                    (vec![], SW_OK)
                }
                INS_GET_SERIAL => (36_932_985u32.to_be_bytes().to_vec(), SW_OK),
                INS_GET_METADATA if !self.held || p2 != Slot::SIGNATURE.0 => (vec![], SW_NOT_FOUND),
                INS_GET_METADATA => {
                    let point = tlv(TAG_PUBLIC_POINT, self.key.verifying_key().as_bytes());
                    let metadata = [
                        tlv(TAG_METADATA_ALGORITHM, &[self.algorithm]),
                        tlv(TAG_METADATA_POLICY, &[self.pin_policy, self.touch_policy]),
                        tlv(0x03, &[0x01]),
                        tlv(TAG_METADATA_PUBLIC_KEY, &point),
                    ]
                    .concat();
                    (metadata, SW_OK)
                }
                INS_VERIFY => {
                    let mut padded = [0xff; PIN_LEN];
                    padded[..PIN.len()].copy_from_slice(PIN.as_bytes());
                    if self.tries == 0 {
                        (vec![], SW_PIN_BLOCKED)
                    } else if data == padded {
                        self.verified = true;
                        (vec![], SW_OK)
                    } else {
                        self.tries -= 1;
                        (vec![], 0x63c0 | self.tries)
                    }
                }
                INS_GENERAL_AUTHENTICATE => {
                    if self.pin_policy != POLICY_NEVER && !self.verified {
                        return (vec![], SW_SECURITY_STATUS);
                    }
                    // A slot of PIN policy `always` asks again before the next signature.
                    self.verified = false;
                    let request = find(data, TAG_DYNAMIC_AUTHENTICATION).unwrap();
                    assert_eq!(find(request, TAG_RESPONSE), Some(&[][..]));
                    let message = find(request, TAG_CHALLENGE).unwrap();
                    let signature = tlv(TAG_RESPONSE, &self.key.sign(message).to_bytes());
                    (tlv(TAG_DYNAMIC_AUTHENTICATION, &signature), SW_OK)
                }
                _ => (vec![], SW_UNKNOWN_INSTRUCTION),
            }
        }

        fn part(&mut self, status: u16) -> Vec<u8> {
            let rest = self.unsent.split_off(self.unsent.len().min(ANSWER_PART));
            let mut part = std::mem::replace(&mut self.unsent, rest);
            let status = match self.unsent.len() {
                0 => status,
                left => 0x6100 | left.min(0xff) as u16,
            };
            part.extend_from_slice(&status.to_be_bytes());
            part
        }
    }

    impl Connection for Card {
        fn exclusive<R>(
            &mut self,
            exchange: impl FnOnce(&mut dyn Transport) -> Result<R>,
        ) -> Result<R> {
            exchange(self)
        }
    }

    impl Transport for Card {
        fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>> {
            self.commands.lock().unwrap().push(command.to_vec());
            let [class, ins, _p1, p2, len, data @ ..] = command else {
                panic!("a command has a five-byte header")
            };
            assert_eq!(usize::from(*len), data.len());
            if *ins == INS_GET_RESPONSE {
                return Ok(self.part(SW_OK));
            }
            self.chained.extend_from_slice(data);
            if *class == CLA_CHAINED {
                return Ok(SW_OK.to_be_bytes().to_vec());
            }
            let data = std::mem::take(&mut self.chained);
            let (answer, status) = self.answer(*ins, *p2, &data);
            self.unsent = answer;
            Ok(self.part(status))
        }
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        super::tlv(tag, value).unwrap()
    }

    fn signer(card: Card) -> Result<PivSigner<Card>> {
        PivSigner::new(card, Slot::SIGNATURE, || Ok(Zeroizing::new(PIN.into())))
    }

    fn error<T>(result: Result<T>) -> String {
        result.err().expect("an error").to_string()
    }

    #[tokio::test]
    async fn signs_a_message_longer_than_one_command() {
        let card = Card::new();
        let commands = Arc::clone(&card.commands);
        let verifying_key = card.key.verifying_key();
        let signer = signer(card).unwrap();
        assert_eq!(signer.serial(), 36_932_985);
        assert_eq!(
            signer.key(),
            SlotKey {
                public_key: verifying_key.to_bytes(),
                pin_required: true,
                touch_required: true,
            }
        );

        let message = vec![0x5a; 700];
        let signature = signer.sign(&message).await.unwrap();
        verifying_key
            .verify(&message, &ed25519_dalek::Signature::from_bytes(&signature))
            .unwrap();

        let commands = commands.lock().unwrap();
        let signing: Vec<_> = commands
            .iter()
            .filter(|command| command.get(1) == Some(&INS_GENERAL_AUTHENTICATE))
            .collect();
        // 700 bytes and their TLV headers take three commands, the last unchained.
        let classes: Vec<_> = signing
            .iter()
            .filter_map(|command| command.first())
            .collect();
        assert_eq!(classes, [&CLA_CHAINED, &CLA_CHAINED, &0x00]);
        assert!(signing
            .iter()
            .all(|command| command.len() <= 5 + MAX_COMMAND_DATA));
        // The 70-byte answer arrives in two parts.
        assert!(commands
            .iter()
            .any(|command| command.get(1) == Some(&INS_GET_RESPONSE)));
    }

    #[tokio::test]
    async fn asks_for_the_pin_only_when_the_slot_requires_it() {
        let mut card = Card::new();
        card.pin_policy = POLICY_NEVER;
        card.touch_policy = POLICY_NEVER;
        let signer = PivSigner::new(card, Slot::SIGNATURE, || {
            panic!("a slot of PIN policy never asks for no PIN")
        })
        .unwrap();
        assert!(!signer.key().pin_required && !signer.key().touch_required);
        signer.sign(b"message").await.unwrap();
    }

    #[tokio::test]
    async fn reports_a_wrong_pin_and_a_blocked_one() {
        let signer = PivSigner::new(Card::new(), Slot::SIGNATURE, || {
            Ok(Zeroizing::new("654321".into()))
        })
        .unwrap();
        assert_eq!(
            error(signer.sign(b"message").await),
            "wrong PIN, 2 tries left"
        );
        assert_eq!(
            error(signer.sign(b"message").await),
            "wrong PIN, 1 tries left"
        );
        assert_eq!(
            error(signer.sign(b"message").await),
            "wrong PIN, 0 tries left"
        );
        assert_eq!(
            error(signer.sign(b"message").await),
            "the PIN is blocked: unblock it with the PUK"
        );

        let signer = PivSigner::new(Card::new(), Slot::SIGNATURE, || {
            Ok(Zeroizing::new("12345".into()))
        })
        .unwrap();
        assert_eq!(
            error(signer.sign(b"message").await),
            "a PIV PIN has 6 to 8 characters"
        );
    }

    #[test]
    fn refuses_a_slot_without_an_ed25519_key() {
        let mut empty = Card::new();
        empty.held = false;
        assert_eq!(error(signer(empty)), "slot 9c holds no key");

        let mut p256 = Card::new();
        p256.algorithm = 0x11;
        assert_eq!(
            error(signer(p256)),
            "slot 9c holds a key of algorithm 11, not Ed25519"
        );

        assert_eq!(
            error(PivSigner::new(Card::new(), "82".parse().unwrap(), || {
                Ok(Zeroizing::new(PIN.into()))
            })),
            "slot 82 holds no key"
        );
    }

    #[test]
    fn parses_key_slots_only() {
        for slot in ["9a", "9c", "9d", "9e", "82", "95"] {
            assert_eq!(slot.parse::<Slot>().unwrap().to_string(), slot);
        }
        // 9b holds the management key and f9 the attestation key.
        for slot in ["9b", "f9", "81", "96", "9", "09c", "0x9c", ""] {
            assert!(slot.parse::<Slot>().is_err(), "{slot}");
        }
    }
}
