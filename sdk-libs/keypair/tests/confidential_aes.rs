use aes::Aes256;
use ctr::{
    cipher::{KeyIvInit, StreamCipher},
    Ctr32BE,
};
use hkdf::Hkdf;
use sha3::Sha3_512;
use spr_keypair::v2::{PairSecret, TxKey};

const PAIR_SECRET: [u8; 32] = [1; 32];
const FIRST_NULLIFIER: [u8; 32] = [2; 32];
const OWNER_TAG: [u8; 32] = [3; 32];
const SALT: [u8; 16] = [4; 16];
const SLOT: u32 = 5;
const PLAINTEXT: &[u8] = b"confidential output plaintext";

#[test]
fn a_slot_is_aes_256_ctr_under_the_tx_key_of_its_owner() {
    let mut tx_key = [0u8; 32];
    Hkdf::<Sha3_512>::new(Some(&FIRST_NULLIFIER), &PAIR_SECRET)
        .expand_multi_info(&[b"TSPP/aes/tx_key", &OWNER_TAG], &mut tx_key)
        .unwrap();
    let mut okm = [0u8; 44];
    Hkdf::<Sha3_512>::new(None, &tx_key)
        .expand_multi_info(&[b"TSPP/aes/tx", &SALT, &SLOT.to_be_bytes()], &mut okm)
        .unwrap();
    // The first counter block is nonce || u32_be(2).
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(&okm[32..]);
    iv[15] = 2;
    let mut expected = PLAINTEXT.to_vec();
    Ctr32BE::<Aes256>::new(okm[..32].into(), (&iv).into()).apply_keystream(&mut expected);

    let derived = PairSecret::from_bytes(&PAIR_SECRET)
        .tx_key(&FIRST_NULLIFIER, &OWNER_TAG)
        .unwrap();
    let ciphertext = derived.encrypt_slot(PLAINTEXT, SALT, SLOT).unwrap();
    assert_eq!(
        (
            *derived.secret_bytes(),
            ciphertext.clone(),
            TxKey::from_bytes(&tx_key)
                .decrypt_slot(&ciphertext, SALT, SLOT)
                .unwrap(),
        ),
        (tx_key, expected, PLAINTEXT.to_vec()),
    );
}

#[test]
fn a_tx_key_is_separated_by_transaction_and_owner_and_a_slot_by_salt_and_index() {
    let pair_secret = PairSecret::from_bytes(&PAIR_SECRET);
    let tx_key = pair_secret.tx_key(&FIRST_NULLIFIER, &OWNER_TAG).unwrap();
    let ciphertext = tx_key.encrypt_slot(PLAINTEXT, SALT, SLOT).unwrap();
    for other in [
        pair_secret.tx_key(&[9; 32], &OWNER_TAG).unwrap(),
        pair_secret.tx_key(&FIRST_NULLIFIER, &[9; 32]).unwrap(),
        PairSecret::from_bytes(&[9; 32])
            .tx_key(&FIRST_NULLIFIER, &OWNER_TAG)
            .unwrap(),
    ] {
        assert_ne!(*other.secret_bytes(), *tx_key.secret_bytes());
    }
    for other in [
        tx_key.decrypt_slot(&ciphertext, [9; 16], SLOT).unwrap(),
        tx_key.decrypt_slot(&ciphertext, SALT, SLOT + 1).unwrap(),
    ] {
        assert_ne!(other, PLAINTEXT.to_vec());
    }
}

#[test]
fn a_utxo_key_is_wrapped_under_the_sender_tx_key_with_a_per_slot_mask() {
    let sender_key = PairSecret::from_bytes(&PAIR_SECRET)
        .tx_key(&FIRST_NULLIFIER, &OWNER_TAG)
        .unwrap();
    let utxo_key = [6u8; 32];
    let mut mask = [0u8; 32];
    Hkdf::<Sha3_512>::new(None, sender_key.secret_bytes().as_slice())
        .expand_multi_info(
            &[b"TSPP/aes/utxo_key", &SALT, &SLOT.to_be_bytes()],
            &mut mask,
        )
        .unwrap();
    let mut expected = utxo_key;
    expected
        .iter_mut()
        .zip(mask)
        .for_each(|(byte, mask)| *byte ^= mask);

    let wrapped = sender_key
        .wrap_utxo_key(&TxKey::from_bytes(&utxo_key), SALT, SLOT)
        .unwrap();
    assert_eq!(
        (
            wrapped,
            *sender_key
                .unwrap_utxo_key(&wrapped, SALT, SLOT)
                .unwrap()
                .secret_bytes(),
        ),
        (expected, utxo_key),
    );
}

#[test]
fn a_utxo_key_mask_is_separated_by_salt_and_slot_and_from_the_slot_keystream() {
    let sender_key = PairSecret::from_bytes(&PAIR_SECRET)
        .tx_key(&FIRST_NULLIFIER, &OWNER_TAG)
        .unwrap();
    // Wrapping the zero key yields the mask, and encrypting zeros the keystream.
    let zero_key = TxKey::from_bytes(&[0; 32]);
    let mask = |salt, slot| {
        sender_key
            .wrap_utxo_key(&zero_key, salt, slot)
            .unwrap()
            .to_vec()
    };
    let streams = [
        mask(SALT, SLOT),
        mask([9; 16], SLOT),
        mask(SALT, SLOT + 1),
        sender_key.encrypt_slot(&[0; 32], SALT, SLOT).unwrap(),
    ];
    for (i, a) in streams.iter().enumerate() {
        for b in streams.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}
