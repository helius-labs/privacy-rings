use spr_keypair::{
    key_exchange::PairSecret,
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemRecoveryKey},
    KeypairError,
};

const PARAMETER_SETS: [MlKemParameterSet; 2] =
    [MlKemParameterSet::MlKem768, MlKemParameterSet::MlKem1024];

fn outcome(result: Result<PairSecret, KeypairError>) -> Result<(), KeypairError> {
    result.map(|_| ())
}

#[test]
fn a_key_exchange_hands_the_recipient_the_pair_secret_the_sender_derives() {
    for parameter_set in PARAMETER_SETS {
        let recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        let sent = recovery.pair_secret(b"recipient").unwrap();
        let body = recipient.pubkey().key_exchange(&sent, b"exchange").unwrap();
        let repeated = recipient.pubkey().key_exchange(&sent, b"exchange").unwrap();
        assert_ne!(body, repeated, "encapsulation must use fresh randomness");
        let accepted = recipient.accept_key_exchange(&body, b"exchange").unwrap();
        assert_eq!(
            (
                body.len(),
                parameter_set.key_exchange_len(),
                accepted.secret_bytes(),
                // A repeated exchange hands over the same secret.
                recipient
                    .accept_key_exchange(&repeated, b"exchange")
                    .unwrap()
                    .secret_bytes(),
            ),
            (
                parameter_set.ciphertext_len() + 32 + 16,
                parameter_set.ciphertext_len() + 32 + 16,
                sent.secret_bytes(),
                sent.secret_bytes(),
            ),
        );

        // AES only from here: the ciphertext is exactly as long as the plaintext.
        let plaintext = b"confidential output";
        let ciphertext = sent.encrypt(plaintext, b"slot 0").unwrap();
        assert_eq!(
            (
                ciphertext.len(),
                accepted.decrypt(&ciphertext, b"slot 0").unwrap(),
            ),
            (plaintext.len(), plaintext.to_vec()),
        );
        for other in [
            accepted.decrypt(&ciphertext, b"slot 1").unwrap(),
            recovery
                .pair_secret(b"other recipient")
                .unwrap()
                .decrypt(&ciphertext, b"slot 0")
                .unwrap(),
        ] {
            assert_ne!(other, plaintext.to_vec());
        }
    }
}

#[test]
fn a_key_exchange_for_another_key_or_context_or_with_a_modified_body_is_rejected() {
    for parameter_set in PARAMETER_SETS {
        let recipient = MlKemKeypair::new(parameter_set);
        let other_recipient = MlKemKeypair::new(parameter_set);
        let pair_secret = MlKemRecoveryKey::new().pair_secret(b"recipient").unwrap();
        let body = recipient
            .pubkey()
            .key_exchange(&pair_secret, b"exchange")
            .unwrap();
        assert_eq!(
            (
                outcome(other_recipient.accept_key_exchange(&body, b"exchange")),
                outcome(recipient.accept_key_exchange(&body, b"other exchange")),
            ),
            (
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
            ),
        );
        // KEM ciphertext, wrapped secret, confirmation.
        for offset in [0, parameter_set.ciphertext_len(), body.len() - 1] {
            let mut modified = body.clone();
            *modified.get_mut(offset).unwrap() ^= 1;
            assert_eq!(
                outcome(recipient.accept_key_exchange(&modified, b"exchange")),
                Err(KeypairError::AuthenticationFailed),
                "modified byte {offset}",
            );
        }
        for len in [0, body.len() - 1, body.len() + 1] {
            let resized: Vec<u8> = body.iter().copied().chain([0]).take(len).collect();
            assert_eq!(
                outcome(recipient.accept_key_exchange(&resized, b"exchange")),
                Err(KeypairError::InvalidCiphertext),
                "length {len}",
            );
        }
    }
}

#[test]
fn a_pair_secret_is_deterministic_and_separated_by_recovery_key_and_recipient() {
    let recovery = MlKemRecoveryKey::from_bytes(&[3; 32]);
    let restored = MlKemRecoveryKey::from_bytes(&recovery.secret_bytes());
    let pair_secret = recovery.pair_secret(b"recipient").unwrap();
    assert_eq!(
        pair_secret.secret_bytes(),
        restored.pair_secret(b"recipient").unwrap().secret_bytes()
    );
    for other in [
        recovery.pair_secret(b"other recipient").unwrap(),
        MlKemRecoveryKey::from_bytes(&[4; 32])
            .pair_secret(b"recipient")
            .unwrap(),
    ] {
        assert_ne!(pair_secret.secret_bytes(), other.secret_bytes());
    }
}
