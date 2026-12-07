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
fn one_key_exchange_gives_sender_and_recipient_the_same_pair_secret() {
    for parameter_set in PARAMETER_SETS {
        let recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        let (body, sent) = recipient
            .pubkey()
            .key_exchange(b"recipient", &recovery)
            .unwrap();
        let (second_body, second) = recipient
            .pubkey()
            .key_exchange(b"recipient", &recovery)
            .unwrap();
        assert_ne!(body, second_body, "encapsulation must use fresh randomness");
        assert_ne!(
            sent.secret_bytes(),
            second.secret_bytes(),
            "each exchange must establish its own secret"
        );
        let accepted = recipient.accept_key_exchange(&body, b"recipient").unwrap();
        let recovered = recovery
            .recover_key_exchange(parameter_set, &body, b"recipient")
            .unwrap();
        assert_eq!(
            (
                body.len(),
                parameter_set.key_exchange_len(),
                accepted.secret_bytes(),
                recovered.secret_bytes(),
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
                recovered.decrypt(&ciphertext, b"slot 0").unwrap(),
            ),
            (plaintext.len(), plaintext.to_vec(), plaintext.to_vec()),
        );
        for other in [
            accepted.decrypt(&ciphertext, b"slot 1").unwrap(),
            second.decrypt(&ciphertext, b"slot 0").unwrap(),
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
        let recovery = MlKemRecoveryKey::new();
        let other_recovery = MlKemRecoveryKey::new();
        let (body, _) = recipient
            .pubkey()
            .key_exchange(b"recipient", &recovery)
            .unwrap();
        assert_eq!(
            (
                outcome(other_recipient.accept_key_exchange(&body, b"recipient")),
                outcome(other_recovery.recover_key_exchange(parameter_set, &body, b"recipient")),
                outcome(recipient.accept_key_exchange(&body, b"other recipient")),
                outcome(recovery.recover_key_exchange(parameter_set, &body, b"other recipient")),
            ),
            (
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
            ),
        );
        // KEM ciphertext, wrapped secret, confirmation. The recipient does not
        // read the wrap, so only the sender rejects a modified one.
        for (offset, recipient_outcome) in [
            (0, Err(KeypairError::AuthenticationFailed)),
            (parameter_set.ciphertext_len(), Ok(())),
            (body.len() - 1, Err(KeypairError::AuthenticationFailed)),
        ] {
            let mut modified = body.clone();
            *modified.get_mut(offset).unwrap() ^= 1;
            assert_eq!(
                (
                    outcome(recipient.accept_key_exchange(&modified, b"recipient")),
                    outcome(recovery.recover_key_exchange(parameter_set, &modified, b"recipient")),
                ),
                (recipient_outcome, Err(KeypairError::AuthenticationFailed)),
                "modified byte {offset}",
            );
        }
        for len in [0, body.len() - 1, body.len() + 1] {
            let resized: Vec<u8> = body.iter().copied().chain([0]).take(len).collect();
            assert_eq!(
                (
                    outcome(recipient.accept_key_exchange(&resized, b"recipient")),
                    outcome(recovery.recover_key_exchange(parameter_set, &resized, b"recipient")),
                ),
                (
                    Err(KeypairError::InvalidCiphertext),
                    Err(KeypairError::InvalidCiphertext)
                ),
                "length {len}",
            );
        }
    }
}

#[test]
fn the_self_pair_secret_is_deterministic_and_separated_by_key_and_context() {
    let recovery = MlKemRecoveryKey::from_bytes(&[3; 32]);
    let restored = MlKemRecoveryKey::from_bytes(&recovery.secret_bytes());
    let own = recovery.self_pair_secret(b"owner").unwrap();
    assert_eq!(
        own.secret_bytes(),
        restored.self_pair_secret(b"owner").unwrap().secret_bytes()
    );
    for other in [
        recovery.self_pair_secret(b"other owner").unwrap(),
        MlKemRecoveryKey::from_bytes(&[4; 32])
            .self_pair_secret(b"owner")
            .unwrap(),
    ] {
        assert_ne!(own.secret_bytes(), other.secret_bytes());
    }
}
