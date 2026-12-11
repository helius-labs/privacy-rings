use spr_keypair::{
    ml_kem::{MlKemKeypair, MlKemParameterSet, MlKemPubkey, MlKemRecoveryKey},
    KeypairError,
};

const PARAMETER_SETS: [MlKemParameterSet; 2] =
    [MlKemParameterSet::MlKem768, MlKemParameterSet::MlKem1024];

#[test]
fn recipient_and_independent_recovery_key_open_fresh_ciphertexts() {
    for (parameter_set, pubkey_len) in PARAMETER_SETS.into_iter().zip([1184, 1568]) {
        let recipient = MlKemKeypair::from_seed(parameter_set, &[7; 64]);
        let restored = MlKemKeypair::from_seed(parameter_set, &recipient.secret_bytes());
        let pubkey = recipient.pubkey();
        let imported = MlKemPubkey::from_bytes(parameter_set, &pubkey.to_bytes()).unwrap();
        let recovery = MlKemRecoveryKey::new();
        let restored_recovery = MlKemRecoveryKey::from_bytes(&recovery.secret_bytes());
        let plaintext = b"confidential output";
        let ciphertext = imported.encrypt(plaintext, b"slot 0", &recovery).unwrap();
        let second = imported.encrypt(plaintext, b"slot 0", &recovery).unwrap();
        assert_ne!(
            ciphertext, second,
            "encapsulation must use fresh randomness"
        );
        assert_eq!(
            (pubkey, ciphertext.len(), imported.to_bytes().len()),
            (
                restored.pubkey(),
                32 + parameter_set.ciphertext_len() + 48 + plaintext.len() + 16,
                pubkey_len
            ),
        );
        assert_eq!(
            (
                recipient.decrypt(&ciphertext, b"slot 0").unwrap(),
                restored_recovery
                    .decrypt(parameter_set, &ciphertext, b"slot 0")
                    .unwrap(),
            ),
            (plaintext.to_vec(), plaintext.to_vec()),
        );
    }
}

#[test]
fn wrong_keys_context_and_modified_ciphertext_are_rejected() {
    for parameter_set in PARAMETER_SETS {
        let recipient = MlKemKeypair::new(parameter_set);
        let other_recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        let other_recovery = MlKemRecoveryKey::new();
        let ciphertext = recipient
            .pubkey()
            .encrypt(b"secret", b"slot 0", &recovery)
            .unwrap();
        assert_eq!(
            (
                other_recipient.decrypt(&ciphertext, b"slot 0"),
                other_recovery.decrypt(parameter_set, &ciphertext, b"slot 0"),
                recipient.decrypt(&ciphertext, b"slot 1"),
                recovery.decrypt(parameter_set, &ciphertext, b"slot 1"),
            ),
            (
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
                Err(KeypairError::AuthenticationFailed),
            ),
        );
        for offset in [
            0,
            32,
            32 + parameter_set.ciphertext_len(),
            ciphertext.len() - 1,
        ] {
            let mut modified = ciphertext.clone();
            *modified.get_mut(offset).unwrap() ^= 1;
            assert_eq!(
                (
                    recipient.decrypt(&modified, b"slot 0"),
                    recovery.decrypt(parameter_set, &modified, b"slot 0"),
                ),
                (
                    Err(KeypairError::AuthenticationFailed),
                    Err(KeypairError::AuthenticationFailed)
                ),
                "tampered byte {offset}",
            );
        }
    }
}

#[test]
fn malformed_public_keys_and_truncated_ciphertexts_are_rejected() {
    for (parameter_set, pubkey_len) in PARAMETER_SETS.into_iter().zip([1184, 1568]) {
        for bytes in [vec![], vec![0; pubkey_len - 1], vec![255; pubkey_len]] {
            assert_eq!(
                MlKemPubkey::from_bytes(parameter_set, &bytes),
                Err(KeypairError::InvalidPublicKey)
            );
        }
        let recipient = MlKemKeypair::new(parameter_set);
        let recovery = MlKemRecoveryKey::new();
        for len in [0, 31, 32 + parameter_set.ciphertext_len() + 48 + 15] {
            let truncated = vec![0; len];
            assert_eq!(
                (
                    recipient.decrypt(&truncated, b""),
                    recovery.decrypt(parameter_set, &truncated, b""),
                ),
                (
                    Err(KeypairError::InvalidCiphertext),
                    Err(KeypairError::InvalidCiphertext)
                ),
            );
        }
    }
}
