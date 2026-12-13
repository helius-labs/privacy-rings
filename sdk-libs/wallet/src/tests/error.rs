use solana_keypair::Keypair;
use spr_client::ClientError;
use spr_transaction::TransactionError;

use super::{config, open_with};
use crate::{
    error::{redact_api_keys, WalletError},
    WalletConfig,
};

#[test]
fn masks_every_api_key_in_a_message() {
    assert_eq!(
        redact_api_keys("url (https://h/?a=1&api-key=k&b=2) and api-key=k"),
        "url (https://h/?a=1&api-key=redacted&b=2) and api-key=redacted"
    );
}

#[test]
fn sdk_errors_keep_their_data() {
    assert_eq!(
        WalletError::from(ClientError::Transaction(
            TransactionError::SpendNeedsMerge {
                amount: 7,
                max_inputs: 5
            }
        )),
        WalletError::MergeRequired {
            amount: 7,
            max_inputs: 5
        }
    );
    assert_eq!(
        WalletError::from(ClientError::ProofVerification("x".into())),
        WalletError::ProofInvalid
    );
    assert_eq!(
        WalletError::from(ClientError::IndexerNotCaughtUp {
            required: 100,
            indexed: 90,
            attempts: 6
        }),
        WalletError::IndexerBehind {
            indexer_slot: 90,
            rpc_slot: 100
        }
    );
    let owner = solana_address::Address::new_unique();
    assert_eq!(
        WalletError::from(ClientError::MergeEncryptionSchemeUnsupported { owner }),
        WalletError::MergingDisabled
    );
    assert_eq!(
        WalletError::from(ClientError::MergeViewingKeyMismatch { owner }),
        WalletError::RegistrationConflict {
            owner: owner.to_string()
        }
    );
    assert_eq!(
        WalletError::from(TransactionError::NothingToMerge {
            asset: spr_transaction::SOL_MINT
        }),
        WalletError::NothingToMerge { mint: None }
    );
    assert!(matches!(
        WalletError::from(ClientError::Rpc("api-key=k".into())),
        WalletError::Client { message } if message.contains("api-key=redacted")
    ));
}

#[test]
fn a_message_names_the_data_and_no_url() {
    assert_eq!(
        WalletError::NothingToMerge { mint: None }.to_string(),
        "fewer than two UTXOs of SOL are free to merge"
    );
    let unknown = WalletError::TransactionOutcomeUnknown {
        signature: "sig".into(),
        message: "not found".into(),
    };
    assert_eq!(
        unknown.to_string(),
        "the outcome of sig is unknown: not found"
    );
}

#[test]
fn errors_mask_api_keys_in_urls() {
    let config = WalletConfig {
        rpc_url: "https://rpc.example/?api-key=secret".to_string(),
        indexer_url: "https://indexer.example/v1/spr?api-key=secret".to_string(),
        ..config()
    };
    let wallet = open_with(&Keypair::new(), config).unwrap();
    for error in [
        wallet.registration_status().unwrap_err(),
        wallet.private_balance(None).unwrap_err(),
    ] {
        let WalletError::Client { message } = &error else {
            panic!("{error:?}");
        };
        assert!(message.contains("api-key=redacted"), "{message}");
        assert!(!message.contains("secret"), "{message}");
    }
}
