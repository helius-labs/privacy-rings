use super::*;

#[test]
fn opens_only_from_a_signature_over_the_derivation_message() {
    let signer = Keypair::new();
    let wallet = open(&signer).expect("derivation signature opens the wallet");
    assert_eq!(wallet.owner, signer.pubkey());
    assert_eq!(
        wallet.shielded_address(),
        open(&signer).unwrap().shielded_address(),
        "the shielded identity is deterministic in the signer"
    );

    let pubkey = signer.pubkey().to_string();
    let other_message = signer.sign_message(b"not the derivation message");
    let other_signer = Keypair::new().sign_message(&derivation_message(pubkey.clone()).unwrap());
    for signature in [
        other_message.as_ref().to_vec(),
        other_signer.as_ref().to_vec(),
        vec![0; 63],
    ] {
        assert_eq!(
            Wallet::open(config(), pubkey.clone(), signature, unreachable()).err(),
            Some(WalletError::InvalidDerivationSignature)
        );
    }
}

/// One of the four exported keys.
fn field(keys: &mut WalletKeys, index: usize) -> &mut Vec<u8> {
    match index {
        0 => &mut keys.viewing_private_key,
        1 => &mut keys.viewing_public_key,
        2 => &mut keys.nullifier_private_key,
        _ => &mut keys.nullifier_public_key,
    }
}

#[test]
fn reopens_from_exported_keys_and_refuses_others() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    let reopen = |solana_pubkey: String, keys| {
        Wallet::open_with_keys(config(), solana_pubkey, keys, unreachable())
    };
    let keys = wallet.export_keys();
    let lengths = [
        keys.viewing_private_key.len(),
        keys.viewing_public_key.len(),
        keys.nullifier_private_key.len(),
        keys.nullifier_public_key.len(),
    ];
    assert_eq!(lengths, [32, 33, 31, 32]);
    let reopened = reopen(signer.pubkey().to_string(), keys).unwrap();
    assert_eq!(reopened.shielded_address(), wallet.shielded_address());
    assert_eq!(
        reopened.export_keys().viewing_private_key,
        wallet.export_keys().viewing_private_key
    );

    // Another account's keys open, under another address: the registry
    // check reports them as a conflict.
    let other = Keypair::new();
    let foreign = reopen(other.pubkey().to_string(), wallet.export_keys()).unwrap();
    assert_ne!(foreign.keys.address, open(&other).unwrap().keys.address);

    let mut broken = Vec::new();
    for index in 0..4 {
        let mut flipped = wallet.export_keys();
        field(&mut flipped, index)[0] ^= 1;
        broken.push(flipped);
        let mut short = wallet.export_keys();
        field(&mut short, index).pop();
        broken.push(short);
    }
    let mut zero = wallet.export_keys();
    zero.viewing_private_key = vec![0; 32];
    broken.push(zero);
    for keys in broken {
        assert_eq!(
            reopen(signer.pubkey().to_string(), keys).err(),
            Some(WalletError::InvalidWalletKeys)
        );
    }
}

/// Every prover off this device, the Helius gateway included, gets
/// attested, encrypted requests; only a loopback prover gets plaintext.
#[test]
fn only_a_loopback_prover_gets_plaintext_proof_requests() {
    let signer = Keypair::new();
    let open = |url: &str, network| {
        open_with(
            &signer,
            WalletConfig {
                prover_url: url.to_string(),
                prover_tee_network: network,
                prover_wire: None,
                ..config()
            },
        )
    };
    let devnet = Some(crate::ProverTeeNetwork::Devnet);
    for url in [
        "https://prover.example",
        "https://devnet.helius-rpc.com/v1/spr?api-key=k",
    ] {
        assert!(open(url, devnet).unwrap().prover.client.has_tee());
        assert_eq!(
            open(url, None).err(),
            Some(WalletError::ProverPolicyMissing)
        );
    }
    assert!(!open("http://127.0.0.1:3001", None)
        .unwrap()
        .prover
        .client
        .has_tee());
    assert!(open("http://127.0.0.1:3001", devnet)
        .unwrap()
        .prover
        .client
        .has_tee());
}
