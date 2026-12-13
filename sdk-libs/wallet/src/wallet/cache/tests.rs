use std::sync::{Arc, Mutex};

use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_transaction::{Mint, TransactionError};

use super::*;
use crate::wallet::{
    snapshot::Envelope,
    tests::{config, open, open_with, unsigned, utxo},
    utxos::describe_utxos,
};
use crate::WalletConfig;

/// Unix time now, as a cache's terms carry it.
fn now() -> i64 {
    unix_now().cast_signed()
}

fn target() -> CacheTarget {
    CacheTarget {
        sponsor: Pubkey::new_unique().to_string(),
        nonce: 7,
        tree_id: 0,
        expires_at: now() + 600,
        slot: 0,
        max_priority_fee_lamports: 5_000,
        compute_unit_limit: 400_000,
    }
}

#[test]
fn cache_terms_fail_before_network_or_proof() {
    let mut wallet = open(&Keypair::new()).unwrap();
    let mut terms = target();
    terms.slot = u8::try_from(CACHE_CAPACITY).unwrap();
    assert!(wallet
        .prepare_cached_merge(terms, None, None, None, None)
        .is_err());
    let mut terms = target();
    terms.expires_at = now() - 1;
    assert!(wallet
        .prepare_cached_merge(terms, None, None, None, None)
        .is_err());
    assert!(wallet
        .prepare_cached_merge(target(), None, None, Some(5_001), None)
        .is_err());
    let ids = Some(vec![hex::encode([1; 32]), hex::encode([2; 32])]);
    for (mint, max_inputs) in [
        (Some(Pubkey::new_unique().to_string()), None),
        (None, Some(2)),
    ] {
        assert!(wallet
            .prepare_cached_merge(target(), mint, max_inputs, None, ids.clone())
            .is_err());
    }
    assert!(wallet
        .prepare_cached_merge(target(), None, None, None, Some(vec![hex::encode([1; 32])]))
        .is_err());
}

#[test]
fn snapshots_authenticate_message_metadata_wallet_and_restore_reservations() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    let mut pending = unsigned(&signer);
    pending.spends = vec![[9; 32]];
    pending.last_valid_block_height = 123;
    let snapshot = wallet.export_prepared_transaction(&pending).unwrap();
    let reopened = open(&signer).unwrap();
    let restored = reopened
        .restore_prepared_transaction(snapshot.clone())
        .unwrap();
    assert_eq!(restored.message(), pending.message());
    assert_eq!(restored.last_valid_block_height(), 123);
    {
        let held = reopened.reservations();
        assert_eq!(held.reserved[&restored.id].spends, vec![[9; 32]]);
        assert_eq!(held.reserved[&restored.id].until, u64::MAX);
    }
    let duplicate = reopened
        .restore_prepared_transaction(snapshot.clone())
        .unwrap();
    assert_eq!(duplicate.id, restored.id);
    assert_eq!(reopened.reservations().reserved.len(), 1);
    let other = open(&Keypair::new()).unwrap();
    assert!(other
        .restore_prepared_transaction(snapshot.clone())
        .is_err());
    // A new API key restores it; another endpoint does not.
    let at = |rpc_url: &str| {
        let endpoints = WalletConfig {
            rpc_url: rpc_url.to_string(),
            ..config()
        };
        open_with(&signer, endpoints)
            .unwrap()
            .restore_prepared_transaction(snapshot.clone())
    };
    assert!(at("https://rpc.example?api-key=rotated").is_ok());
    assert!(at("https://other.example").is_err());
    let mut envelope: Envelope = serde_json::from_str(&snapshot).unwrap();
    envelope.payload = envelope.payload.replace("123", "124");
    assert!(reopened
        .restore_prepared_transaction(serde_json::to_string(&envelope).unwrap())
        .is_err());
    // A different signed message may spend the same inputs. Releasing
    // the first must not release the second after a restart.
    pending.message.set_recent_blockhash([8; 32].into());
    let other_message = reopened
        .restore_prepared_transaction(wallet.export_prepared_transaction(&pending).unwrap())
        .unwrap();
    assert_ne!(other_message.id, restored.id);
    reopened.release(&restored);
    assert_eq!(reopened.reservations().reserved.len(), 1);
    reopened.release(&other_message);
    assert!(reopened.reservations().reserved.is_empty());
}

#[test]
fn cache_reads_check_owner_terms_commitments_and_duplicate_slots() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use bytemuck::Zeroable;
    use serde_json::json;
    let signer = Keypair::new();
    let identity = open(&signer).unwrap();
    let terms = target();
    let mint = spr_transaction::Mint::SOL;
    let utxo = Utxo {
        owner: identity.address.signing_pubkey,
        asset: mint,
        amount: 50,
        blinding: [2; 32],
        ring_program_id: None,
        data: Data::default(),
    };
    let commitment = utxo
        .hash(&identity.address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
        .unwrap();
    let output = CachedOutput {
        target: terms.clone(),
        owner: signer.pubkey().to_string(),
        mint: None,
        asset_id: mint.asset_id,
        amount: 50,
        blinding: [2; 32],
        commitment,
    };
    let mut cache = CacheAccount::zeroed();
    cache.discriminator = spr_interface::state::discriminator::CACHE;
    cache.rent_sponsor = parse_pubkey(&terms.sponsor).unwrap();
    cache.write_authority = cache.rent_sponsor;
    cache.expires_at = terms.expires_at.to_le_bytes();
    cache.utxo_hashes[0] = commitment;
    let value = json!({"context":{"slot":1},"value":{"data":[STANDARD.encode(bytemuck::bytes_of(&cache)),"base64"],
        "owner":PROGRAM_ID_PUBKEY.to_string(),"lamports":1,"executable":false,"rentEpoch":0}});
    let response = Arc::new(Mutex::new(value.clone()));
    let shared = response.clone();
    let (wallet, _) = crate::wallet::tests::rpc_wallet(&signer, move |method| {
        if method == "getBlockHeight" {
            return json!({"result":1});
        }
        assert_eq!(method, "getAccountInfo");
        json!({"result":shared.lock().unwrap().clone()})
    });
    wallet.verify_cached_outputs(vec![output.clone()]).unwrap();
    assert!(wallet
        .verify_cached_outputs(vec![output.clone(), output.clone()])
        .is_err());
    let mut changed = output.clone();
    changed.commitment[0] ^= 1;
    assert!(wallet.verify_cached_outputs(vec![changed]).is_err());
    response.lock().unwrap()["value"]["owner"] = json!(Pubkey::new_unique().to_string());
    assert!(wallet.verify_cached_outputs(vec![output.clone()]).is_err());
    *response.lock().unwrap() = value;
    let mut pending = unsigned(&signer);
    pending.cached_output = Some(output.clone());
    let pending = wallet.reserve(pending, vec![[9; 32]]).unwrap();
    let predicted = wallet.cached_utxo(&output).unwrap().nullifier;
    assert!(wallet.reserved().unwrap().contains(&predicted));
    // Only the real input is a spend reservation: the prediction can be
    // consumed explicitly from cache, but not selected again from the tree.
    assert!(!wallet.reservations().reserved[&pending.id]
        .spends
        .contains(&predicted));
    wallet.release(&pending);
    assert!(!wallet.reserved().unwrap().contains(&predicted));
}

#[test]
fn snapshots_preserve_cache_prediction_and_run_terms() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    let mut pending = unsigned(&signer);
    let mint = spr_transaction::Mint::SOL;
    let utxo = Utxo {
        owner: wallet.address.signing_pubkey,
        asset: mint,
        amount: 42,
        blinding: [3; 32],
        ring_program_id: None,
        data: Data::default(),
    };
    let commitment = utxo
        .hash(&wallet.address.nullifier_pubkey, &[0; 32], &[0; 32], 0)
        .unwrap();
    pending.cached_output = Some(CachedOutput {
        target: target(),
        owner: signer.pubkey().to_string(),
        mint: None,
        asset_id: mint.asset_id,
        amount: 42,
        blinding: [3; 32],
        commitment,
    });
    let state = wallet.export_prepared_transaction(&pending).unwrap();
    let reopened = open(&signer).unwrap();
    let restored = reopened.restore_prepared_transaction(state).unwrap();
    let output = restored.cached_output().unwrap();
    assert_eq!(output.amount(), 42);
    assert_eq!(output.commitment(), commitment.to_vec());
    assert_eq!(output.target(), pending.cached_output().unwrap().target());
    reopened.release(&restored);
    pending.cached_output.as_mut().unwrap().commitment[0] ^= 1;
    assert!(reopened
        .restore_prepared_transaction(wallet.export_prepared_transaction(&pending).unwrap())
        .is_err());
    assert!(reopened.reservations().reserved.is_empty());
}

#[test]
fn exact_selection_does_not_substitute_missing_reserved_or_ineligible_utxos() {
    let ids = [[1; 32], [2; 32]];
    let utxos = [utxo(10, 1, 0), utxo(20, 2, 0), utxo(1, 3, 0)];
    assert!(select_merge_inputs(utxos[1..].iter(), &ids, 0, &HashSet::new()).is_err());
    assert_eq!(
        select_merge_inputs(utxos.iter(), &ids, 0, &HashSet::from([[2; 32]])).unwrap_err(),
        WalletError::UtxosReserved { amount: 20 }
    );
    assert!(select_merge_inputs(utxos.iter(), &ids, 1, &HashSet::new()).is_err());
    for kind in 0..4 {
        let mut utxos = utxos.clone();
        match kind {
            0 => utxos[1].utxo.amount = 0,
            1 => utxos[1].data_hash = Some([1; 32]),
            2 => utxos[1].ring_data_hash = Some([1; 32]),
            _ => utxos[1].utxo.ring_program_id = Some(Pubkey::new_unique()),
        }
        assert!(select_merge_inputs(utxos.iter(), &ids, 0, &HashSet::new()).is_err());
    }
    let mut mixed = utxos;
    mixed[1].utxo.asset = Mint::new(Pubkey::new_unique(), 7);
    let selected = select_merge_inputs(mixed.iter(), &ids, 0, &HashSet::new()).unwrap();
    assert!(matches!(
        MergeTransaction::new(selected),
        Err(TransactionError::MergeInputAssetMismatch { .. })
    ));
}

#[test]
fn input_ids_are_bounded_canonical_and_unique() {
    let ids: Vec<_> = (1..=51).map(|id| hex::encode([id; 32])).collect();
    assert_eq!(merge_input_ids(&ids).unwrap().len(), 51);
    assert_eq!(merge_input_ids(&ids[..2]).unwrap(), [[1; 32], [2; 32]]);
    for invalid in [
        vec![],
        ids[..1].to_vec(),
        vec![ids[0].clone(); 2],
        vec![ids[0].clone(); 52],
        vec!["AB".repeat(32), ids[0].clone()],
        vec!["0".repeat(63), ids[0].clone()],
        vec!["gg".repeat(32), ids[0].clone()],
    ] {
        assert!(merge_input_ids(&invalid).is_err());
    }
}

fn owned(wallet: &Wallet, amount: u64, nonce: u8) -> WalletUtxo {
    let mut utxo = utxo(amount, nonce, 0);
    utxo.utxo.owner = wallet.address.signing_pubkey;
    utxo.utxo.blinding[31] = nonce;
    utxo.nullifier_pubkey = wallet.address.nullifier_pubkey;
    utxo.utxo_hash = utxo
        .utxo
        .hash(&utxo.nullifier_pubkey, &[0; 32], &[0; 32], 0)
        .unwrap();
    utxo.nullifier = wallet
        .nullifier_key
        .nullifier(&utxo.utxo_hash, &utxo.utxo.blinding)
        .unwrap();
    utxo
}

#[test]
fn saved_order_survives_new_utxos_rescans_and_wallet_restart() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    // Equal amounts make scan-order tie breaking especially dangerous.
    let utxos = vec![owned(&wallet, 8, 1), owned(&wallet, 8, 2)];
    let ids: Vec<_> = describe_utxos(utxos.iter(), &HashSet::new())
        .into_iter()
        .map(|utxo| utxo.id)
        .collect();
    let build = |wallet: &Wallet, utxos: &[WalletUtxo], ids: &[String]| {
        let selected = select_merge_inputs(
            utxos.iter(),
            &merge_input_ids(ids).unwrap(),
            0,
            &HashSet::new(),
        )
        .unwrap();
        MergeTransaction::new(selected)
            .unwrap()
            .with_output_tree_id(0)
            .encrypt(&wallet.keys)
            .unwrap()
    };
    let original = build(&wallet, &utxos, &ids);
    let reopened = open(&signer).unwrap();
    let rescan = vec![owned(&reopened, 1, 3), utxos[1].clone(), utxos[0].clone()];
    let saved: Vec<String> = serde_json::from_str(&serde_json::to_string(&ids).unwrap()).unwrap();
    let retried = build(&reopened, &rescan, &saved);
    assert_eq!(
        original.output_hash().unwrap(),
        retried.output_hash().unwrap()
    );
    assert_eq!(retried.output_utxo.amount, 16);
    assert_eq!(retried.input_utxos[0].utxo_hash, utxos[0].utxo_hash);
    assert_eq!(retried.input_utxos[1].utxo_hash, utxos[1].utxo_hash);
    assert_ne!(
        original.output_ciphertext_salt,
        retried.output_ciphertext_salt
    );
    let swapped = build(&reopened, &rescan, &[ids[1].clone(), ids[0].clone()]);
    assert_ne!(
        original.output_hash().unwrap(),
        swapped.output_hash().unwrap()
    );
}

#[test]
fn restored_reservations_exclude_planned_inputs_until_reconciled() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    let utxos = [owned(&wallet, 5, 1), owned(&wallet, 8, 2)];
    let pending = wallet
        .reserve_until(unsigned(&signer), nullifiers(&utxos), u64::MAX)
        .unwrap();
    let snapshot = wallet.export_prepared_transaction(&pending).unwrap();
    let reopened = open(&signer).unwrap();
    let restored = reopened.restore_prepared_transaction(snapshot).unwrap();
    let held: HashSet<_> = reopened
        .reservations()
        .reserved
        .values()
        .flat_map(|r| r.spends.iter().copied())
        .collect();
    assert!(describe_utxos(utxos.iter(), &held).is_empty());
    assert!(matches!(
        select_merge_inputs(
            utxos.iter(),
            &[utxos[0].utxo_hash, utxos[1].utxo_hash],
            0,
            &held
        ),
        Err(WalletError::UtxosReserved { .. })
    ));
    reopened.release(&restored);
    assert!(reopened.reservations().reserved.is_empty());
}
