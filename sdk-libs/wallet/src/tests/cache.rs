use spr_interface::{
    instruction::instruction_data::{
        CreateCacheData, MergeOutputEncryption, MergeProof, MergeTransactIxData,
    },
    state::cache::{CacheAccount, CACHE_CAPACITY},
};
use spr_program::instruction::{CreateCache, MergeTransact};
use spr_transaction::{instructions::merge::MergeTransaction, Mint, TransactionError};

use super::*;
use crate::{
    asset::{mint_name, parse_pubkey},
    cache::{
        merge::{merge_input_ids, select_merge_inputs},
        CacheTarget, CachedOutput, MergeInputs,
    },
    error::invalid,
    merge::unix_now,
    utxos::describe_utxos,
};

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

/// [`target`] with `change` made.
fn target_with(change: impl FnOnce(&mut CacheTarget)) -> CacheTarget {
    let mut terms = target();
    change(&mut terms);
    terms
}

const SMALLEST: MergeInputs = MergeInputs::Smallest {
    mint: None,
    max: None,
};

/// What a merge of `wallet` into `target` predicts when its output is
/// `utxo`.
fn cached(wallet: &Wallet, target: &CacheTarget, mut utxo: WalletUtxo) -> CachedOutput {
    utxo.tree_id = target.tree_id;
    let utxo = own(wallet, utxo);
    CachedOutput {
        target: target.clone(),
        owner: wallet.owner.to_string(),
        mint: mint_name(&utxo.utxo.asset.asset),
        asset_id: utxo.utxo.asset.asset_id,
        amount: utxo.utxo.amount,
        blinding: utxo.utxo.blinding,
        commitment: utxo.utxo_hash,
    }
}

/// A SOL output of each of `amounts` in one cache, in slots 0, 1 and so on.
fn slots(wallet: &Wallet, amounts: &[u64]) -> Vec<CachedOutput> {
    let terms = target();
    (0..)
        .zip(amounts)
        .map(|(slot, &amount)| {
            let terms = CacheTarget {
                slot,
                ..terms.clone()
            };
            cached(wallet, &terms, utxo(amount, slot + 1, 0))
        })
        .collect()
}

/// The cache account of `outputs`' run holding each in its slot, as
/// `getAccountInfo` returns it, and where it is.
fn cache_account(outputs: &[CachedOutput]) -> (Pubkey, serde_json::Value) {
    use bytemuck::Zeroable;
    let terms = &outputs[0].target;
    let mut cache = CacheAccount::zeroed();
    cache.discriminator = spr_interface::state::discriminator::CACHE;
    cache.rent_sponsor = parse_pubkey(&terms.sponsor).unwrap();
    cache.write_authority = cache.rent_sponsor;
    cache.tree_id = terms.tree_id.to_le_bytes();
    cache.expires_at = terms.expires_at.to_le_bytes();
    for output in outputs {
        cache.utxo_hashes[usize::from(output.target.slot)] = output.commitment;
    }
    let data = bytemuck::bytes_of(&cache);
    (terms.address().unwrap(), account(PROGRAM_ID_PUBKEY, data))
}

/// A wallet over a cache holding a SOL output of each of `amounts`, those
/// outputs, a recipient it can pay privately, and the requests it sends.
fn cache_spender(amounts: &[u64]) -> (Wallet, Vec<CachedOutput>, String, Requests) {
    let signer = Keypair::new();
    let outputs = slots(&open(&signer).unwrap(), amounts);
    let recipient = open(&Keypair::new()).unwrap();
    let accounts = [cache_account(&outputs), registered(&recipient, MERGING_OFF)];
    let (wallet, requests) = proving_wallet(&signer, accounts, OTHER_PROOF);
    (wallet, outputs, recipient.owner.to_string(), requests)
}

/// The message of a merge into `terms`' cache whose proof expires at
/// `expiry`.
fn merge_message(terms: &CacheTarget, expiry: u64) -> VersionedMessage {
    let sponsor = parse_pubkey(&terms.sponsor).unwrap();
    let create = CreateCache {
        payer: sponsor,
        data: CreateCacheData {
            write_authority: sponsor,
            nonce: terms.nonce,
            tree_id: terms.tree_id,
            expires_at: terms.expires_at,
        },
    };
    let merge = MergeTransact {
        input_tree: pda::tree(terms.tree_id),
        output_tree: pda::tree(terms.tree_id),
        payer: sponsor,
        user_record: user_record_pda(&sponsor).0,
        data: MergeTransactIxData {
            expiry_unix_ts: expiry,
            proof: MergeProof::zeroed(),
            output_utxo_hash: [0; 32],
            output_encryption: MergeOutputEncryption::PoseidonCtrV1 {
                salt: [0; 16],
                ciphertext: [[0; 32]; 3],
            },
            private_tx_hash: [0; 32],
            nullifiers: vec![[1; 32], [2; 32]],
            utxo_tree_root_index: 0,
            nullifier_tree_root_index: 0,
            cache_slot: Some(terms.slot),
            attestation: None,
        },
        cache: None,
    };
    let instructions = [create.instruction(), merge.instruction()];
    let budget = ComputeBudgetConfig::new(terms.compute_unit_limit);
    compile_message(&sponsor, &instructions, Default::default(), budget).unwrap()
}

#[test]
fn a_cache_is_at_the_address_of_its_sponsor_and_nonce() {
    let terms = target();
    let sponsor = parse_pubkey(&terms.sponsor).unwrap();
    let address = pda::cache(&sponsor, terms.nonce).0.to_string();
    assert_eq!(terms.cache_address(), Ok(address.clone()));
    let another_slot = CacheTarget {
        slot: 3,
        ..terms.clone()
    };
    assert_eq!(another_slot.cache_address(), Ok(address.clone()));
    let another_run = CacheTarget { nonce: 8, ..terms };
    assert_ne!(another_run.cache_address(), Ok(address));
    assert!(target_with(|terms| terms.sponsor = "sponsor".into())
        .cache_address()
        .is_err());
}

/// Terms, fees and ids a cached merge refuses before any request.
#[test]
fn cache_terms_fail_before_network_or_proof() {
    let (wallet, asked) = rpc_wallet(&Keypair::new(), |method| panic!("asked {method}"));
    let one = MergeInputs::Exact {
        ids: vec![hex::encode([1; 32])],
    };
    for (terms, inputs, fee, refusal) in [
        (
            target_with(|terms| terms.slot = u8::try_from(CACHE_CAPACITY).unwrap()),
            SMALLEST,
            None,
            "cache slot out of range",
        ),
        (
            target_with(|terms| terms.expires_at = now() - 1),
            SMALLEST,
            None,
            "cache expired",
        ),
        (
            target_with(|terms| terms.compute_unit_limit = 0),
            SMALLEST,
            None,
            "invalid merge compute limit",
        ),
        (
            target_with(|terms| terms.compute_unit_limit = MAX_COMPUTE_UNITS + 1),
            SMALLEST,
            None,
            "invalid merge compute limit",
        ),
        (
            target(),
            SMALLEST,
            Some(5_001),
            "priority fee exceeds sponsored run limit",
        ),
        (
            target(),
            one,
            None,
            "a cached merge takes 2 to 50 input ids",
        ),
    ] {
        assert_eq!(
            wallet.prepare_cached_merge(terms, inputs, fee).err(),
            Some(invalid(refusal))
        );
    }
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn a_cached_spend_without_inputs_or_above_the_run_fee_is_refused_before_any_request() {
    let (wallet, asked) = rpc_wallet(&Keypair::new(), |method| panic!("asked {method}"));
    let output = cached(&wallet, &target(), utxo(50, 1, 0));
    let to = Pubkey::new_unique().to_string();
    for (inputs, fee, refusal) in [
        (vec![], None, "cached inputs are empty"),
        (
            vec![output],
            Some(5_001),
            "priority fee exceeds cached run limit",
        ),
    ] {
        assert_eq!(
            wallet
                .prepare_cached_spend(vec![public(&to, 1)], inputs, None, None, fee)
                .err(),
            Some(invalid(refusal))
        );
    }
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn cached_outputs_verify_only_against_the_cache_account_of_their_run() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    let outputs = slots(&wallet, &[50, 30]);
    // The cache holds the first output only.
    let (address, held) = cache_account(&outputs[..1]);
    let verify = |held: Option<serde_json::Value>, outputs: Vec<CachedOutput>| {
        let accounts = held.map(|held| (address, held));
        let (wallet, _) = proving_wallet(&signer, accounts, OTHER_PROOF);
        wallet.verify_cached_outputs(outputs)
    };
    let first = |change: fn(&mut CachedOutput)| {
        let mut output = outputs[0].clone();
        change(&mut output);
        vec![output]
    };
    assert_eq!(verify(Some(held.clone()), first(|_| {})), Ok(()));

    let mut of_another_program = held.clone();
    of_another_program["owner"] = Pubkey::new_unique().to_string().into();
    let of_another_run = cache_account(&slots(&wallet, &[50])).1;
    for (held, outputs, refusal) in [
        (
            None,
            first(|_| {}),
            "cache is not available yet or has been closed",
        ),
        (
            Some(of_another_program),
            first(|_| {}),
            "invalid cache account owner or size",
        ),
        (
            Some(of_another_run),
            first(|_| {}),
            "cache account does not match run terms",
        ),
        (
            Some(held.clone()),
            [first(|_| {}), first(|_| {})].concat(),
            "cached inputs must use distinct slots of one run cache",
        ),
        (
            Some(held.clone()),
            first(|output| output.owner = Pubkey::new_unique().to_string()),
            "cached output belongs to another wallet",
        ),
        (
            Some(held.clone()),
            first(|output| output.amount += 1),
            "cached output commitment mismatch",
        ),
        (
            Some(held.clone()),
            outputs[1..].to_vec(),
            "cache slot does not hold the expected merge output",
        ),
    ] {
        assert_eq!(verify(held, outputs), Err(invalid(refusal)));
    }
}

#[test]
fn a_prepared_cached_merge_holds_the_tree_copy_of_its_output() {
    let signer = Keypair::new();
    let (wallet, _) = proving_wallet(&signer, [], OTHER_PROOF);
    let output = cached(&wallet, &target(), utxo(50, 1, 0));
    let mut pending = unsigned(&signer);
    pending.cached_output = Some(output.clone());
    let pending = wallet.reserve(pending, vec![[9; 32]]).unwrap();
    let predicted = output.utxo(&wallet.owner, &wallet.keys).unwrap().nullifier;
    assert!(wallet.reserved().unwrap().contains(&predicted));
    // Only the real input is a spend reservation: the prediction can be
    // consumed explicitly from cache, but not selected again from the tree.
    assert!(!wallet.reservations().reserved[&pending.key()]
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
    let predicted = cached(&wallet, &target(), utxo(42, 3, 0));
    pending.cached_output = Some(predicted.clone());
    let state = wallet.export_prepared_transaction(&pending).unwrap();
    let reopened = open(&signer).unwrap();
    let restored = reopened.restore_prepared_transaction(state).unwrap();
    let output = restored.cached_output().unwrap();
    assert_eq!(output.amount(), 42);
    assert_eq!(output.mint(), None);
    assert_eq!(output.commitment(), predicted.commitment.to_vec());
    assert_eq!(output.target(), predicted.target);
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
    assert_eq!(merge_input_ids(&ids[..50]).unwrap().len(), 50);
    assert_eq!(merge_input_ids(&ids[..2]).unwrap(), [[1; 32], [2; 32]]);
    for invalid in [
        vec![],
        ids[..1].to_vec(),
        ids.clone(),
        vec![ids[0].clone(); 2],
        vec!["AB".repeat(32), ids[0].clone()],
        vec!["0".repeat(63), ids[0].clone()],
        vec!["gg".repeat(32), ids[0].clone()],
    ] {
        assert!(merge_input_ids(&invalid).is_err());
    }
}

#[test]
fn saved_order_survives_new_utxos_rescans_and_wallet_restart() {
    let signer = Keypair::new();
    let wallet = open(&signer).unwrap();
    // Equal amounts make scan-order tie breaking especially dangerous.
    let utxos = vec![own(&wallet, utxo(8, 1, 0)), own(&wallet, utxo(8, 2, 0))];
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
            .encrypt(&wallet.keys.shielded)
            .unwrap()
    };
    let original = build(&wallet, &utxos, &ids);
    let reopened = open(&signer).unwrap();
    let rescan = vec![
        own(&reopened, utxo(1, 3, 0)),
        utxos[1].clone(),
        utxos[0].clone(),
    ];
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
    let utxos = [own(&wallet, utxo(5, 1, 0)), own(&wallet, utxo(8, 2, 0))];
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

#[test]
fn a_cached_spend_proves_from_its_cache_slots_and_adds_no_tree_utxo() {
    let (mut wallet, mut outputs, to, requests) = cache_spender(&[30, 20]);
    hold_sol(&mut wallet, &[100]);
    outputs.reverse();
    let spend = |amount| {
        wallet
            .prepare_cached_spend(
                vec![private(&to, amount)],
                outputs.clone(),
                None,
                None,
                None,
            )
            .err()
    };
    assert_eq!(
        spend(60),
        Some(WalletError::InsufficientPrivateBalance {
            requested: 60,
            available: 50
        })
    );
    assert!(proof_requests(&requests).is_empty());

    assert_eq!(spend(40), Some(WalletError::ProofInvalid));
    let (route, witness) = proof_requests(&requests).pop().unwrap();
    assert_eq!(route, "/prove/transfer_confidential_2_2");
    // In slot order, each read from the cache and not from the tree.
    assert_eq!(amounts(&witness["inputs"]), [30, 20]);
    assert_eq!(witness["cacheIsCached"], serde_json::json!(["0x1", "0x1"]));
    assert_eq!(amounts(&witness["outputs"]), [40, 10]);
    let asked = requests.lock().unwrap();
    assert!(!asked
        .iter()
        .any(|request| request.url.ends_with("getMerkleProofs")));
    assert!(wallet.reservations().reserved.is_empty());
}

#[test]
fn a_cached_spend_refuses_more_inputs_than_its_cap_and_inputs_a_prepared_spend_holds() {
    let (mut wallet, outputs, to, requests) = cache_spender(&[30, 20]);
    let spend = |wallet: &Wallet| {
        wallet
            .prepare_cached_spend(vec![private(&to, 40)], outputs.clone(), None, None, None)
            .err()
    };
    let cap = std::mem::replace(&mut wallet.settings.max_spend_inputs, 1);
    assert_eq!(
        spend(&wallet),
        Some(WalletError::MergeRequired {
            amount: 40,
            max_inputs: 1
        })
    );
    wallet.settings.max_spend_inputs = cap;
    let held = outputs[1]
        .utxo(&wallet.owner, &wallet.keys)
        .unwrap()
        .nullifier;
    wallet
        .reserve_until(unsigned(&Keypair::new()), vec![held], 5)
        .unwrap();
    assert_eq!(
        spend(&wallet),
        Some(WalletError::UtxosReserved { amount: 40 })
    );
    assert!(proof_requests(&requests).is_empty());
}

#[test]
fn a_cached_spend_pays_only_in_the_mint_of_its_inputs() {
    let signer = Keypair::new();
    let mut token = utxo(50, 1, 0);
    token.utxo.asset = Mint::new(MINT, 7);
    let output = cached(&open(&signer).unwrap(), &target(), token);
    let cache = cache_account(std::slice::from_ref(&output));
    let (wallet, _) = proving_wallet(&signer, [cache], OTHER_PROOF);
    let payments = vec![public(&Pubkey::new_unique().to_string(), 40)];
    assert_eq!(
        wallet
            .prepare_cached_spend(payments, vec![output], None, None, None)
            .err(),
        Some(invalid("cached input mint mismatch"))
    );
}

#[test]
fn a_cached_merge_asks_the_prover_for_the_utxos_its_inputs_name_on_the_cache_tree() {
    let (mut wallet, requests) = merging_wallet(OTHER_PROOF);
    // Tree 1 holds more UTXOs, and smaller, than the cache's tree 0.
    let utxos = hold_on(
        &mut wallet,
        &[(9, 0), (3, 0), (7, 0), (1, 1), (2, 1), (4, 1), (6, 1)],
    );
    let empty_tree = target_with(|terms| terms.tree_id = 2);
    assert!(matches!(
        wallet
            .prepare_cached_merge(empty_tree, SMALLEST, None)
            .err(),
        Some(WalletError::NothingToMerge { .. })
    ));
    let merged = |inputs| {
        requests.lock().unwrap().clear();
        assert_eq!(
            wallet.prepare_cached_merge(target(), inputs, None).err(),
            Some(WalletError::ProofInvalid)
        );
        assert!(wallet.reservations().reserved.is_empty());
        let (route, witness) = proof_requests(&requests).pop().unwrap();
        assert_eq!(route, "/prove/merge_8_1");
        amounts(&witness["inputs"])
    };
    assert_eq!(merged(SMALLEST), [3, 7, 9]);
    let two = MergeInputs::Smallest {
        mint: None,
        max: Some(2),
    };
    assert_eq!(merged(two), [3, 7]);
    let ids = vec![
        hex::encode(utxos[0].utxo_hash),
        hex::encode(utxos[1].utxo_hash),
    ];
    assert_eq!(merged(MergeInputs::Exact { ids }), [9, 3]);
}

#[test]
fn a_cached_merge_needs_a_record_of_this_wallets_keys_with_merging_on() {
    let signer = Keypair::new();
    for (record, refusal) in merge_refusals(&signer) {
        let (mut wallet, requests) = proving_wallet(&signer, record, OTHER_PROOF);
        hold_sol(&mut wallet, &[1, 2]);
        assert_eq!(
            wallet.prepare_cached_merge(target(), SMALLEST, None).err(),
            Some(refusal)
        );
        assert!(proof_requests(&requests).is_empty());
    }
}

/// The client checks the tree of each UTXO's witnesses; the wallet checks
/// the padding's too.
#[test]
fn a_cached_merge_is_not_proved_with_padding_witnesses_of_another_tree() {
    let signer = Keypair::new();
    let identity = open(&signer).unwrap();
    let utxos = [own(&identity, utxo(1, 1, 0)), own(&identity, utxo(2, 2, 0))];
    let real: HashSet<String> = utxos
        .iter()
        .flat_map(|utxo| [utxo.utxo_hash, utxo.nullifier])
        .map(|leaf| Pubkey::from(leaf).to_string())
        .collect();
    let indexer = move |method: &str, params: &serde_json::Value| {
        let mut answer = witnesses(method, params);
        if !real.contains(params["leaves"][0].as_str().unwrap()) {
            for proof in answer["proofs"].as_array_mut().unwrap() {
                proof["merkleContext"]["tree"] = pda::tree(1).to_string().into();
            }
        }
        answer
    };
    let record = registered(&identity, MERGING_ON);
    let (mut wallet, requests) =
        proving_wallet_over(config(), &signer, [record], OTHER_PROOF, indexer);
    hold(&mut wallet, utxos.to_vec());
    let refusal = wallet
        .prepare_cached_merge(target(), SMALLEST, None)
        .err()
        .unwrap();
    assert!(
        matches!(&refusal, WalletError::Client { message }
            if message.starts_with("merge proof was fetched for tree")),
        "{refusal:?}"
    );
    assert!(proof_requests(&requests).is_empty());
}

/// A refresh keeps the proof, which the proof's own expiry and, for a
/// cached merge, the cache's run still have to allow.
#[test]
fn a_merge_is_refreshed_only_while_its_proof_and_its_cache_last() {
    let signer = Keypair::new();
    let (wallet, _) = proving_wallet(&signer, [], OTHER_PROOF);
    let refresh = |terms: Option<&CacheTarget>, message: VersionedMessage| {
        let mut pending = unsigned(&signer);
        pending.operation = Operation::Merge {
            mint: None,
            amount: 50,
        };
        pending.cached_output = terms.map(|terms| cached(&wallet, terms, utxo(50, 1, 0)));
        pending.message = message;
        wallet.refresh(&pending)
    };
    let (terms, soon) = (target(), unix_now() + 60);
    let refreshed = refresh(Some(&terms), merge_message(&terms, soon)).unwrap();
    assert_eq!(refreshed.last_valid_block_height(), 9);
    assert_eq!(refreshed.cached_output().unwrap().target(), terms);
    assert!(refresh(None, ordinary(merge_message(&terms, soon))).is_ok());

    let expired = target_with(|terms| terms.expires_at = now() - 1);
    let not_a_merge = unsigned(&signer).message;
    let late = merge_message(&terms, unix_now());
    for (terms, message, refusal) in [
        (
            Some(&terms),
            late.clone(),
            "merge proof expired; prepare again",
        ),
        (None, ordinary(late), "merge proof expired; prepare again"),
        (Some(&terms), not_a_merge, "invalid merge message"),
        (
            Some(&expired),
            merge_message(&expired, soon),
            "cache expired",
        ),
    ] {
        assert_eq!(refresh(terms, message).err(), Some(invalid(refusal)));
    }
}

/// A cached merge's message as an ordinary merge's: without the cache's
/// creation and its slot.
fn ordinary(mut message: VersionedMessage) -> VersionedMessage {
    let VersionedMessage::V1(v1) = &mut message else {
        panic!("a v1 message")
    };
    v1.instructions.remove(0);
    let merge = &mut v1.instructions[0].data;
    let mut data = MergeTransactIxData::deserialize(&merge[1..]).unwrap();
    data.cache_slot = None;
    merge.truncate(1);
    merge.extend(data.serialize().unwrap());
    message
}

#[test]
fn a_cached_spend_is_refreshed_only_while_the_cache_holds_its_inputs() {
    let signer = Keypair::new();
    let outputs = slots(&open(&signer).unwrap(), &[50]);
    let refresh = |cache: Option<(Pubkey, serde_json::Value)>| {
        let (wallet, _) = proving_wallet(&signer, cache, OTHER_PROOF);
        let mut pending = unsigned(&signer);
        pending.cache_inputs = outputs.clone();
        wallet.refresh(&pending)
    };
    let refreshed = refresh(Some(cache_account(&outputs))).unwrap();
    assert_eq!(refreshed.cache_inputs.len(), 1);
    assert_eq!(
        refresh(None).err(),
        Some(invalid("cache is not available yet or has been closed"))
    );
}

/// The cap on a cached merge is what a transaction holds with the prover's
/// attestation.
#[test]
fn the_largest_cached_merge_fits_a_transaction() {
    let signer = Keypair::new();
    let record = registered(&open(&signer).unwrap(), MERGING_ON);
    let (mut wallet, requests) = proving_wallet(&signer, [record], OTHER_PROOF);
    let ids = hold_sol(&mut wallet, &[1; 50])
        .iter()
        .map(|utxo| hex::encode(utxo.utxo_hash))
        .collect();
    let failure = wallet.prepare_cached_merge(target(), MergeInputs::Exact { ids }, Some(1));
    assert_eq!(failure.err(), Some(WalletError::ProofInvalid));
    assert_eq!(proof_requests(&requests).len(), 1);
}
