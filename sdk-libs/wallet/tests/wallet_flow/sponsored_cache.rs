use std::{env, time::Duration};

use solana_signer::Signer;
use spr_wallet::{ActivityKind, CacheTarget, LookupStatus, MergeInputs, Payment};

use crate::support::*;

/// The example backend: sponsored cache merges, then the user's payment.
#[test]
#[ignore = "needs funded devnet demo accounts, indexer, TEE and example backend"]
fn sponsored_cache_rounds_restore_and_pay() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    let backend = required("ZOLANA_E2E_BACKEND_URL");
    let token = required("ZOLANA_E2E_PROVER_AUTH");
    let http = reqwest::blocking::Client::new();
    let owner = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut wallet = open(&owner);
    register(&wallet, &owner);
    let receiver = open(&recipient);
    register(&receiver, &recipient);
    if let Some(pending) = wallet.prepare_merging(true, None).unwrap() {
        submit(&wallet, &[&owner], pending);
    }
    let mut mints = vec![None];
    if let Ok(mint) = env::var("ZOLANA_E2E_MINT") {
        mints.push(Some(mint));
    }
    for mint in mints {
        for _ in 0..4 {
            let pending = wallet.prepare_deposit(mint.clone(), SPLIT, None).unwrap();
            submit(&wallet, &[&owner], pending);
        }
        let plan: Vec<_> = wallet
            .spendable_utxos()
            .unwrap()
            .into_iter()
            .filter(|utxo| utxo.mint == mint && utxo.tree_id == 0 && utxo.mergeable)
            .take(4)
            .collect();
        assert_eq!(plan.len(), 4);
        let run: serde_json::Value = http
            .post(format!("{backend}/runs"))
            .header("x-sf-auth", &token)
            .json(&json!({"owner":owner.pubkey().to_string(),"treeId":0,"slots":2}))
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .unwrap();
        let target: CacheTarget = serde_json::from_value(run["target"].clone()).unwrap();
        let id = run["id"].as_str().unwrap();
        let mut snapshots = Vec::new();
        for slot in 0..2 {
            let target = CacheTarget {
                slot,
                ..target.clone()
            };
            let pending = wallet
                .prepare_cached_merge(
                    target,
                    MergeInputs::Exact {
                        ids: plan[usize::from(slot) * 2..usize::from(slot) * 2 + 2]
                            .iter()
                            .map(|utxo| utxo.id.clone())
                            .collect(),
                    },
                    Some(5_000),
                )
                .expect("prepare cached merge through authenticated TEE proxy");
            assert_eq!(pending.signers(), vec![pending.fee_payer()]);
            assert_eq!(pending.priority_fee_lamports(), 5_000);
            let snapshot = wallet.export_prepared_transaction(&pending).unwrap();
            let body = json!({"slot":slot,"message":STANDARD.encode(pending.message())});
            let relay = || {
                http.post(format!("{backend}/runs/{id}/merges"))
                    .header("x-sf-auth", &token)
                    .json(&body)
                    .send()
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json::<serde_json::Value>()
                    .unwrap()
            };
            let submitted = relay();
            let again = relay();
            assert_eq!(
                submitted["signature"], again["signature"],
                "relayer retries preserve signed bytes"
            );
            for relayed in [&submitted, &again] {
                assert_eq!(relayed["outcome"], "submitted", "{relayed}");
            }
            let output = pending.cached_output().unwrap();
            assert_eq!(
                output.amount(),
                plan[usize::from(slot) * 2..usize::from(slot) * 2 + 2]
                    .iter()
                    .map(|utxo| utxo.amount)
                    .sum::<u64>()
            );
            for attempt in 0..60 {
                match wallet.verify_cached_outputs(vec![output.clone()]) {
                    Ok(()) => break,
                    Err(error) if attempt == 59 => {
                        panic!("cache commitment not ready: {error:?}; relay response: {submitted}")
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(500)),
                }
            }
            snapshots.push(snapshot);
            // Reopen between rounds too: restore original-input and predicted
            // output reservations before discovering the next round's inputs.
            drop(wallet);
            wallet = open(&owner);
            for snapshot in &snapshots {
                wallet
                    .restore_prepared_transaction(snapshot.clone())
                    .unwrap();
            }
            if slot == 0 {
                // A smaller arrival and a fresh scan must not alter round two.
                let pending = wallet.prepare_deposit(mint.clone(), 1, None).unwrap();
                submit(&wallet, &[&owner], pending);
                let available = wallet.spendable_utxos().unwrap();
                assert!(plan[2..]
                    .iter()
                    .all(|planned| available.iter().any(|utxo| utxo.id == planned.id)));
            }
        }
        drop(wallet);
        wallet = open(&owner);
        let restored: Vec<_> = snapshots
            .into_iter()
            .map(|snapshot| wallet.restore_prepared_transaction(snapshot).unwrap())
            .collect();
        let cached: Vec<_> = restored
            .iter()
            .map(|pending| pending.cached_output().unwrap())
            .collect();
        let total: u64 = cached.iter().map(|output| output.amount()).sum();
        let amount = total / 2;
        let payments = vec![
            Payment::Private {
                recipient: recipient.pubkey().to_string(),
                amount,
            },
            Payment::Public {
                recipient: owner.pubkey().to_string(),
                amount: total - amount,
            },
        ];
        let payment = wallet
            .prepare_cached_spend(payments, cached, mint.clone(), None, Some(5_000))
            .expect("cached send and withdrawal");
        assert_eq!(payment.signers(), vec![owner.pubkey().to_string()]);
        assert!(!payment.output_openings().is_empty());
        let saved = wallet.export_prepared_transaction(&payment).unwrap();
        drop(wallet);
        wallet = open(&owner);
        let payment = wallet.restore_prepared_transaction(saved).unwrap();
        let before = wallet.private_balance(mint.clone()).unwrap();
        let receiver_before = receiver.private_balance(mint.clone()).unwrap();
        let signature = wallet
            .submit(
                &payment,
                vec![owner.sign_message(&payment.message()).as_ref().to_vec()],
            )
            .expect("submit exact-cache-balance payment");
        // A signature alone cannot authenticate recipient-tagged padding.
        let lookup = wallet.transaction(signature.clone(), Vec::new()).unwrap();
        assert_eq!(lookup.status, LookupStatus::Incomplete);
        assert!(lookup.entries.is_empty());
        let lookup = wallet
            .transaction(signature.clone(), payment.output_openings())
            .unwrap();
        assert_eq!(lookup.status, LookupStatus::Ready);
        assert_eq!(lookup.entries.len(), 1);
        assert_eq!(lookup.entries[0].signature, signature);
        assert_eq!(lookup.entries[0].kind, ActivityKind::Sent);
        assert_eq!(lookup.entries[0].mint, mint);
        assert_eq!(lookup.entries[0].amount, total);
        assert_eq!(
            wallet.private_balance(mint.clone()).unwrap(),
            before - total
        );
        assert_eq!(
            receiver.private_balance(mint.clone()).unwrap(),
            receiver_before + amount
        );
        newest_of(
            &wallet,
            &signature,
            ActivityKind::Sent,
            mint.as_deref(),
            total,
        );
        println!(
            "cached send + withdrawal confirmed for {}: {signature}",
            mint.as_deref().unwrap_or("SOL")
        );
    }
}
