//! `UtxoScan::fetch` against an in-memory indexer that pages as Photon
//! does, and `fetch_asset_id` against in-memory accounts.

use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
};

use solana_account::Account;

use solana_address::Address;
use solana_signature::Signature;
use spr_client::{
    fetch_asset_id, fetch_spl_asset_registrations,
    rpc::{GetShieldedTransactionsByNullifiersResponse, SlotFilter},
    ClientError, Context, EncryptedUtxoMatch, GetEncryptedUtxosByTagsResponse,
    GetShieldedTransactionsByTagsResponse, HistoryFilters, IndexerRpcConfig, OutputContext,
    OutputSlot, PaginationToken, ProgramAccountsFilter, Rpc, ScanCheckpoint, ShieldedTransaction,
    UtxoScan,
};
use spr_event::{encode_merge_output_data, MergeOutputDataRef};
use spr_interface::{pda, state::SplAssetRegistry, PROGRAM_ID_PUBKEY};
use spr_keypair::{ShieldedKeypair, SigningKey, ViewingKey};
use spr_transaction::{
    instructions::merge::{
        merge_dummy_nullifier, merge_output_blinding, merge_output_key, MergeOutputPlaintext,
        MERGE_DEFAULT_INPUT_COUNT,
    },
    serialization::{
        confidential::{Confidential, ConfidentialEncode},
        proofless::{Proofless, ProoflessEncode},
    },
    AssetRegistry, Data, DecryptRequest, DeriveRequest, HistoryKind, LocalShieldedKeys, Mint,
    OwnerCx, ShieldedKeys, TransactionError, TransactionKeyRequest, Utxo, UtxoSerialization,
    SOL_ASSET_ID, SOL_MINT,
};

const TREE: u16 = 2;

#[derive(Default)]
struct Indexer {
    /// First slot retained by this replica, for Photon's history coverage check.
    first_slot: Option<u64>,
    registrations: Vec<(Address, Account)>,
    /// Registrations visible only once `min_context_slot` reaches their slot.
    registrations_at_slot: Vec<(u64, (Address, Account))>,
    registry_reads: RefCell<usize>,
    registry_required_slots: RefCell<Vec<Option<u64>>>,
    /// When set, registry reads fail until this node reaches the required slot.
    registry_slot: Option<u64>,
    registry_fails: bool,
    /// Served by the view tags of their outputs.
    tagged: Vec<ShieldedTransaction>,
    deposits: Vec<EncryptedUtxoMatch>,
    /// Served by the nullifiers they publish.
    spends: Vec<ShieldedTransaction>,
    queried_tags: RefCell<Vec<Vec<[u8; 32]>>>,
    queried_nullifiers: RefCell<Vec<[u8; 32]>>,
    required_slots: RefCell<Vec<Option<u64>>>,
    /// The slot each request asked for transactions above, as Photon's
    /// `filters.slot.gt`.
    floors: RefCell<Vec<Option<u64>>>,
    /// Full slot filters sent on each history request.
    slot_filters: RefCell<Vec<SlotFilter>>,
    /// The slot this indexer has persisted, when it is behind: a request
    /// required above it is refused, as Photon refuses it.
    persisted: Option<u64>,
    /// Each request's method.
    reads: RefCell<Vec<&'static str>>,
    /// Rows per page; one when zero.
    page_size: usize,
    /// Answers every page with the token it was given.
    stuck_token: bool,
}

impl Indexer {
    fn read(
        &self,
        method: &'static str,
        config: Option<IndexerRpcConfig>,
    ) -> Result<(), ClientError> {
        let required = config.and_then(|config| config.require_slot);
        self.reads.borrow_mut().push(method);
        self.required_slots.borrow_mut().push(required);
        match (self.persisted, required) {
            (Some(indexed), Some(required)) if required > indexed => {
                Err(ClientError::IndexerNotCaughtUp {
                    required,
                    indexed,
                    attempts: 1,
                })
            }
            _ => Ok(()),
        }
    }

    /// Mirrors Photon's `ensure_resume_indexed`: checks `first_slot` only when
    /// the request carries a pagination token or a slot floor.
    fn check_history_coverage(
        &self,
        token: Option<PaginationToken>,
        filters: HistoryFilters,
    ) -> Result<(), ClientError> {
        self.slot_filters.borrow_mut().push(filters.slot);
        let needed = token
            .map(|token| token.slot())
            .max(filters.slot.floor().map(|slot| slot.saturating_add(1)));
        if needed
            .zip(self.first_slot)
            .is_some_and(|(start, first)| start < first)
        {
            return Err(ClientError::Indexer(
                "the requested history precedes the indexed history".into(),
            ));
        }
        Ok(())
    }

    /// Records the slot floor of a request, and says whether `slot` matches
    /// its bounds.
    fn above(&self, filters: HistoryFilters) -> impl Fn(u64) -> bool {
        self.floors.borrow_mut().push(filters.slot.gt);
        move |slot| filters.slot.contains(slot)
    }

    fn reads_of(&self, method: &str) -> usize {
        self.reads
            .borrow()
            .iter()
            .filter(|read| **read == method)
            .count()
    }

    /// Pages never split the matching rows of one transaction, and carry a
    /// token only when a lookahead row shows more to read.
    fn page<T>(
        &self,
        mut items: Vec<T>,
        after: Option<PaginationToken>,
        position: impl Fn(&T) -> PaginationToken,
    ) -> Page<T> {
        let size = self.page_size.max(1);
        items.sort_by_key(&position);
        if self.stuck_token {
            let latest = items.last().map(&position);
            return Page {
                rows: items.into_iter().take(size).collect(),
                next: Some(
                    after
                        .or(latest)
                        .unwrap_or(PaginationToken::new(0, Signature::default())),
                ),
            };
        }
        let mut remaining = items
            .into_iter()
            .filter(|item| after.is_none_or(|after| position(item) > after))
            .peekable();
        let mut rows: Vec<T> = remaining.by_ref().take(size).collect();
        let mut next = None;
        if let Some(boundary) = rows.last().map(&position) {
            while remaining
                .peek()
                .is_some_and(|item| position(item) == boundary)
            {
                rows.extend(remaining.next());
            }
            next = remaining.peek().map(|_| boundary);
        }
        Page { rows, next }
    }
}

struct Page<T> {
    rows: Vec<T>,
    next: Option<PaginationToken>,
}

const CONTEXT: Context = Context {
    block_time: 0,
    slot: 0,
};

impl Rpc for Indexer {
    fn get_program_accounts_filtered(
        &self,
        program_id: Address,
        filter: &ProgramAccountsFilter,
    ) -> Result<Vec<(Address, Account)>, ClientError> {
        assert_eq!(program_id, PROGRAM_ID_PUBKEY);
        assert_eq!(filter.data_size(), SplAssetRegistry::SIZE);
        assert_eq!(
            filter.memcmp_filters().collect::<Vec<_>>(),
            vec![(
                0,
                &[spr_interface::state::discriminator::SPL_ASSET_REGISTRY][..]
            )]
        );
        *self.registry_reads.borrow_mut() += 1;
        self.registry_required_slots
            .borrow_mut()
            .push(filter.min_context_slot());
        if self
            .registry_slot
            .zip(filter.min_context_slot())
            .is_some_and(|(slot, required)| slot < required)
        {
            return Err(ClientError::Rpc(
                "minimum context slot has not been reached".into(),
            ));
        }
        if self.registry_fails {
            return Err(ClientError::Rpc("registry unavailable".into()));
        }
        let mut accounts = self.registrations.clone();
        for (slot, account) in &self.registrations_at_slot {
            if filter.min_context_slot().is_none_or(|req| req >= *slot) {
                accounts.push(account.clone());
            }
        }
        Ok(accounts)
    }

    fn get_shielded_transactions_by_tags(
        &self,
        tags: Vec<[u8; 32]>,
        token: Option<PaginationToken>,
        _limit: Option<u32>,
        filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        self.read("get_shielded_transactions_by_tags", config)?;
        self.check_history_coverage(token, filters)?;
        self.queried_tags.borrow_mut().push(tags.clone());
        let above = self.above(filters);
        let matching = self
            .tagged
            .iter()
            .filter(|tx| above(tx.slot))
            .filter(|tx| {
                tx.output_slots
                    .iter()
                    .any(|slot| tags.contains(&slot.view_tag))
            })
            .cloned()
            .collect();
        let Page {
            rows: transactions,
            next,
        } = self.page(matching, token, |item| {
            PaginationToken::new(item.slot, item.tx_signature)
        });
        Ok(GetShieldedTransactionsByTagsResponse {
            context: CONTEXT,
            output_tree_id: Some(TREE),
            data: spr_client::rpc::TransactionEvents::group(transactions, |event| {
                (event.slot, event.tx_signature)
            }),
            pagination_token: next,
        })
    }

    fn get_encrypted_utxos_by_tags(
        &self,
        tags: Vec<[u8; 32]>,
        token: Option<PaginationToken>,
        _limit: Option<u32>,
        filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> Result<GetEncryptedUtxosByTagsResponse, ClientError> {
        self.read("get_encrypted_utxos_by_tags", config)?;
        self.check_history_coverage(token, filters)?;
        let above = self.above(filters);
        let matching = self
            .deposits
            .iter()
            .filter(|deposit| above(deposit.slot))
            .filter(|deposit| tags.contains(&deposit.output_slot.view_tag))
            .cloned()
            .collect();
        let Page {
            rows: matches,
            next,
        } = self.page(matching, token, |item| {
            PaginationToken::new(item.slot, item.tx_signature)
        });
        Ok(GetEncryptedUtxosByTagsResponse {
            context: CONTEXT,
            output_tree_id: Some(TREE),
            data: spr_client::rpc::TransactionOutputs::group(matches, |event| {
                (event.slot, event.tx_signature)
            }),
            pagination_token: next,
        })
    }

    fn get_shielded_transactions_by_nullifiers(
        &self,
        nullifiers: Vec<[u8; 32]>,
        token: Option<PaginationToken>,
        _limit: Option<u32>,
        filters: HistoryFilters,
        config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByNullifiersResponse, ClientError> {
        self.read("get_shielded_transactions_by_nullifiers", config)?;
        self.check_history_coverage(token, filters)?;
        if token.is_none() {
            self.queried_nullifiers
                .borrow_mut()
                .extend(nullifiers.iter().copied());
        }
        let above = self.above(filters);
        let matching = self
            .spends
            .iter()
            .filter(|tx| above(tx.slot))
            .filter(|tx| tx.nullifiers.iter().any(|n| nullifiers.contains(n)))
            .cloned()
            .collect();
        let Page {
            rows: transactions,
            next,
        } = self.page(matching, token, |item| {
            PaginationToken::new(item.slot, item.tx_signature)
        });
        Ok(GetShieldedTransactionsByNullifiersResponse {
            context: CONTEXT,
            output_tree_id: Some(TREE),
            data: spr_client::rpc::TransactionEvents::group(transactions, |event| {
                (event.slot, event.tx_signature)
            }),
            pagination_token: next,
        })
    }
}

fn keypair(seed: u8) -> ShieldedKeypair {
    ShieldedKeypair::from_keypair(SigningKey::from_ed25519_bytes(&[seed; 32])).unwrap()
}

/// A note as the tests track it: the UTXO, its commitment and nullifier.
struct Note {
    utxo: Utxo,
    hash: [u8; 32],
    nullifier: [u8; 32],
}

fn note(owner: &ShieldedKeypair, utxo: Utxo, ring_data_hash: [u8; 32]) -> Note {
    let nullifier_pubkey = owner.nullifier_key.pubkey().unwrap();
    let hash = utxo
        .hash(&nullifier_pubkey, &[0; 32], &ring_data_hash, TREE)
        .unwrap();
    Note {
        nullifier: owner.nullifier(&hash, &utxo.blinding).unwrap(),
        hash,
        utxo,
    }
}

fn sol(owner: &ShieldedKeypair, amount: u64, nonce: u8) -> Utxo {
    let mut blinding = [0; 32];
    blinding[31] = nonce;
    Utxo {
        owner: owner.signing_pubkey(),
        asset: Mint::SOL,
        amount,
        blinding,
        ring_program_id: None,
        data: Data::default(),
    }
}

fn output_slot(
    view_tag: [u8; 32],
    hash: [u8; 32],
    leaf_index: u64,
    payload: Vec<u8>,
) -> OutputSlot {
    OutputSlot {
        view_tag,
        output_context: OutputContext {
            hash,
            tree_id: TREE,
            leaf_index,
        },
        payload,
    }
}

/// A proofless deposit of `amount` SOL, tagged with the owner's viewing key.
fn deposit(owner: &ShieldedKeypair, amount: u64, nonce: u8) -> (EncryptedUtxoMatch, Note) {
    asset_deposit(owner, Mint::SOL, amount, nonce)
}

fn asset_deposit(
    owner: &ShieldedKeypair,
    mint: Mint,
    amount: u64,
    nonce: u8,
) -> (EncryptedUtxoMatch, Note) {
    let address = owner.shielded_address().unwrap();
    let mut assets = AssetRegistry::default();
    if mint != Mint::SOL {
        assets.insert(mint.asset_id, mint.asset).unwrap();
    }
    let mut utxo = sol(owner, amount, nonce);
    utxo.asset = mint;
    let deposited = note(owner, utxo, [0; 32]);
    let message = Proofless::encode(
        std::slice::from_ref(&deposited.utxo),
        &OwnerCx {
            owner: address.signing_pubkey,
            assets: &assets,
            ring_program_id: None,
            first_nullifier: None,
        },
        [0; 32],
        &ProoflessEncode {
            owner_hash: address.owner_hash().unwrap(),
            data_hash: None,
            ring_data_hash: None,
        },
    )
    .unwrap();
    let matched = EncryptedUtxoMatch {
        slot: u64::from(nonce),
        tx_signature: Signature::from([nonce; 64]),
        output_slot: output_slot(
            address.viewing_pubkey.u(),
            deposited.hash,
            u64::from(nonce),
            message.data,
        ),
        tx_viewing_pk: None,
        salt: None,
    };
    (matched, deposited)
}

/// A merge of `inputs`, its output tagged with `view_tag` and published with
/// the ciphertext of its amount and mint under the owner's per-merge key.
fn merge(
    owner: &ShieldedKeypair,
    inputs: &[&Note],
    view_tag: [u8; 32],
    nonce: u8,
) -> (ShieldedTransaction, Note) {
    let first = inputs[0].nullifier;
    let mut nullifiers: Vec<_> = inputs.iter().map(|input| input.nullifier).collect();
    nullifiers
        .extend((inputs.len()..MERGE_DEFAULT_INPUT_COUNT).map(|index| {
            merge_dummy_nullifier(&owner.nullifier_key, &first, index as u8).unwrap()
        }));
    let mut utxo = inputs[0].utxo.clone();
    utxo.amount = inputs.iter().map(|input| input.utxo.amount).sum();
    utxo.blinding = merge_output_blinding(&owner.nullifier_key, &first).unwrap();
    let salt = [nonce; 16];
    let ciphertext = MergeOutputPlaintext {
        amount: utxo.amount,
        mint: utxo.asset.asset,
    }
    .encrypt(
        &merge_output_key(&owner.nullifier_key, &first).unwrap(),
        &salt,
    )
    .unwrap();
    let payload = encode_merge_output_data(MergeOutputDataRef {
        salt: &salt,
        ciphertext: &ciphertext,
        prefix: &[],
    });
    let merged = note(owner, utxo, [0; 32]);
    let tx = ShieldedTransaction {
        slot: u64::from(nonce),
        tx_signature: Signature::from([nonce; 64]),
        event_index: Some(0),
        tx_viewing_pk: None,
        salt: None,
        output_slots: vec![output_slot(
            view_tag,
            merged.hash,
            u64::from(nonce),
            payload,
        )],
        messages: Vec::new(),
        nullifiers,
        proofless: false,
        ring_config: None,
        ring_program_id: None,
    };
    (tx, merged)
}

/// Another client's spend of `input`, carrying none of the owner's tags.
fn spend(owner: &ShieldedKeypair, input: &Note, nonce: u8) -> ShieldedTransaction {
    ShieldedTransaction {
        slot: u64::from(nonce),
        tx_signature: Signature::from([nonce; 64]),
        event_index: Some(0),
        tx_viewing_pk: Some(owner.viewing_pubkey()),
        salt: Some([nonce; 16]),
        output_slots: Vec::new(),
        messages: Vec::new(),
        nullifiers: vec![input.nullifier],
        proofless: false,
        ring_config: None,
        ring_program_id: None,
    }
}

#[test]
fn fetch_follows_spends_the_wallet_tags_do_not_reach() {
    let owner = keypair(7);
    let address = owner.shielded_address().unwrap();
    let owner_tag = address.signing_pubkey.confidential_view_tag().unwrap();
    let (first_deposit, first) = deposit(&owner, 30, 1);
    let (second_deposit, second) = deposit(&owner, 12, 2);
    // Owner-tagged, and returned again by the nullifier query.
    let (tagged_merge, merged) = merge(&owner, &[&first], owner_tag, 3);
    // Tagged by its first nullifier, as a ring merge is: only its nullifier
    // finds it, and only a second round finds the spend of its output.
    let (untagged_merge, untagged_output) = merge(&owner, &[&second], second.nullifier, 4);
    let indexer = Indexer {
        tagged: vec![tagged_merge.clone()],
        deposits: vec![first_deposit, second_deposit],
        spends: vec![
            tagged_merge,
            untagged_merge,
            spend(&owner, &untagged_output, 5),
        ],
        ..Indexer::default()
    };

    let assets = AssetRegistry::default();
    let spendable = UtxoScan::new(&owner, &assets)
        .fetch(&indexer)
        .unwrap()
        .spendable;

    let utxos: Vec<_> = spendable.utxos().map(|utxo| utxo.utxo_hash).collect();
    assert_eq!(utxos, vec![merged.hash]);
    // Every spendable UTXO carries the output tree the indexer's pages name.
    assert!(spendable
        .utxos()
        .all(|utxo| utxo.latest_tree_id == Some(TREE)));
    // And, as `ShieldedKeys::spendable_utxos` attaches it, the transaction
    // viewing key of a transaction it is the first input of.
    let viewing_pubkey = address.viewing_pubkey;
    let expected_keys: Vec<_> = spendable
        .utxos()
        .map(|utxo| {
            owner
                .transaction_keys(&[TransactionKeyRequest {
                    viewing_pubkey,
                    first_nullifier: utxo.nullifier,
                }])
                .unwrap()
                .first()
                .map(|key| *key.secret_bytes())
        })
        .collect();
    let synced_keys: Vec<_> = spendable.utxos().map(|utxo| utxo.tx_viewing_key).collect();
    assert_eq!(synced_keys, expected_keys);
    assert_eq!(
        spendable
            .balances
            .get_balance(Mint::SOL.asset)
            .unwrap()
            .amount,
        30
    );
    assert_eq!(
        indexer.queried_tags.borrow().first(),
        Some(&vec![owner_tag, address.viewing_pubkey.u()])
    );
    // Each round queries only the UTXOs found since the last one.
    let queried = indexer.queried_nullifiers.borrow();
    let mut unique = queried.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), queried.len(), "a nullifier was queried twice");
}

#[test]
fn a_stream_ends_where_the_indexer_reports_no_more_results() {
    let owner = keypair(9);
    let owner_tag = owner
        .shielded_address()
        .unwrap()
        .signing_pubkey
        .confidential_view_tag()
        .unwrap();
    let (first_deposit, first) = deposit(&owner, 10, 1);
    let (second_deposit, second) = deposit(&owner, 20, 2);
    let (third_deposit, _) = deposit(&owner, 30, 3);
    let (first_merge, _) = merge(&owner, &[&first], owner_tag, 4);
    let (second_merge, _) = merge(&owner, &[&second], owner_tag, 5);
    let indexer = Indexer {
        // Two tagged transactions fill a page exactly, three deposits take one
        // more, and no transaction spends what they hold.
        tagged: vec![first_merge, second_merge],
        deposits: vec![first_deposit, second_deposit, third_deposit],
        page_size: 2,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &assets).fetch(&indexer).unwrap();
    assert_eq!(scan.spendable.utxos().count(), 3);

    // Paging follows the token until the indexer reports no more results, so
    // a page that is exactly full ends the stream without another read.
    assert_eq!(indexer.reads_of("get_shielded_transactions_by_tags"), 1);
    assert_eq!(indexer.reads_of("get_encrypted_utxos_by_tags"), 2);
    assert_eq!(
        indexer.reads_of("get_shielded_transactions_by_nullifiers"),
        1
    );
}

/// An indexer that hands back the token it was given would be paged forever.
#[test]
fn a_token_that_does_not_advance_fails_instead_of_paging_forever() {
    let owner = keypair(7);
    let (first_deposit, _) = deposit(&owner, 30, 1);
    let indexer = Indexer {
        deposits: vec![first_deposit],
        stuck_token: true,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();

    assert!(matches!(
        UtxoScan::new(&owner, &assets).fetch(&indexer),
        Err(ClientError::IndexerCursorNotAdvanced)
    ));
}

#[test]
fn every_read_requires_the_slot_of_the_indexer_config() {
    let owner = keypair(7);
    let (first_deposit, first) = deposit(&owner, 30, 1);
    let indexer = Indexer {
        deposits: vec![first_deposit],
        spends: vec![spend(&owner, &first, 2)],
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();

    UtxoScan::new(&owner, &assets).fetch(&indexer).unwrap();
    assert!(indexer.required_slots.take().iter().all(Option::is_none));

    let spendable = UtxoScan::new(&owner, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(42))
        .fetch(&indexer)
        .unwrap()
        .spendable;
    assert_eq!(spendable.utxos().count(), 0);
    let required = indexer.required_slots.take();
    assert!(required.len() >= 3, "{required:?}");
    assert!(
        required.iter().all(|slot| *slot == Some(42)),
        "{required:?}"
    );
}

#[test]
fn fetch_keeps_the_spent_utxos_and_the_transactions_that_spent_them() {
    let owner = keypair(10);
    let address = owner.shielded_address().unwrap();
    let owner_tag = address.signing_pubkey.confidential_view_tag().unwrap();
    let (first_deposit, first) = deposit(&owner, 30, 1);
    let (second_deposit, second) = deposit(&owner, 12, 2);
    let (tagged_merge, merged) = merge(&owner, &[&first], owner_tag, 3);
    let (untagged_merge, untagged_output) = merge(&owner, &[&second], second.nullifier, 4);
    // Withdraws all of the untagged merge's output. Its one output is a dummy,
    // which a spend publishes under the owner's tag.
    let mut withdrawal = spend(&owner, &untagged_output, 5);
    withdrawal
        .output_slots
        .push(output_slot(owner_tag, [5; 32], 5, vec![5; 64]));
    let indexer = Indexer {
        tagged: vec![tagged_merge.clone()],
        deposits: vec![first_deposit, second_deposit],
        spends: vec![tagged_merge, untagged_merge, withdrawal],
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &assets).fetch(&indexer).unwrap();
    let (spendable, history) = (scan.spendable, scan.history);

    assert_eq!(
        history.view_tags,
        BTreeSet::from([owner_tag, address.viewing_pubkey.u()])
    );
    let unspent: Vec<_> = spendable.utxos().map(|utxo| utxo.utxo_hash).collect();
    assert_eq!(unspent, [merged.hash]);
    let owned: Vec<_> = history.utxos.iter().map(|utxo| utxo.utxo_hash).collect();
    assert_eq!(
        owned,
        [first.hash, second.hash, merged.hash, untagged_output.hash]
    );
    let mut signatures: Vec<_> = history
        .transactions
        .iter()
        .map(|tx| tx.tx_signature)
        .collect();
    signatures.sort();
    assert_eq!(
        signatures,
        [1, 2, 3, 4, 5].map(|nonce| Signature::from([nonce; 64]))
    );
    for spent in [&first, &second, &untagged_output] {
        assert!(history
            .transactions
            .iter()
            .any(|tx| tx.nullifiers.contains(&spent.nullifier)));
    }

    let entries: Vec<_> = history
        .entries()
        .into_iter()
        .map(|entry| (entry.slot, entry.kind, entry.amount))
        .collect();
    assert_eq!(
        entries,
        [
            (5, HistoryKind::Withdrawal, 12),
            (4, HistoryKind::SelfTransfer, 12),
            (3, HistoryKind::SelfTransfer, 30),
            (2, HistoryKind::Deposit, 12),
            (1, HistoryKind::Deposit, 30),
        ]
    );
}

#[test]
fn a_merge_found_before_one_of_its_inputs_decrypts_from_its_own_transaction() {
    let owner = keypair(8);
    let (first_deposit, first) = deposit(&owner, 30, 1);
    let (second_deposit, second) = deposit(&owner, 12, 2);
    // Merges tagged only by their first nullifier, as ring merges are. M1
    // spends `first` and Y, and the query for `first` finds it in the same
    // round as M0, a round before M0' produces Y. M1 decrypts with the whole
    // total from its own ciphertext, and Y, found later, is already spent.
    let (m0, x) = merge(&owner, &[&second], second.nullifier, 3);
    let (m0_prime, y) = merge(&owner, &[&x], x.nullifier, 4);
    let (m1, merged) = merge(&owner, &[&first, &y], first.nullifier, 5);
    let indexer = Indexer {
        deposits: vec![first_deposit, second_deposit],
        spends: vec![m0, m0_prime, m1],
        ..Indexer::default()
    };

    let assets = AssetRegistry::default();
    let spendable = UtxoScan::new(&owner, &assets)
        .fetch(&indexer)
        .unwrap()
        .spendable;

    let utxos: Vec<_> = spendable.utxos().map(|utxo| utxo.utxo_hash).collect();
    assert_eq!(utxos, vec![merged.hash]);
    // Every spendable UTXO carries the output tree the indexer's pages name.
    assert!(spendable
        .utxos()
        .all(|utxo| utxo.latest_tree_id == Some(TREE)));
    assert_eq!(
        spendable
            .balances
            .get_balance(Mint::SOL.asset)
            .unwrap()
            .amount,
        42
    );
}

const MINT: Address = Address::new_from_array([7; 32]);
const OTHER_PROGRAM: Address = Address::new_from_array([9; 32]);

fn registration(mint: Mint) -> (Address, Account) {
    (
        pda::spl_asset_registry(&mint.asset),
        Account {
            lamports: 1,
            data: SplAssetRegistry::account_bytes(mint.asset, mint.asset_id).to_vec(),
            owner: PROGRAM_ID_PUBKEY,
            executable: false,
            rent_epoch: 0,
        },
    )
}

fn confidential(owner: &ShieldedKeypair, mint: Mint, nonce: u8) -> (ShieldedTransaction, Note) {
    let mut utxo = sol(owner, 19, nonce);
    utxo.asset = mint;
    let received = note(owner, utxo, [0; 32]);
    let tx = ViewingKey::from_bytes(&[nonce; 32]);
    let salt = [nonce; 16];
    let assets = AssetRegistry::default();
    let message = Confidential::encode(
        std::slice::from_ref(&received.utxo),
        &OwnerCx {
            owner: owner.signing_pubkey(),
            assets: &assets,
            ring_program_id: None,
            first_nullifier: None,
        },
        [0; 32],
        &ConfidentialEncode {
            tx: tx.clone(),
            recipient_pubkey: owner.viewing_pubkey(),
            salt,
            slot_index: 0,
        },
    )
    .unwrap();
    (
        ShieldedTransaction {
            slot: u64::from(nonce),
            tx_signature: Signature::from([nonce; 64]),
            event_index: Some(0),
            tx_viewing_pk: Some(tx.pubkey()),
            salt: Some(salt),
            output_slots: vec![output_slot(
                owner.signing_pubkey().confidential_view_tag().unwrap(),
                received.hash,
                u64::from(nonce),
                message.data,
            )],
            messages: Vec::new(),
            nullifiers: Vec::new(),
            proofless: false,
            ring_config: None,
            ring_program_id: None,
        },
        received,
    )
}

/// A scan of `owner` at `slot`, told the chain has finalized `finalized`.
fn scan_at<'a>(
    owner: &'a ShieldedKeypair,
    assets: &'a AssetRegistry,
    slot: u64,
    finalized: u64,
) -> UtxoScan<'a, ShieldedKeypair> {
    UtxoScan::new(owner, assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(slot))
        .with_finalized_slot(finalized)
}

#[test]
fn a_scan_keeps_a_checkpoint_only_when_told_what_is_complete_and_final() {
    let owner = keypair(7);
    let (first_deposit, _) = deposit(&owner, 30, 1);
    let (later_deposit, _) = deposit(&owner, 12, 9);
    let indexer = Indexer {
        deposits: vec![first_deposit, later_deposit],
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();

    // Not told the finalized slot, or the slot its reads are required at,
    // a scan knows nothing it read to be both.
    assert_eq!(
        UtxoScan::new(&owner, &assets)
            .fetch(&indexer)
            .unwrap()
            .checkpoint,
        None
    );
    assert_eq!(
        UtxoScan::new(&owner, &assets)
            .with_finalized_slot(5)
            .fetch(&indexer)
            .unwrap()
            .checkpoint,
        None
    );
    assert_eq!(
        UtxoScan::new(&owner, &assets)
            .with_indexer_config(IndexerRpcConfig::at_slot(20))
            .fetch(&indexer)
            .unwrap()
            .checkpoint,
        None
    );

    // Told both, it keeps what is at or below the lower of the two: the
    // deposit above the finalized slot is read, and not kept.
    let scan = scan_at(&owner, &assets, 20, 5).fetch(&indexer).unwrap();
    assert_eq!(scan.history.transactions.len(), 2);
    let kept = scan.checkpoint.unwrap();
    assert_eq!(kept.through, 5);
    let slots: Vec<_> = kept.transactions.iter().map(|tx| tx.slot).collect();
    assert_eq!(slots, [1]);
    // An indexer required at less than the chain has finalized bounds it.
    let behind = scan_at(&owner, &assets, 3, 5).fetch(&indexer).unwrap();
    assert_eq!(behind.checkpoint.unwrap().through, 3);
}

#[test]
fn a_resumed_scan_asks_only_above_its_checkpoint_and_reads_the_same() {
    let owner = keypair(7);
    let (first_deposit, first) = deposit(&owner, 30, 1);
    let (second_deposit, second) = deposit(&owner, 12, 2);
    let indexer = Indexer {
        deposits: vec![first_deposit, second_deposit],
        spends: vec![spend(&owner, &first, 3)],
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();

    let whole = scan_at(&owner, &assets, 20, 10).fetch(&indexer).unwrap();
    assert!(indexer.floors.take().iter().all(Option::is_none));
    let kept = whole.checkpoint.clone().unwrap();
    assert_eq!((kept.through, kept.transactions.len()), (10, 3));

    // Every request of the resumed scan is for what is above the
    // checkpoint, where the indexer has nothing: what it reads is what the
    // checkpoint holds, and it is the same wallet.
    let resumed = scan_at(&owner, &assets, 30, 25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    let floors = indexer.floors.take();
    assert!(floors.len() >= 3, "{floors:?}");
    assert!(floors.iter().all(|floor| *floor == Some(10)), "{floors:?}");
    let unspent = |scan: &spr_client::UtxoScanResult| {
        let utxos = scan.spendable.utxos();
        utxos.map(|utxo| utxo.utxo_hash).collect::<Vec<_>>()
    };
    assert_eq!(unspent(&resumed), [second.hash]);
    assert_eq!(unspent(&resumed), unspent(&whole));
    assert_eq!(resumed.history.utxos, whole.history.utxos);
    assert_eq!(resumed.history.transactions, whole.history.transactions);
    // The checkpoint moves on with the finalized slot, and holds the same.
    let moved = resumed.checkpoint.unwrap();
    assert_eq!(moved.through, 25);
    assert_eq!(moved.transactions, kept.transactions);

    // A finalized slot behind the checkpoint does not move it back.
    let behind = scan_at(&owner, &assets, 30, 4)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(behind.checkpoint.unwrap().through, 10);
}

#[test]
fn a_utxo_kept_in_a_checkpoint_and_spent_above_it_is_spent_after_a_resumed_scan() {
    let owner = keypair(7);
    let (first_deposit, first) = deposit(&owner, 30, 1);
    let mut indexer = Indexer {
        deposits: vec![first_deposit],
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let whole = scan_at(&owner, &assets, 20, 10).fetch(&indexer).unwrap();
    assert_eq!(whole.spendable.utxos().count(), 1);
    let kept = whole.checkpoint.unwrap();

    // Another client spends it, above what the checkpoint is complete
    // through, in a transaction that carries none of the wallet's tags: only
    // the nullifier of the kept UTXO finds it.
    indexer.spends.push(spend(&owner, &first, 15));
    let resumed = scan_at(&owner, &assets, 30, 25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(resumed.spendable.utxos().count(), 0);
    assert!(indexer
        .queried_nullifiers
        .borrow()
        .contains(&first.nullifier));
    // The spent UTXO and the transaction that spent it are in the history,
    // and both in the checkpoint the scan returns.
    assert_eq!(resumed.history.utxos.len(), 1);
    let kept = resumed.checkpoint.unwrap();
    let slots: Vec<_> = kept.transactions.iter().map(|tx| tx.slot).collect();
    assert_eq!(slots, [1, 15]);

    // From there the UTXO is spent with nothing asked of its nullifier: a
    // spent UTXO is not looked for again.
    indexer.queried_nullifiers.take();
    let again = scan_at(&owner, &assets, 40, 35)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(again.spendable.utxos().count(), 0);
    assert!(indexer.queried_nullifiers.borrow().is_empty());
}

#[test]
fn a_utxo_a_checkpoint_could_not_read_is_followed_from_the_beginning() {
    let owner = keypair(7);
    let token = Mint::new(OTHER_PROGRAM, 3);
    let (sol_deposit, sol) = deposit(&owner, 7, 1);
    let (token_deposit, held) = asset_deposit(&owner, token, 41, 2);
    // Another client of the wallet spent the token, below what the first
    // scan will keep as final.
    let indexer = Indexer {
        deposits: vec![sol_deposit, token_deposit],
        spends: vec![spend(&owner, &held, 3)],
        ..Indexer::default()
    };

    // A scan whose registry does not name the token keeps its deposit, and
    // reads nothing in it: nothing is asked of a nullifier it cannot know.
    let sol_only = AssetRegistry::default();
    let first = scan_at(&owner, &sol_only, 20, 10).fetch(&indexer).unwrap();
    assert_eq!(first.history.unknown_mints, BTreeSet::from([token.asset]));
    let kept = first.checkpoint.unwrap();
    assert_eq!(kept.transactions.len(), 2);
    assert_eq!(kept.utxos, BTreeSet::from([sol.hash]));
    assert!(!indexer
        .queried_nullifiers
        .borrow()
        .contains(&held.nullifier));

    // The registry learns the token. The resumed scan reads its UTXO from
    // the transaction the checkpoint kept, and its spend is below the
    // checkpoint: asked for above it alone, the UTXO would read as unspent.
    let with_token = AssetRegistry::new([(token.asset_id, token.asset)]).unwrap();
    indexer.floors.take();
    let resumed = scan_at(&owner, &with_token, 30, 25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    let unspent: Vec<_> = resumed
        .spendable
        .utxos()
        .map(|utxo| utxo.utxo_hash)
        .collect();
    assert_eq!(unspent, [sol.hash]);
    assert!(resumed.history.unknown_mints.is_empty());
    // One request went without the checkpoint's floor: the one for the
    // nullifier nothing had been asked of.
    let floors = indexer.floors.take();
    assert_eq!(
        floors.iter().filter(|floor| floor.is_none()).count(),
        1,
        "{floors:?}"
    );
    // The checkpoint it returns names the UTXO and holds its spend, so the
    // next scan asks for nothing below it.
    let kept = resumed.checkpoint.unwrap();
    assert_eq!(kept.utxos, BTreeSet::from([sol.hash, held.hash]));
    assert_eq!(kept.transactions.len(), 3);
    scan_at(&owner, &with_token, 40, 35)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    let floors = indexer.floors.take();
    assert!(floors.iter().all(|floor| *floor == Some(25)), "{floors:?}");
}

#[test]
fn a_transaction_above_the_finalized_slot_is_read_again_and_gone_with_its_block() {
    let owner = keypair(7);
    let (first_deposit, _) = deposit(&owner, 30, 1);
    let (recent_deposit, _) = deposit(&owner, 12, 18);
    let mut indexer = Indexer {
        deposits: vec![first_deposit, recent_deposit],
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let whole = scan_at(&owner, &assets, 20, 10).fetch(&indexer).unwrap();
    assert_eq!(whole.spendable.utxos().count(), 2);
    let kept = whole.checkpoint.unwrap();
    assert_eq!(kept.transactions.len(), 1);

    // The block of the recent deposit was confirmed and is dropped: the
    // indexer no longer lists it, and nothing kept says otherwise.
    indexer.deposits.pop();
    let resumed = scan_at(&owner, &assets, 30, 25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(resumed.spendable.utxos().count(), 1);
    assert_eq!(resumed.history.transactions.len(), 1);
}

#[test]
fn a_transaction_a_listing_left_unresolved_is_not_listed_for_again() {
    let owner = keypair(7);
    // An output that names an asset id the pool has not registered: a sender
    // writes the id, and nothing on chain checks it. Its commitment is not of
    // any UTXO.
    let (mut bogus, _) = confidential(&owner, Mint::new(MINT, 9), 2);
    bogus.output_slots[0].output_context.hash = [0; 32];
    let (sol_deposit, sol) = deposit(&owner, 7, 3);
    let mut indexer = Indexer {
        tagged: vec![bogus],
        deposits: vec![sol_deposit],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let discovering = |kept: Option<&ScanCheckpoint>, slot: u64, indexer: &Indexer| {
        let scan = scan_at(&owner, &assets, slot, slot - 1).with_asset_discovery();
        let scan = match kept {
            Some(kept) => scan.resuming(kept),
            None => scan,
        };
        scan.fetch(indexer).unwrap()
    };

    // The first scan lists the pool's registrations for it, and keeps that
    // they did not resolve it.
    let first = discovering(None, 20, &indexer);
    assert_eq!(*indexer.registry_reads.borrow(), 1);
    assert_eq!(first.history.unknown_asset_ids, BTreeSet::from([9]));
    let kept = first.checkpoint.unwrap();
    assert_eq!(kept.unresolved_asset_ids, BTreeSet::from([9]));

    // A scan resumed from there lists nothing for the transaction it kept,
    // however many times it runs, and reads the rest of the wallet as before.
    let second = discovering(Some(&kept), 30, &indexer);
    let kept = second.checkpoint.unwrap();
    let third = discovering(Some(&kept), 31, &indexer);
    assert_eq!(*indexer.registry_reads.borrow(), 1);
    assert_eq!(third.history.unknown_asset_ids, BTreeSet::from([9]));
    let unspent: Vec<_> = third.spendable.utxos().map(|utxo| utxo.utxo_hash).collect();
    assert_eq!(unspent, [sol.hash]);

    // The pool then registers a mint under that very id, and the wallet is
    // paid in it. The id was kept as unresolved, and the new transaction is
    // listed for all the same: remembered by id, the payment would stay
    // hidden for as long as the checkpoint lives.
    let registered = Mint::new(OTHER_PROGRAM, 9);
    let (payment, paid) = confidential(&owner, registered, 35);
    indexer.tagged.push(payment);
    indexer.registrations = vec![registration(registered)];
    let fourth = discovering(Some(&kept), 40, &indexer);
    assert_eq!(*indexer.registry_reads.borrow(), 2);
    assert!(fourth
        .spendable
        .utxos()
        .any(|utxo| utxo.utxo_hash == paid.hash));
    // That listing decided the old output again too: its id now names a
    // mint, its commitment is still of no UTXO, and nothing is left unknown.
    assert!(fourth.history.unknown_asset_ids.is_empty());
    assert_eq!(fourth.history.utxos.len(), 2);

    // A scan from no checkpoint has nothing settled, and lists them.
    discovering(None, 50, &indexer);
    assert_eq!(*indexer.registry_reads.borrow(), 3);
}

#[test]
fn a_history_lookup_is_not_answered_by_an_indexer_behind_the_checkpoint() {
    let owner = keypair(7);
    let token = Mint::new(OTHER_PROGRAM, 3);
    let (token_deposit, held) = asset_deposit(&owner, token, 41, 2);
    let mut indexer = Indexer {
        deposits: vec![token_deposit],
        spends: vec![spend(&owner, &held, 8)],
        ..Indexer::default()
    };
    // A scan whose registry does not name the token keeps its deposit unread.
    let sol_only = AssetRegistry::default();
    let kept = scan_at(&owner, &sol_only, 20, 10)
        .fetch(&indexer)
        .unwrap()
        .checkpoint
        .unwrap();
    assert_eq!(kept.through, 10);
    assert!(kept.utxos.is_empty());

    // The registry learns the token, and the scan resumes requiring only
    // slot 5 of an indexer that has persisted only that far: it has not seen
    // the spend at slot 8. The lookup of the UTXO's spends covers what the
    // checkpoint calls complete, so it requires the checkpoint's slot, and an
    // indexer behind it does not answer. Were it believed, the checkpoint
    // would name the UTXO as accounted for, and every later scan would look
    // for its spend above slot 10 alone and read it as unspent.
    let with_token = AssetRegistry::new([(token.asset_id, token.asset)]).unwrap();
    indexer.persisted = Some(5);
    indexer.required_slots.take();
    let lagging = scan_at(&owner, &with_token, 5, 25)
        .resuming(&kept)
        .fetch(&indexer);
    assert!(
        matches!(
            lagging,
            Err(ClientError::IndexerNotCaughtUp {
                required: 10,
                indexed: 5,
                ..
            })
        ),
        "{:?}",
        lagging.map(|scan| scan.checkpoint)
    );
    // Only that lookup asked for more than the scan did.
    let required = indexer.required_slots.take();
    assert_eq!(required.last(), Some(&Some(10)));
    assert!(required[..required.len() - 1]
        .iter()
        .all(|slot| *slot == Some(5)));

    // Caught up, the same scan reads the UTXO as spent.
    indexer.persisted = None;
    let caught_up = scan_at(&owner, &with_token, 30, 25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(caught_up.spendable.utxos().count(), 0);
    assert_eq!(
        caught_up.checkpoint.unwrap().utxos,
        BTreeSet::from([held.hash])
    );
}

#[test]
fn a_scan_without_discovery_does_not_carry_what_a_listing_decided() {
    let owner = keypair(7);
    let (mut bogus, _) = confidential(&owner, Mint::new(MINT, 9), 2);
    bogus.output_slots[0].output_context.hash = [0; 32];
    let mut indexer = Indexer {
        tagged: vec![bogus],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    // Discovery leaves the bogus id unresolved, and keeps that.
    let kept = scan_at(&owner, &assets, 20, 19)
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap()
        .checkpoint
        .unwrap();
    assert_eq!(kept.unresolved_asset_ids, BTreeSet::from([9]));

    // The pool registers a mint under that id and the wallet is paid in it.
    // A scan without discovery keeps the payment, unread.
    let registered = Mint::new(OTHER_PROGRAM, 9);
    let (payment, paid) = confidential(&owner, registered, 35);
    indexer.tagged.push(payment);
    indexer.registrations = vec![registration(registered)];
    let kept = scan_at(&owner, &assets, 60, 50)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap()
        .checkpoint
        .unwrap();
    assert_eq!(kept.transactions.len(), 2);

    // Discovery again, with nothing new to fetch: the payment must be read.
    let resumed = scan_at(&owner, &assets, 70, 60)
        .with_asset_discovery()
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert!(
        resumed
            .spendable
            .utxos()
            .any(|utxo| utxo.utxo_hash == paid.hash),
        "a payment stays hidden"
    );
}

#[test]
fn discovery_reuses_pages_and_follows_newly_resolved_nullifiers() {
    let owner = keypair(7);
    let first_mint = Mint::new(MINT, 2);
    let second_mint = Mint::new(OTHER_PROGRAM, 3);
    let (deposit, first) = asset_deposit(&owner, first_mint, 30, 1);
    let (mut transfer, second) = confidential(&owner, second_mint, 2);
    // Reached by the first note's nullifier rather than an owner tag. Its
    // asset was not present in the first batch, but one registry read covers
    // every subsequent round as well.
    transfer.output_slots[0].view_tag = [99; 32];
    transfer.nullifiers = vec![first.nullifier];
    let indexer = Indexer {
        deposits: vec![deposit],
        spends: vec![transfer, spend(&owner, &second, 3)],
        registrations: vec![registration(first_mint), registration(second_mint)],
        page_size: 100,
        ..Indexer::default()
    };
    let original = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &original)
        .with_indexer_config(IndexerRpcConfig::at_slot(42))
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert!(
        scan.spendable.utxos().next().is_none(),
        "both discovered notes were already spent"
    );
    assert_eq!(scan.history.utxos.len(), 2);
    assert_eq!(scan.history.transactions.len(), 3);
    assert!(scan.history.unknown_asset_ids.is_empty());
    assert!(scan.history.unknown_mints.is_empty());
    assert_eq!(scan.asset_registry.asset_id(&MINT).unwrap(), 2);
    assert_eq!(scan.asset_registry.asset_id(&OTHER_PROGRAM).unwrap(), 3);
    assert!(
        original.asset_id(&MINT).is_err(),
        "the caller owns its registry"
    );
    assert_eq!(*indexer.registry_reads.borrow(), 1);
    assert_eq!(*indexer.registry_required_slots.borrow(), vec![Some(42)]);
    assert_eq!(indexer.reads_of("get_shielded_transactions_by_tags"), 1);
    assert_eq!(indexer.reads_of("get_encrypted_utxos_by_tags"), 1);
    assert_eq!(
        *indexer.queried_nullifiers.borrow(),
        vec![first.nullifier, second.nullifier]
    );
    assert!(indexer
        .required_slots
        .borrow()
        .iter()
        .all(|slot| *slot == Some(42)));
    UtxoScan::new(&owner, &scan.asset_registry)
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert_eq!(
        *indexer.registry_reads.borrow(),
        1,
        "the returned registry avoids another lookup"
    );
}

#[test]
fn discovery_requires_the_scan_slot_and_all_fetched_transaction_slots() {
    for (required_slot, newest_slot, expected) in
        [(None, 90, 90), (Some(120), 90, 120), (Some(42), 90, 90)]
    {
        let owner = keypair(7);
        let mint = Mint::new(MINT, 2);
        let (unknown, _) = asset_deposit(&owner, mint, 30, 1);
        let (mut known, _) = deposit(&owner, 7, 2);
        known.slot = newest_slot;
        let indexer = Indexer {
            deposits: vec![unknown, known],
            registrations: vec![registration(mint)],
            page_size: 100,
            ..Indexer::default()
        };
        let assets = AssetRegistry::default();
        let scan = UtxoScan::new(&owner, &assets).with_asset_discovery();
        let scan = match required_slot {
            Some(slot) => scan.with_indexer_config(IndexerRpcConfig::at_slot(slot)),
            None => scan,
        }
        .fetch(&indexer)
        .unwrap();
        assert_eq!(
            *indexer.registry_required_slots.borrow(),
            vec![Some(expected)]
        );
        assert_eq!(
            scan.spendable.balances.get_balance(MINT).unwrap().amount,
            30
        );
        assert_eq!(
            scan.spendable
                .balances
                .get_balance(SOL_MINT)
                .unwrap()
                .amount,
            7
        );
    }
}

#[test]
fn discovery_in_a_nullifier_round_requires_that_transactions_slot() {
    let owner = keypair(7);
    let (initial, first) = deposit(&owner, 30, 1);
    let mint = Mint::new(MINT, 2);
    let (mut transfer, _) = confidential(&owner, mint, 2);
    transfer.slot = 97;
    transfer.output_slots[0].view_tag = [99; 32];
    transfer.nullifiers = vec![first.nullifier];
    let indexer = Indexer {
        deposits: vec![initial],
        spends: vec![transfer],
        registrations: vec![registration(mint)],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(42))
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert_eq!(*indexer.registry_required_slots.borrow(), vec![Some(97)]);
    assert_eq!(
        scan.spendable.balances.get_balance(MINT).unwrap().amount,
        19
    );
    assert!(scan.history.unknown_asset_ids.is_empty());
    assert_eq!(indexer.reads_of("get_shielded_transactions_by_tags"), 1);
    assert_eq!(indexer.reads_of("get_encrypted_utxos_by_tags"), 1);
}

#[test]
fn a_lagging_registry_node_cannot_return_a_successful_partial_scan() {
    let owner = keypair(7);
    let (mut deposit, _) = asset_deposit(&owner, Mint::new(MINT, 2), 30, 1);
    deposit.slot = 90;
    let indexer = Indexer {
        deposits: vec![deposit],
        registry_slot: Some(89),
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    assert!(matches!(
        UtxoScan::new(&owner, &assets).with_asset_discovery().fetch(&indexer),
        Err(ClientError::Rpc(message)) if message == "minimum context slot has not been reached"
    ));
    assert_eq!(*indexer.registry_required_slots.borrow(), vec![Some(90)]);
    assert_eq!(assets, AssetRegistry::default());
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]
    #[test]
    fn unchecked_outputs_do_not_hide_valid_notes(
        id in proptest::prop_oneof![proptest::strategy::Just(0u64), 2u64..=u64::MAX],
        payload in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
        reverse in proptest::bool::ANY,
    ) {
        let owner = keypair(7);
        let (unknown, _) = confidential(&owner, Mint::new(MINT, id), 2);
        let (mut malformed, _) = confidential(&owner, Mint::SOL, 3);
        malformed.output_slots[0].payload = payload;
        let (valid, _) = confidential(&owner, Mint::SOL, 4);
        let (mut invalid_field, _) = confidential(&owner, Mint::SOL, 5);
        invalid_field.output_slots[0].output_context.hash = [255; 32];
        let mut tagged = vec![unknown, malformed, valid, invalid_field];
        if reverse { tagged.reverse(); }
        let indexer = Indexer { tagged, ..Indexer::default() };
        let scan = UtxoScan::new(&owner, &AssetRegistry::default())
            .with_asset_discovery().fetch(&indexer).unwrap();
        let expected = BTreeSet::from_iter((id != 0).then_some(id));
        proptest::prop_assert_eq!(scan.history.unknown_asset_ids, expected);
        proptest::prop_assert_eq!(scan.spendable.utxos().count(), 1);
        proptest::prop_assert_eq!(scan.spendable.balances.get_balance(SOL_MINT).unwrap().amount, 19);
    }
}

#[test]
fn discovery_reports_unresolved_assets_without_hiding_known_balances_or_spends() {
    let owner = keypair(7);
    let mint = Mint::new(MINT, 2);
    let (unknown_deposit, _) = asset_deposit(&owner, mint, 30, 1);
    let (mut transfer, _) = confidential(&owner, mint, 2);
    // An unresolved id is sender-provided and cannot yet be checked against
    // the commitment. Even a bogus output must not prevent scanning real funds.
    transfer.output_slots[0].output_context.hash = [0; 32];
    let known_mint = Mint::new(OTHER_PROGRAM, 3);
    let (known_deposit, known) = asset_deposit(&owner, known_mint, 41, 3);
    let (sol_deposit, sol) = deposit(&owner, 7, 4);
    let indexer = Indexer {
        deposits: vec![unknown_deposit, known_deposit, sol_deposit],
        tagged: vec![transfer],
        spends: vec![spend(&owner, &known, 5)],
        registrations: vec![registration(known_mint)],
        page_size: 100,
        ..Indexer::default()
    };
    let original = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &original)
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert_eq!(scan.history.unknown_asset_ids, BTreeSet::from([2]));
    assert_eq!(scan.history.unknown_mints, BTreeSet::from([MINT]));
    assert_eq!(scan.spendable.unknown_asset_ids, BTreeSet::from([2]));
    assert_eq!(scan.spendable.unknown_mints, BTreeSet::from([MINT]));
    assert_eq!(
        scan.spendable
            .balances
            .get_balance(SOL_MINT)
            .unwrap()
            .amount,
        7
    );
    assert_eq!(
        scan.spendable
            .utxos()
            .map(|utxo| utxo.utxo_hash)
            .collect::<Vec<_>>(),
        vec![sol.hash]
    );
    assert_eq!(scan.history.utxos.len(), 2);
    assert_eq!(scan.history.transactions.len(), 5);
    assert_eq!(scan.asset_registry.asset_id(&OTHER_PROGRAM).unwrap(), 3);
    assert_eq!(*indexer.registry_reads.borrow(), 1);
    assert_eq!(indexer.reads_of("get_shielded_transactions_by_tags"), 1);
    assert_eq!(indexer.reads_of("get_encrypted_utxos_by_tags"), 1);
    assert!(original.asset_id(&MINT).is_err());
    assert!(original.asset_id(&OTHER_PROGRAM).is_err());
}

#[test]
fn a_registry_failure_is_not_a_successful_partial_scan() {
    let owner = keypair(7);
    let (deposit, _) = asset_deposit(&owner, Mint::new(MINT, 2), 30, 1);
    let indexer = Indexer {
        deposits: vec![deposit],
        registry_fails: true,
        page_size: 100,
        ..Indexer::default()
    };
    let original = AssetRegistry::default();
    assert!(
        matches!(UtxoScan::new(&owner, &original).with_asset_discovery().fetch(&indexer), Err(ClientError::Rpc(message)) if message == "registry unavailable")
    );
}

#[test]
fn an_unknown_asset_in_a_later_round_does_not_stop_following_known_nullifiers() {
    let owner = keypair(7);
    let first_mint = Mint::new(MINT, 2);
    let (first_deposit, first) = asset_deposit(&owner, first_mint, 30, 1);
    let (mut transfer, _) = confidential(&owner, Mint::new(OTHER_PROGRAM, 3), 2);
    transfer.output_slots[0].view_tag = [99; 32];
    transfer.nullifiers = vec![first.nullifier];
    let (sol_deposit, sol) = deposit(&owner, 7, 3);
    let (merged_tx, merged) = merge(&owner, &[&sol], sol.nullifier, 4);
    let indexer = Indexer {
        deposits: vec![first_deposit, sol_deposit],
        spends: vec![transfer, merged_tx, spend(&owner, &merged, 5)],
        registrations: vec![registration(first_mint)],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &assets)
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert_eq!(scan.history.unknown_asset_ids, BTreeSet::from([3]));
    assert!(scan.history.unknown_mints.is_empty());
    assert_eq!(scan.spendable.unknown_asset_ids, BTreeSet::from([3]));
    assert!(scan.spendable.unknown_mints.is_empty());
    assert!(scan.spendable.utxos().next().is_none());
    assert_eq!(scan.history.utxos.len(), 3);
    assert_eq!(scan.history.transactions.len(), 5);
    let queried = indexer.queried_nullifiers.borrow();
    assert_eq!(queried.len(), 3);
    assert_eq!(
        queried.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([first.nullifier, sol.nullifier, merged.nullifier])
    );
    assert_eq!(*indexer.registry_reads.borrow(), 1);
    assert_eq!(indexer.reads_of("get_shielded_transactions_by_tags"), 1);
    assert_eq!(indexer.reads_of("get_encrypted_utxos_by_tags"), 1);
}

#[test]
fn discovery_refreshes_through_a_later_round_slot_after_an_earlier_unknown_id() {
    let owner = keypair(7);
    let (mut bogus, _) = confidential(&owner, Mint::new(MINT, 999), 1);
    bogus.slot = 10;
    let (mut sol_deposit, sol) = deposit(&owner, 7, 2);
    sol_deposit.slot = 10;
    let later_mint = Mint::new(OTHER_PROGRAM, 3);
    let (mut later_spend, received) = confidential(&owner, later_mint, 3);
    later_spend.slot = 20;
    later_spend.output_slots[0].view_tag = [99; 32];
    later_spend.nullifiers = vec![sol.nullifier];
    let indexer = Indexer {
        deposits: vec![sol_deposit],
        tagged: vec![bogus],
        spends: vec![later_spend],
        registrations_at_slot: vec![(15, registration(later_mint))],
        page_size: 100,
        ..Indexer::default()
    };
    let scan = UtxoScan::new(&owner, &AssetRegistry::default())
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert_eq!(scan.asset_registry.asset_id(&OTHER_PROGRAM).unwrap(), 3);
    assert_eq!(
        scan.spendable
            .utxos()
            .map(|utxo| utxo.utxo_hash)
            .collect::<Vec<_>>(),
        vec![received.hash]
    );
    assert_eq!(
        *indexer.registry_required_slots.borrow(),
        vec![Some(10), Some(20)]
    );
}

#[test]
fn discovery_does_not_overwrite_a_conflicting_cached_mapping() {
    let owner = keypair(7);
    let (deposit, _) = asset_deposit(&owner, Mint::new(OTHER_PROGRAM, 3), 30, 1);
    let indexer = Indexer {
        deposits: vec![deposit],
        registrations: vec![registration(Mint::new(MINT, 2))],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::new([(4, MINT)]).unwrap();
    assert!(matches!(
        UtxoScan::new(&owner, &assets).with_asset_discovery().fetch(&indexer),
        Err(ClientError::InvalidSplAssetRegistry { mint }) if mint == MINT
    ));
    assert_eq!(assets.asset_id(&MINT).unwrap(), 4);
}

#[test]
fn explicit_assets_stay_an_allowlist_and_known_assets_need_no_lookup() {
    let owner = keypair(7);
    let (deposit, _) = asset_deposit(&owner, Mint::new(MINT, 2), 30, 1);
    let indexer = Indexer {
        deposits: vec![deposit],
        page_size: 100,
        ..Indexer::default()
    };
    let original = AssetRegistry::default();
    let scan = UtxoScan::new(&owner, &original).fetch(&indexer).unwrap();
    assert_eq!(scan.history.unknown_mints, BTreeSet::from([MINT]));
    assert!(scan.spendable.utxos().next().is_none());
    assert_eq!(*indexer.registry_reads.borrow(), 0);
    let known = AssetRegistry::new([(2, MINT)]).unwrap();
    let scan = UtxoScan::new(&owner, &known)
        .with_asset_discovery()
        .fetch(&indexer)
        .unwrap();
    assert_eq!(
        scan.spendable.balances.get_balance(MINT).unwrap().amount,
        30
    );
    assert_eq!(*indexer.registry_reads.borrow(), 0);
}

#[test]
fn invalid_or_conflicting_registry_listings_fail() {
    let mint = Mint::new(MINT, 2);
    let valid = registration(mint);
    let mut wrong_owner = valid.clone();
    wrong_owner.1.owner = OTHER_PROGRAM;
    let mut wrong_pda = valid.clone();
    wrong_pda.0 = OTHER_PROGRAM;
    let mut truncated = valid.clone();
    truncated.1.data.pop();
    let mut wrong_discriminator = valid.clone();
    wrong_discriminator.1.data[0] ^= 1;
    let mut invalid_data = valid.clone();
    invalid_data.1.data[8] ^= 1;
    for registrations in [
        vec![wrong_owner],
        vec![wrong_pda],
        vec![truncated],
        vec![wrong_discriminator],
        vec![invalid_data],
        vec![registration(Mint::new(MINT, SOL_ASSET_ID))],
        vec![valid.clone(), registration(Mint::new(OTHER_PROGRAM, 2))],
        vec![valid.clone(), registration(Mint::new(MINT, 3))],
    ] {
        let indexer = Indexer {
            registrations,
            ..Indexer::default()
        };
        assert!(matches!(
            fetch_spl_asset_registrations(&indexer, None),
            Err(ClientError::InvalidSplAssetRegistration { .. })
        ));
    }
    let indexer = Indexer {
        registrations: vec![valid],
        ..Indexer::default()
    };
    assert_eq!(
        fetch_spl_asset_registrations(&indexer, Some(42)).unwrap(),
        vec![mint]
    );
    assert_eq!(*indexer.registry_required_slots.borrow(), vec![Some(42)]);
}

#[test]
fn filtered_registry_reads_cannot_fall_back_to_an_unfiltered_listing() {
    struct Unfiltered;
    impl Rpc for Unfiltered {
        fn get_program_accounts(&self, _: Address) -> Result<Vec<(Address, Account)>, ClientError> {
            panic!("asset discovery must send a filtered query")
        }
    }
    assert!(matches!(
        fetch_spl_asset_registrations(&Unfiltered, Some(42)),
        Err(ClientError::UnsupportedRpcMethod(
            "get_program_accounts_filtered"
        ))
    ));
}

/// Accounts by address; `get_account` is the only request it answers.
#[derive(Default)]
struct Accounts(HashMap<Address, Account>);

impl Accounts {
    fn with(mut self, address: Address, owner: Address, data: Vec<u8>) -> Self {
        self.0.insert(
            address,
            Account {
                lamports: 1,
                data,
                owner,
                executable: false,
                rent_epoch: 0,
            },
        );
        self
    }

    fn registry(self, owner: Address, mint: Address, asset_id: u64) -> Self {
        self.with(
            pda::spl_asset_registry(&MINT),
            owner,
            SplAssetRegistry::account_bytes(mint, asset_id).to_vec(),
        )
    }
}

impl Rpc for Accounts {
    fn get_account(&self, address: Address) -> Result<Option<Account>, ClientError> {
        Ok(self.0.get(&address).cloned())
    }
}

/// An `Rpc` that fails every request, so a lookup that succeeds with it made
/// none.
struct Offline;

impl Rpc for Offline {}

#[test]
fn sol_has_the_reserved_asset_id_without_a_request() {
    assert_eq!(fetch_asset_id(&Offline, SOL_MINT).unwrap(), SOL_ASSET_ID);
}

#[test]
fn asset_id_is_read_from_the_pool_registry_account_of_the_mint() {
    let rpc = Accounts::default().registry(PROGRAM_ID_PUBKEY, MINT, 5);
    assert_eq!(fetch_asset_id(&rpc, MINT).unwrap(), 5);
}

#[test]
fn a_mint_without_a_pool_owned_registry_account_is_not_registered() {
    let not_registered = |rpc: &Accounts| {
        matches!(
            fetch_asset_id(rpc, MINT),
            Err(ClientError::SplAssetNotRegistered { mint }) if mint == MINT
        )
    };
    assert!(not_registered(&Accounts::default()));
    // Lamports sent to the registry address make a system-owned account.
    assert!(not_registered(&Accounts::default().with(
        pda::spl_asset_registry(&MINT),
        Address::default(),
        Vec::new(),
    )));
    assert!(not_registered(&Accounts::default().registry(
        OTHER_PROGRAM,
        MINT,
        5
    )));
}

#[test]
fn a_pool_registry_account_that_does_not_parse_or_names_another_mint_is_invalid() {
    let invalid = |rpc: &Accounts| {
        matches!(
            fetch_asset_id(rpc, MINT),
            Err(ClientError::InvalidSplAssetRegistry { mint }) if mint == MINT
        )
    };
    let mut truncated = SplAssetRegistry::account_bytes(MINT, 5).to_vec();
    truncated.pop();
    assert!(invalid(&Accounts::default().with(
        pda::spl_asset_registry(&MINT),
        PROGRAM_ID_PUBKEY,
        truncated,
    )));
    assert!(invalid(&Accounts::default().registry(
        PROGRAM_ID_PUBKEY,
        OTHER_PROGRAM,
        5
    )));
}

struct CountingKeys<K> {
    inner: K,
    decrypt_requests: RefCell<usize>,
    derive_requests: RefCell<usize>,
}

impl<K> CountingKeys<K> {
    fn new(inner: K) -> Self {
        Self {
            inner,
            decrypt_requests: RefCell::new(0),
            derive_requests: RefCell::new(0),
        }
    }

    fn take_counts(&self) -> (usize, usize) {
        (
            self.decrypt_requests.replace(0),
            self.derive_requests.replace(0),
        )
    }
}

impl<K: ShieldedKeys> ShieldedKeys for CountingKeys<K> {
    fn address(&self) -> Result<spr_keypair::shielded::ShieldedAddress, TransactionError> {
        self.inner.address()
    }

    fn viewing_public_keys(&self) -> Vec<spr_keypair::X25519Pubkey> {
        self.inner.viewing_public_keys()
    }

    fn decrypt(&self, requests: &[DecryptRequest<'_>]) -> Result<Vec<Vec<u8>>, TransactionError> {
        *self.decrypt_requests.borrow_mut() += requests.len();
        self.inner.decrypt(requests)
    }

    fn derive(&self, requests: &[DeriveRequest]) -> Result<Vec<[u8; 32]>, TransactionError> {
        *self.derive_requests.borrow_mut() += requests.len();
        self.inner.derive(requests)
    }

    fn transaction_keys(
        &self,
        requests: &[TransactionKeyRequest],
    ) -> Result<Vec<ViewingKey>, TransactionError> {
        self.inner.transaction_keys(requests)
    }
}

#[test]
fn a_checkpoint_is_invalidated_when_viewing_keys_or_wallet_change() {
    let retired_vk = ViewingKey::from_bytes(&[70; 32]);
    let active_vk = ViewingKey::from_bytes(&[71; 32]);
    let retired_owner = ShieldedKeypair::with_viewing_key(
        SigningKey::from_ed25519_bytes(&[7; 32]),
        retired_vk.clone(),
    )
    .unwrap();
    let active_owner = ShieldedKeypair::with_viewing_key(
        SigningKey::from_ed25519_bytes(&[7; 32]),
        active_vk.clone(),
    )
    .unwrap();
    let (retired_deposit, retired_dep_note) = deposit(&retired_owner, 50, 2);
    let (retired_transfer, retired_tx_note) = confidential(&retired_owner, Mint::SOL, 3);
    let indexer = Indexer {
        deposits: vec![retired_deposit],
        tagged: vec![retired_transfer],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();

    let active_only = LocalShieldedKeys::from_keypair(&active_owner).unwrap();
    let with_retired = LocalShieldedKeys::new(
        active_owner.shielded_address().unwrap(),
        vec![active_vk.clone(), retired_vk.clone()],
        active_owner.nullifier_key.clone(),
    )
    .unwrap();
    let reordered = LocalShieldedKeys::new(
        retired_owner.shielded_address().unwrap(),
        vec![retired_vk, active_vk],
        retired_owner.nullifier_key.clone(),
    )
    .unwrap();

    // Scan with active key alone sees neither UTXO encrypted to the retired key.
    let first = UtxoScan::new(&active_only, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(20))
        .with_finalized_slot(10)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(first.spendable.utxos().count(), 0);
    let kept = first.checkpoint.unwrap();
    assert_eq!(kept.through, 10);

    // Restoring the retired viewing key invalidates the checkpoint automatically
    // and falls back to a full scan, without clamping `through` to the discarded
    // checkpoint's slot.
    indexer.floors.take();
    let restored = UtxoScan::new(&with_retired, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(20))
        .with_finalized_slot(5)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    let floors = indexer.floors.take();
    assert!(floors.iter().all(Option::is_none), "{floors:?}");
    let found: BTreeSet<[u8; 32]> = restored.spendable.utxos().map(|u| u.utxo_hash).collect();
    assert_eq!(
        found,
        BTreeSet::from([retired_dep_note.hash, retired_tx_note.hash])
    );
    let restored_kept = restored.checkpoint.unwrap();
    assert_eq!(restored_kept.through, 5);

    // Subsequent resumed scans keep both UTXOs and ask only above slot 5.
    let again = UtxoScan::new(&with_retired, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(30))
        .with_finalized_slot(25)
        .resuming(&restored_kept)
        .fetch(&indexer)
        .unwrap();
    let floors = indexer.floors.take();
    assert!(floors.iter().all(|floor| *floor == Some(5)), "{floors:?}");
    assert_eq!(again.spendable.utxos().count(), 2);

    // Reordering the same viewing-key set keeps the checkpoint valid.
    let reordered_scan = UtxoScan::new(&reordered, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(30))
        .with_finalized_slot(25)
        .resuming(&restored_kept)
        .fetch(&indexer)
        .unwrap();
    let floors = indexer.floors.take();
    assert!(floors.iter().all(|floor| *floor == Some(5)), "{floors:?}");
    assert_eq!(reordered_scan.spendable.utxos().count(), 2);

    // A different wallet's keys invalidate the checkpoint and see no foreign UTXOs.
    let other_wallet = keypair(8);
    let foreign = UtxoScan::new(&other_wallet, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(30))
        .with_finalized_slot(25)
        .resuming(&restored_kept)
        .fetch(&indexer)
        .unwrap();
    let floors = indexer.floors.take();
    assert!(floors.iter().all(Option::is_none), "{floors:?}");
    assert_eq!(foreign.spendable.utxos().count(), 0);
}

#[test]
fn a_resumed_scan_skips_redecrypting_and_rederiving_finalized_history() {
    let owner = keypair(7);
    let counting = CountingKeys::new(keypair(7));
    let mut notes = Vec::new();
    let mut tagged = Vec::new();
    for nonce in 1..=100u8 {
        let (tx, received) = confidential(&owner, Mint::SOL, nonce);
        tagged.push(tx);
        notes.push(received);
    }
    let mut indexer = Indexer {
        tagged,
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();

    // Full scan decrypts all 100 transactions and derives their nullifiers.
    let full = UtxoScan::new(&counting, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(120))
        .with_finalized_slot(110)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(full.spendable.utxos().count(), 100);
    let (full_decrypts, full_derives) = counting.take_counts();
    assert_eq!(full_decrypts, 100);
    assert!(full_derives >= 100);
    let kept = full.checkpoint.unwrap();

    // Resumed scan with no new activity performs zero decryptions and zero nullifier derivations.
    let idle = UtxoScan::new(&counting, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(130))
        .with_finalized_slot(120)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(idle.spendable.utxos().count(), 100);
    assert_eq!(idle.history.utxos, full.history.utxos);
    assert_eq!(counting.take_counts(), (0, 0));
    let kept = idle.checkpoint.unwrap();

    // Adding one new confidential transaction decrypts only that transaction.
    let (extra_tx, _) = confidential(&owner, Mint::SOL, 125);
    indexer.tagged.push(extra_tx);
    let with_one_more = UtxoScan::new(&counting, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(140))
        .with_finalized_slot(135)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(with_one_more.spendable.utxos().count(), 101);
    let (delta_decrypts, delta_derives) = counting.take_counts();
    assert_eq!(delta_decrypts, 1);
    assert!(
        delta_derives <= 2,
        "unexpected derive count: {delta_derives}"
    );
    let kept = with_one_more.checkpoint.unwrap();

    // Spending one finalized UTXO in an untagged transaction marks it spent
    // without re-decrypting or re-deriving any finalized UTXO.
    indexer.spends.push(spend(&owner, &notes[0], 138));
    let after_spend = UtxoScan::new(&counting, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(150))
        .with_finalized_slot(145)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(after_spend.spendable.utxos().count(), 100);
    assert_eq!(after_spend.history.utxos.len(), 101);
    assert_eq!(counting.take_counts(), (0, 0));
}

#[test]
fn cached_decryptions_respect_narrowed_asset_allowlist_and_unfinalized_reorgs() {
    let owner = keypair(7);
    let token = Mint::new(OTHER_PROGRAM, 3);
    let (sol_deposit, sol_note) = deposit(&owner, 10, 1);
    let (token_deposit, _) = asset_deposit(&owner, token, 20, 2);
    let (mut bogus_unfinalized, _) = confidential(&owner, Mint::new(MINT, 99), 15);
    bogus_unfinalized.output_slots[0].output_context.hash = [0; 32];
    let mut indexer = Indexer {
        deposits: vec![sol_deposit, token_deposit],
        tagged: vec![bogus_unfinalized],
        page_size: 100,
        ..Indexer::default()
    };

    // Scan with [SOL, token] caches both, while ignoring unfinalized unknown asset 99
    // once its block drops.
    let with_token = AssetRegistry::new([(token.asset_id, token.asset)]).unwrap();
    let first = scan_at(&owner, &with_token, 20, 10)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(first.spendable.utxos().count(), 2);
    assert_eq!(first.history.unknown_asset_ids, BTreeSet::from([99]));
    let kept = first.checkpoint.unwrap();

    // Drop the unfinalized tx at slot 15: no phantom unknown asset remains.
    indexer.tagged.clear();
    let after_reorg = scan_at(&owner, &with_token, 30, 25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert!(after_reorg.history.unknown_asset_ids.is_empty());
    assert_eq!(after_reorg.spendable.utxos().count(), 2);
    let kept = after_reorg.checkpoint.unwrap();

    // Resuming with a narrower SOL-only allowlist does not leak the cached token UTXO.
    let sol_only = AssetRegistry::default();
    let narrowed = scan_at(&owner, &sol_only, 40, 35)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    let unspent: Vec<_> = narrowed.spendable.utxos().map(|u| u.utxo_hash).collect();
    assert_eq!(unspent, [sol_note.hash]);
    assert_eq!(
        narrowed.history.unknown_mints,
        BTreeSet::from([token.asset])
    );
}

#[test]
fn correcting_a_wrong_asset_mapping_recovers_a_finalized_payment() {
    let owner = keypair(7);
    let counting = CountingKeys::new(keypair(7));
    let token = Mint::new(OTHER_PROGRAM, 3);
    let (payment, expected) = confidential(&owner, token, 1);
    let indexer = Indexer {
        tagged: vec![payment],
        ..Indexer::default()
    };
    let stale = AssetRegistry::new([(3, MINT)]).unwrap();
    let corrected = AssetRegistry::new([(3, OTHER_PROGRAM)]).unwrap();

    // Under the stale mapping, commitment verification rejects the output:
    // neither a verified UTXO nor an unknown asset id is recorded.
    let first = UtxoScan::new(&counting, &stale)
        .with_indexer_config(IndexerRpcConfig::at_slot(20))
        .with_finalized_slot(10)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(first.spendable.utxos().count(), 0);
    assert!(first.history.unknown_asset_ids.is_empty());
    let kept = first.checkpoint.unwrap();

    // Correcting the registry invalidates the cached decryptions and recovers
    // the finalized payment, matching a fresh scan.
    let resumed = UtxoScan::new(&counting, &corrected)
        .with_indexer_config(IndexerRpcConfig::at_slot(30))
        .with_finalized_slot(25)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    let fresh = scan_at(&owner, &corrected, 30, 25).fetch(&indexer).unwrap();
    assert_eq!(fresh.spendable.utxos().count(), 1);
    assert_eq!(
        resumed
            .spendable
            .utxos()
            .map(|u| u.utxo_hash)
            .collect::<Vec<_>>(),
        vec![expected.hash]
    );

    // Subsequent resumes under the corrected registry hit the cache again.
    counting.take_counts();
    let kept = resumed.checkpoint.unwrap();
    let steady = UtxoScan::new(&counting, &corrected)
        .with_indexer_config(IndexerRpcConfig::at_slot(40))
        .with_finalized_slot(35)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(steady.spendable.utxos().count(), 1);
    assert_eq!(counting.take_counts(), (0, 0));
}

#[test]
fn a_historical_spend_lookup_requires_history_back_to_earliest_creation_slot() {
    let owner = keypair(7);
    let token = Mint::new(OTHER_PROGRAM, 3);
    let (dep, held) = asset_deposit(&owner, token, 41, 2);
    let (later_dep, later_held) = asset_deposit(&owner, token, 19, 6);
    let full = Indexer {
        deposits: vec![dep, later_dep],
        spends: vec![spend(&owner, &held, 2), spend(&owner, &later_held, 8)],
        persisted: Some(50),
        ..Indexer::default()
    };
    let kept = scan_at(&owner, &AssetRegistry::default(), 20, 10)
        .fetch(&full)
        .unwrap()
        .checkpoint
        .unwrap();
    let assets = AssetRegistry::new([(3, token.asset)]).unwrap();

    // A replica retaining slots 9..=50 passes the `slot.gt = 10` resume reads
    // and the `require_slot = 30` freshness check, but must fail Photon's
    // history-coverage check on the historical nullifier lookup (`slot.gte = 2`).
    let short = Indexer {
        first_slot: Some(9),
        persisted: Some(50),
        ..Indexer::default()
    };
    let second = scan_at(&owner, &assets, 30, 25)
        .resuming(&kept)
        .fetch(&short);
    assert!(
        matches!(second, Err(ClientError::Indexer(_))),
        "refuse incomplete spend history before checkpointing"
    );
    assert_eq!(
        short.slot_filters.borrow().last().copied(),
        Some(SlotFilter {
            gte: Some(2),
            ..SlotFilter::default()
        })
    );

    // Retrying against a complete indexer discovers both the same-slot spend
    // (slot 2) and the later spend (slot 8).
    full.slot_filters.take();
    let retry = scan_at(&owner, &assets, 30, 25)
        .resuming(&kept)
        .fetch(&full)
        .unwrap();
    assert_eq!(retry.spendable.utxos().count(), 0);
    assert_eq!(
        full.slot_filters.borrow().last().copied(),
        Some(SlotFilter {
            gte: Some(2),
            ..SlotFilter::default()
        })
    );
}

#[test]
fn an_unresolved_finalized_asset_keeps_the_decryption_cache_during_recent_activity() {
    let owner = keypair(7);
    let keys = CountingKeys::new(keypair(7));
    let mut tagged: Vec<_> = (1..=100u8)
        .map(|i| confidential(&owner, Mint::SOL, i).0)
        .collect();
    tagged.push(confidential(&owner, Mint::new(OTHER_PROGRAM, 3), 101).0);
    let (mut unfinalized_unknown, _) = confidential(&owner, Mint::new(MINT, 99), 116);
    unfinalized_unknown.output_slots[0].output_context.hash = [0; 32];
    tagged.push(unfinalized_unknown);
    let mut indexer = Indexer {
        tagged,
        deposits: vec![deposit(&owner, 1, 115).0],
        page_size: 100,
        ..Indexer::default()
    };
    let assets = AssetRegistry::default();
    let first = UtxoScan::new(&keys, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(120))
        .with_finalized_slot(110)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(first.history.unknown_asset_ids, BTreeSet::from([3, 99]));
    let kept = first.checkpoint.unwrap();
    assert_eq!(kept.transactions.len(), 101);

    // Drop the unfinalized unknown-asset tx while keeping the unfinalized deposit:
    // resuming performs zero re-decryptions of the 101 finalized transactions,
    // keeps finalized unknown asset 3, and drops phantom unfinalized unknown 99.
    indexer.tagged.pop();
    keys.take_counts();
    let resumed = UtxoScan::new(&keys, &assets)
        .with_indexer_config(IndexerRpcConfig::at_slot(121))
        .with_finalized_slot(111)
        .resuming(&kept)
        .fetch(&indexer)
        .unwrap();
    assert_eq!(keys.take_counts().0, 0);
    assert_eq!(resumed.spendable.utxos().count(), 101);
    assert_eq!(resumed.history.unknown_asset_ids, BTreeSet::from([3]));
}
