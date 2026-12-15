use std::{
    collections::{HashMap, VecDeque},
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Arc, Barrier, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use solana_account::Account;
use solana_hash::Hash;
use solana_instruction::{error::InstructionError, AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError as ChainError;
use solana_transaction_status_client_types::{TransactionConfirmationStatus, TransactionStatus};
use spr_client::{
    compile_message,
    prover::{Proof, ProveRequest, Prover},
    rpc::{
        Context, EncryptedUtxoMatch, GetEncryptedUtxosByTagsResponse, GetMerkleProofsResponse,
        GetNonInclusionProofsResponse, GetShieldedTransactionsByNullifiersResponse,
        GetShieldedTransactionsBySignatureResponse, GetShieldedTransactionsByTagsResponse,
        GetUserRecordsResponse, HistoryFilters, IndexedShieldedTransaction, MerkleContext,
        MerkleProof, NonInclusionProof, PaginationToken, TransactionEvents, TransactionOutputs,
    },
    ClientError, ComputeBudgetConfig, IndexerPollConfig, IndexerRpcConfig, Rpc, SprClient,
    UnsignedMessage, WitnessReader,
};
use spr_interface::{
    error::ShieldedPoolError,
    pda,
    state::{discriminator, ProtocolConfig, SplAssetRegistry},
    PROGRAM_ID_PUBKEY, SPL_TOKEN_PROGRAM_ID,
};
use spr_keypair::{NullifierKey, PublicKey, ShieldedAddress, ViewingKey};
use spr_transaction::{
    instructions::transact::MAX_SPEND_INPUTS,
    serialization::proofless::{Proofless, ProoflessEncode},
    AssetRegistry, Data, LocalShieldedKeys, Mint, OutputContext, OutputSlot, OwnerCx,
    ShieldedTransaction, Utxo, UtxoSerialization, SOL_MINT,
};
use spr_user_registry_interface::{
    user_record_pda, user_registry_program_id, MergeEncryptionScheme, UserRecord,
};

use crate::{
    derivation_message,
    error::redact_api_keys,
    pending::{PendingState, PreparingGuard},
    prepare::{check_v1_size, merge_expiry},
    Operation, Payment, PreparedTransaction, ReconcileTarget, RegistrationStatus,
    TransactionOutcome, Wallet, WalletError,
};

const SLOT: u64 = 10;
const TREE: u16 = 2;
const LAST_VALID_BLOCK_HEIGHT: u64 = 100;

type ProverHook = Arc<dyn Fn(&dyn ProveRequest) -> Result<Proof, ClientError> + Send + Sync>;

#[derive(Default)]
struct MockState {
    pause_read: Option<(Arc<Barrier>, Arc<Barrier>)>,
    slot: u64,
    block_height: u64,
    accounts: HashMap<Pubkey, Account>,
    program_accounts: HashMap<Pubkey, Vec<(Pubkey, Account)>>,
    program_accounts_calls: usize,
    encrypted_utxos: Vec<TransactionOutputs<EncryptedUtxoMatch, Signature>>,
    leaf_indices: HashMap<[u8; 32], u64>,
    nullifier_txs: Vec<TransactionEvents<ShieldedTransaction, Signature>>,
    indexed_by_sig: HashMap<Signature, GetShieldedTransactionsBySignatureResponse>,
    user_records: HashMap<Pubkey, Option<UserRecord>>,
    send_results: VecDeque<SendBehavior>,
    sent_transactions: Vec<VersionedTransaction>,
    history_statuses: HashMap<Signature, VecDeque<Result<Option<TransactionStatus>, String>>>,
    prover_hook: Option<ProverHook>,
}

enum SendBehavior {
    Ok(TransactionStatus),
    Err(ClientError),
    Panic,
}

#[derive(Clone)]
struct MockBackend(Arc<Mutex<MockState>>);

impl MockBackend {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(MockState {
            slot: SLOT,
            block_height: 1,
            ..Default::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.0.lock().unwrap()
    }
}

impl WitnessReader for MockBackend {}

impl Prover for MockBackend {
    fn prove(&self, request: &dyn ProveRequest) -> Result<Proof, ClientError> {
        let hook = self.state().prover_hook.clone();
        match hook {
            Some(hook) => hook(request),
            None => Ok(invalid_proof()),
        }
    }
}

impl Rpc for MockBackend {
    fn get_account(&self, address: Pubkey) -> Result<Option<Account>, ClientError> {
        Ok(self.state().accounts.get(&address).cloned())
    }

    fn get_multiple_accounts(
        &self,
        addresses: Vec<Pubkey>,
    ) -> Result<Vec<Option<Account>>, ClientError> {
        let state = self.state();
        Ok(addresses
            .into_iter()
            .map(|addr| state.accounts.get(&addr).cloned())
            .collect())
    }

    fn get_program_accounts(
        &self,
        program_id: Pubkey,
    ) -> Result<Vec<(Pubkey, Account)>, ClientError> {
        let mut state = self.state();
        state.program_accounts_calls += 1;
        Ok(state
            .program_accounts
            .get(&program_id)
            .cloned()
            .unwrap_or_default())
    }

    fn get_program_accounts_filtered(
        &self,
        program_id: Pubkey,
        _filter: &spr_client::rpc::ProgramAccountsFilter,
    ) -> Result<Vec<(Pubkey, Account)>, ClientError> {
        self.get_program_accounts(program_id)
    }

    fn get_latest_blockhash(&self) -> Result<(Hash, u64), ClientError> {
        Ok((Hash::new_from_array([7; 32]), LAST_VALID_BLOCK_HEIGHT))
    }

    fn get_block_height(&self) -> Result<u64, ClientError> {
        Ok(self.state().block_height)
    }

    fn get_slot(&self) -> Result<u64, ClientError> {
        Ok(self.state().slot)
    }

    fn send_and_confirm(
        &self,
        transaction: VersionedTransaction,
    ) -> Result<(Signature, TransactionStatus), ClientError> {
        let sig = transaction.signatures[0];
        let behavior = {
            let mut state = self.state();
            state.sent_transactions.push(transaction);
            state
                .send_results
                .pop_front()
                .unwrap_or_else(|| SendBehavior::Ok(confirmed_status(state.slot, None)))
        };
        match behavior {
            SendBehavior::Ok(status) => Ok((sig, status)),
            SendBehavior::Err(err) => Err(err),
            SendBehavior::Panic => panic!("simulated panic during RPC broadcast"),
        }
    }

    fn get_signature_statuses_with_history(
        &self,
        signatures: Vec<Signature>,
    ) -> Result<Vec<Option<TransactionStatus>>, ClientError> {
        let mut state = self.state();
        let mut out = Vec::with_capacity(signatures.len());
        for sig in signatures {
            if let Some(queue) = state.history_statuses.get_mut(&sig) {
                let item = match queue.len() {
                    0 => Ok(None),
                    1 => queue.front().unwrap().clone(),
                    _ => queue.pop_front().unwrap(),
                };
                out.push(item.map_err(ClientError::Rpc)?);
            } else {
                out.push(None);
            }
        }
        Ok(out)
    }

    fn get_encrypted_utxos_by_tags(
        &self,
        _tags: Vec<[u8; 32]>,
        _pagination_token: Option<PaginationToken>,
        _limit: Option<u32>,
        _filters: HistoryFilters,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetEncryptedUtxosByTagsResponse, ClientError> {
        let state = self.state();
        Ok(GetEncryptedUtxosByTagsResponse {
            context: Context {
                block_time: 0,
                slot: state.slot,
            },
            output_tree_id: Some(TREE),
            data: state.encrypted_utxos.clone(),
            pagination_token: None,
        })
    }

    fn get_shielded_transactions_by_tags(
        &self,
        _tags: Vec<[u8; 32]>,
        _pagination_token: Option<PaginationToken>,
        _limit: Option<u32>,
        _filters: HistoryFilters,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByTagsResponse, ClientError> {
        let state = self.state();
        Ok(GetShieldedTransactionsByTagsResponse {
            context: Context {
                block_time: 0,
                slot: state.slot,
            },
            output_tree_id: Some(TREE),
            data: Vec::new(),
            pagination_token: None,
        })
    }

    fn get_shielded_transactions_by_nullifiers(
        &self,
        _nullifiers: Vec<[u8; 32]>,
        _pagination_token: Option<PaginationToken>,
        _limit: Option<u32>,
        _filters: HistoryFilters,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsByNullifiersResponse, ClientError> {
        let mut state = self.state();
        let reply = GetShieldedTransactionsByNullifiersResponse {
            context: Context {
                block_time: 0,
                slot: state.slot,
            },
            output_tree_id: Some(TREE),
            data: state.nullifier_txs.clone(),
            pagination_token: None,
        };
        let pause = state.pause_read.take();
        drop(state);
        if let Some((entered, resume)) = pause {
            entered.wait();
            resume.wait();
        }
        Ok(reply)
    }

    fn get_shielded_transactions_by_signature(
        &self,
        signature: Signature,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetShieldedTransactionsBySignatureResponse, ClientError> {
        let state = self.state();
        Ok(state
            .indexed_by_sig
            .get(&signature)
            .cloned()
            .unwrap_or_else(|| GetShieldedTransactionsBySignatureResponse {
                context: Context {
                    block_time: 0,
                    slot: state.slot,
                },
                output_tree_id: Some(TREE),
                transactions: Vec::new(),
            }))
    }

    fn get_user_records(
        &self,
        owners: Vec<Pubkey>,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetUserRecordsResponse, ClientError> {
        let state = self.state();
        let records = owners
            .into_iter()
            .map(|owner| state.user_records.get(&owner).cloned().flatten())
            .collect();
        Ok(GetUserRecordsResponse {
            context: Context {
                block_time: 0,
                slot: state.slot,
            },
            records,
        })
    }

    fn get_merkle_proofs(
        &self,
        tree_account: Pubkey,
        leaves: Vec<[u8; 32]>,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetMerkleProofsResponse, ClientError> {
        let state = self.state();
        let proofs = leaves
            .into_iter()
            .enumerate()
            .map(|(i, leaf)| MerkleProof {
                leaf,
                merkle_context: MerkleContext {
                    tree_type: 1,
                    tree: tree_account,
                },
                path: vec![[0; 32]; 32],
                leaf_index: state.leaf_indices.get(&leaf).copied().unwrap_or(i as u64),
                root: [1; 32],
                root_seq: 1,
                root_index: 0,
            })
            .collect();
        Ok(GetMerkleProofsResponse {
            context: Context {
                block_time: 0,
                slot: state.slot,
            },
            proofs,
        })
    }

    fn get_non_inclusion_proofs(
        &self,
        tree_account: Pubkey,
        leaves: Vec<[u8; 32]>,
        _config: Option<IndexerRpcConfig>,
    ) -> Result<GetNonInclusionProofsResponse, ClientError> {
        let state = self.state();
        let proofs = leaves
            .into_iter()
            .map(|leaf| NonInclusionProof {
                leaf,
                merkle_context: MerkleContext {
                    tree_type: 2,
                    tree: tree_account,
                },
                path: vec![[0; 32]; 40],
                low_element: [0; 32],
                low_element_index: 0,
                high_element: [0; 32],
                high_element_index: 0,
                root: [2; 32],
                root_seq: 1,
                root_index: 0,
            })
            .collect();
        Ok(GetNonInclusionProofsResponse {
            context: Context {
                block_time: 0,
                slot: state.slot,
            },
            proofs,
        })
    }
}

type TestWallet = Wallet<MockBackend, MockBackend>;

fn fast_poll() -> IndexerPollConfig {
    IndexerPollConfig {
        num_retries: 2,
        delay_ms: 1,
        max_delay_ms: 1,
    }
}

fn open_wallet(signer: &Keypair, backend: &MockBackend) -> TestWallet {
    let client = SprClient::with_prover(backend.clone(), backend.clone(), backend.clone())
        .with_indexer_poll_config(fast_poll());
    let owner = signer.pubkey();
    let sig = signer.sign_message(&derivation_message(&owner));
    Wallet::from_derivation_signature(owner, sig.as_ref(), client).unwrap()
}

fn invalid_proof() -> Proof {
    // Valid BN254 generator points (compress cleanly), bogus Groth16 pairing.
    let mut a = [0u8; 64];
    a[31] = 1;
    a[63] = 2;
    Proof {
        a,
        b: [0u8; 128],
        c: a,
        commitment: None,
        attestation: None,
    }
}

fn confirmed_status(slot: u64, err: Option<ChainError>) -> TransactionStatus {
    TransactionStatus {
        slot,
        confirmations: None,
        status: match &err {
            None => Ok(()),
            Some(e) => Err(e.clone()),
        },
        err,
        confirmation_status: Some(TransactionConfirmationStatus::Confirmed),
    }
}

fn processed_status(slot: u64) -> TransactionStatus {
    TransactionStatus {
        slot,
        confirmations: Some(0),
        status: Ok(()),
        err: None,
        confirmation_status: Some(TransactionConfirmationStatus::Processed),
    }
}

fn indexed_response(
    context_slot: u64,
    tx_slot: u64,
    signature: Signature,
) -> GetShieldedTransactionsBySignatureResponse {
    GetShieldedTransactionsBySignatureResponse {
        context: Context {
            block_time: 0,
            slot: context_slot,
        },
        output_tree_id: Some(TREE),
        transactions: vec![IndexedShieldedTransaction {
            event_index: 0,
            transaction: ShieldedTransaction {
                slot: tx_slot,
                tx_signature: signature,
                event_index: Some(0),
                tx_viewing_pk: None,
                salt: None,
                output_slots: Vec::new(),
                messages: Vec::new(),
                nullifiers: Vec::new(),
                proofless: true,
                ring_config: None,
                ring_program_id: None,
            },
        }],
    }
}

fn make_user_record_account(
    owner: Pubkey,
    address: &ShieldedAddress,
    merging_enabled: bool,
) -> (Account, UserRecord) {
    let (_, bump) = user_record_pda(&owner);
    let record = UserRecord {
        owner,
        bump,
        nullifier_pubkey: address.nullifier_pubkey,
        viewing_pubkey: *address.viewing_pubkey.as_bytes(),
        merge_encryption: if merging_enabled {
            MergeEncryptionScheme::PoseidonCtrV1
        } else {
            MergeEncryptionScheme::Disabled
        },
    };
    let mut data = vec![UserRecord::DISCRIMINATOR];
    data.extend_from_slice(&owner.to_bytes());
    data.push(bump);
    data.extend_from_slice(&record.nullifier_pubkey);
    data.extend_from_slice(&record.viewing_pubkey);
    data.push(u8::from(merging_enabled));
    assert_eq!(data.len(), UserRecord::SIZE);
    let account = Account {
        lamports: 1_000_000,
        data,
        owner: user_registry_program_id(),
        executable: false,
        rent_epoch: 0,
    };
    (account, record)
}

fn register_user(
    backend: &MockBackend,
    owner: Pubkey,
    address: &ShieldedAddress,
    merging_enabled: bool,
    indexed_matches: bool,
) {
    let (account, record) = make_user_record_account(owner, address, merging_enabled);
    let (pda, _) = user_record_pda(&owner);
    let mut state = backend.state();
    state.accounts.insert(pda, account);
    let indexed = if indexed_matches {
        Some(record)
    } else {
        Some(UserRecord {
            nullifier_pubkey: [0x55; 32],
            ..record
        })
    };
    state.user_records.insert(owner, indexed);
}

fn register_spl_mint(backend: &MockBackend, mint: Pubkey, asset_id: u64, registered: bool) {
    let mut state = backend.state();
    state.accounts.insert(
        mint,
        Account {
            lamports: 1_000_000,
            data: vec![0; 82],
            owner: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
            executable: false,
            rent_epoch: 0,
        },
    );
    if registered {
        let mut data = vec![discriminator::SPL_ASSET_REGISTRY];
        data.extend_from_slice(&[0; 7]);
        data.extend_from_slice(&mint.to_bytes());
        data.extend_from_slice(&asset_id.to_le_bytes());
        assert_eq!(data.len(), SplAssetRegistry::SIZE);
        let pda = pda::spl_asset_registry(&mint);
        let account = Account {
            lamports: 1_000_000,
            data,
            owner: PROGRAM_ID_PUBKEY,
            executable: false,
            rent_epoch: 0,
        };
        state.accounts.insert(pda, account.clone());
        state
            .program_accounts
            .entry(PROGRAM_ID_PUBKEY)
            .or_default()
            .push((pda, account));
    }
}

fn set_protocol_config(backend: &MockBackend, authority: Pubkey, permissionless_spl: bool) {
    let config = ProtocolConfig {
        discriminator: discriminator::PROTOCOL_CONFIG,
        protocol_authority: authority,
        tree_creation_authority: authority,
        forester_authority: authority,
        ring_creation_authority: authority,
        fee_authority: authority,
        tree_creation_is_permissionless: 0,
        ring_activation_is_permissionless: 0,
        spl_interface_creation_is_permissionless: u8::from(permissionless_spl),
        next_tree_id: 1,
    };
    let bytes = bytemuck_bytes(&config);
    backend.state().accounts.insert(
        pda::protocol_config(),
        Account {
            lamports: 1_000_000,
            data: bytes,
            owner: PROGRAM_ID_PUBKEY,
            executable: false,
            rent_epoch: 0,
        },
    );
}

fn bytemuck_bytes<T>(value: &T) -> Vec<u8> {
    // SAFETY: ProtocolConfig is #[repr(C)] plain old data with no padding holes read beyond size.
    let ptr = (value as *const T).cast::<u8>();
    unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<T>()) }.to_vec()
}

fn add_deposit_utxo(
    backend: &MockBackend,
    wallet: &TestWallet,
    asset: Mint,
    amount: u64,
    seed: u8,
    slot: u64,
) -> [u8; 32] {
    add_deposit_on_tree(backend, wallet, asset, amount, seed, slot, TREE)
}

fn add_deposit_on_tree(
    backend: &MockBackend,
    wallet: &TestWallet,
    asset: Mint,
    amount: u64,
    seed: u8,
    slot: u64,
    tree_id: u16,
) -> [u8; 32] {
    let address = wallet.shielded_address();
    let registered = (asset != Mint::SOL).then_some((asset.asset_id, asset.asset));
    let assets = AssetRegistry::new(registered).unwrap();
    let mut blinding = [0u8; 32];
    blinding[31] = seed.max(1);
    let utxo = Utxo {
        owner: address.signing_pubkey,
        asset,
        amount,
        blinding,
        ring_program_id: None,
        data: Data::default(),
    };
    let hash = utxo
        .hash(&address.nullifier_pubkey, &[0; 32], &[0; 32], tree_id)
        .unwrap();
    let nullifier = wallet
        .keys
        .nullifier_key()
        .nullifier(&hash, &blinding)
        .unwrap();
    let message = Proofless::encode(
        std::slice::from_ref(&utxo),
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
    let sig = Signature::from([seed.wrapping_add(10); 64]);
    let mut state = backend.state();
    state.leaf_indices.insert(hash, seed as u64);
    state.encrypted_utxos.push(TransactionOutputs {
        slot,
        signature: sig,
        outputs: vec![EncryptedUtxoMatch {
            slot,
            tx_signature: sig,
            output_slot: OutputSlot {
                view_tag: address.viewing_pubkey.u(),
                output_context: OutputContext {
                    hash,
                    tree_id,
                    leaf_index: seed as u64,
                },
                payload: message.data,
            },
            tx_viewing_pk: None,
            salt: None,
        }],
    });
    nullifier
}

fn prepare_reserved_tx(
    wallet: &TestWallet,
    payer: Pubkey,
    extra_signer: Option<Pubkey>,
    spends: Vec<[u8; 32]>,
    operation: Operation,
    last_valid_block_height: u64,
) -> PreparedTransaction {
    let mut accounts = vec![AccountMeta::new(payer, true)];
    if let Some(other) = extra_signer {
        if other != payer {
            accounts.push(AccountMeta::new(other, true));
        }
    }
    let ix = Instruction {
        program_id: Pubkey::new_unique(),
        accounts,
        data: vec![1, 2, 3],
    };
    let message = compile_message(
        &payer,
        &[ix],
        Hash::new_from_array([9; 32]),
        ComputeBudgetConfig::for_instruction_count(1),
    )
    .unwrap();
    let mut state = wallet.state();
    let id = state.begin_preparing(wallet.id, spends);
    state.finish_preparing(
        id,
        operation,
        UnsignedMessage {
            message,
            last_valid_block_height,
        },
    )
}

fn solana_rpc_tx_error(chain_err: ChainError) -> ClientError {
    ClientError::SolanaRpcTransaction {
        operation: "process_transaction",
        source: chain_err.into(),
    }
}

#[test]
fn keys_derive_export_import_and_reject_mismatches() {
    let signer = Keypair::new();
    let other = Keypair::new();
    let backend = MockBackend::new();
    let msg = derivation_message(&signer.pubkey());
    assert_eq!(msg, derivation_message(&signer.pubkey()));

    let wallet = open_wallet(&signer, &backend);
    assert_eq!(wallet.owner(), signer.pubkey());

    // Wrong length, wrong message, and wrong signer are rejected.
    let client = || SprClient::with_prover(backend.clone(), backend.clone(), backend.clone());
    assert_eq!(
        Wallet::from_derivation_signature(signer.pubkey(), &[1, 2, 3], client()).err(),
        Some(WalletError::InvalidDerivationSignature)
    );
    let wrong_msg_sig = signer.sign_message(b"other");
    assert_eq!(
        Wallet::from_derivation_signature(signer.pubkey(), wrong_msg_sig.as_ref(), client()).err(),
        Some(WalletError::InvalidDerivationSignature)
    );
    let wrong_signer_sig = other.sign_message(&msg);
    assert_eq!(
        Wallet::from_derivation_signature(signer.pubkey(), wrong_signer_sig.as_ref(), client())
            .err(),
        Some(WalletError::InvalidDerivationSignature)
    );

    // Export -> import roundtrip and Debug redaction.
    let exported = wallet.export_keys();
    let debug = format!("{exported:?}");
    assert!(debug.contains("<redacted>"));
    let reopened = Wallet::from_keys(signer.pubkey(), exported.clone(), client()).unwrap();
    assert_eq!(reopened.shielded_address(), wallet.shielded_address());

    // Tampered public key fails import.
    let mut bad_keys = exported.clone();
    bad_keys.nullifier_public_key[0] ^= 0xff;
    assert_eq!(
        Wallet::from_keys(signer.pubkey(), bad_keys, client()).err(),
        Some(WalletError::InvalidWalletKeys)
    );

    // Keys belonging to another owner fail Wallet::new.
    let other_keys = LocalShieldedKeys::new(
        ShieldedAddress {
            signing_pubkey: PublicKey::from_ed25519(&other.pubkey().to_bytes()),
            nullifier_pubkey: exported.nullifier_public_key,
            viewing_pubkey: ViewingKey::from_canonical_bytes(&exported.viewing_private_key)
                .unwrap()
                .pubkey(),
        },
        vec![ViewingKey::from_canonical_bytes(&exported.viewing_private_key).unwrap()],
        NullifierKey::from_secret(exported.nullifier_private_key),
    )
    .unwrap();
    assert_eq!(
        Wallet::new(signer.pubkey(), other_keys, client()).err(),
        Some(WalletError::InvalidWalletKeys)
    );

    // max_spend_inputs bounds.
    assert_eq!(
        open_wallet(&signer, &backend)
            .with_max_spend_inputs(0)
            .err(),
        Some(WalletError::InvalidMaxSpendInputs {
            max_inputs: 0,
            limit: MAX_SPEND_INPUTS
        })
    );
    assert_eq!(
        open_wallet(&signer, &backend)
            .with_max_spend_inputs(MAX_SPEND_INPUTS + 1)
            .err(),
        Some(WalletError::InvalidMaxSpendInputs {
            max_inputs: MAX_SPEND_INPUTS + 1,
            limit: MAX_SPEND_INPUTS
        })
    );
}

#[test]
fn asset_discovery_during_scan_and_spl_deposit_protocol_config_checks() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    // Registered SPL mint discovered once during scan, cached afterwards.
    let token = Mint::new(Pubkey::new_unique(), 2);
    register_spl_mint(&backend, token.asset, token.asset_id, true);
    add_deposit_utxo(&backend, &wallet, token, 5_000, 1, 5);

    let first = wallet.scan().unwrap();
    assert_eq!(first.balance(token.asset), 5_000);
    assert_eq!(backend.state().program_accounts_calls, 1);

    let second = wallet.scan().unwrap();
    assert_eq!(second.balance(token.asset), 5_000);
    assert_eq!(backend.state().program_accounts_calls, 1);

    // Zero deposit amount rejected.
    assert_eq!(
        wallet.prepare_deposit(None, 0, None).err(),
        Some(WalletError::AmountZero)
    );

    // Non-token-program mint rejected.
    let bogus_mint = Pubkey::new_unique();
    backend.state().accounts.insert(
        bogus_mint,
        Account {
            lamports: 1,
            data: vec![],
            owner: Pubkey::new_unique(),
            executable: false,
            rent_epoch: 0,
        },
    );
    assert_eq!(
        wallet.prepare_deposit(Some(bogus_mint), 100, None).err(),
        Some(WalletError::AssetNotSupported { mint: bogus_mint })
    );

    // Unregistered SPL mint: refused when protocol config is authority-only, allowed when
    // permissionless or when owner is protocol authority.
    let new_mint = Pubkey::new_unique();
    register_spl_mint(&backend, new_mint, 3, false);
    set_protocol_config(&backend, Pubkey::new_unique(), false);
    assert_eq!(
        wallet.prepare_deposit(Some(new_mint), 100, None).err(),
        Some(WalletError::AssetNotSupported { mint: new_mint })
    );

    set_protocol_config(&backend, Pubkey::new_unique(), true);
    let pending = wallet
        .prepare_deposit(Some(new_mint), 100, Some(9_000))
        .unwrap();
    assert_eq!(
        pending.operation(),
        &Operation::Deposit {
            mint: new_mint,
            amount: 100,
            creates_spl_interface: true,
        }
    );
    assert_eq!(pending.priority_fee_lamports(), 9_000);

    // Already registered SPL mint skips CreateSplInterface.
    let reg_deposit = wallet
        .prepare_deposit(Some(token.asset), 250, None)
        .unwrap();
    assert_eq!(
        reg_deposit.operation(),
        &Operation::Deposit {
            mint: token.asset,
            amount: 250,
            creates_spl_interface: false,
        }
    );
}

#[test]
fn registration_status_and_prepare_registration_and_merging() {
    let signer = Keypair::new();
    let payer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::NotRegistered
    );
    let pending = wallet
        .prepare_registration(true, Some(payer.pubkey()), Some(4_200))
        .unwrap()
        .unwrap();
    assert_eq!(
        pending.operation(),
        &Operation::Registration {
            enable_merging: true
        }
    );
    assert_eq!(pending.signers(), &[payer.pubkey(), signer.pubkey()]);
    assert_eq!(pending.fee_payer(), payer.pubkey());
    assert_eq!(pending.priority_fee_lamports(), 4_200);

    // Registered with merging disabled.
    register_user(
        &backend,
        signer.pubkey(),
        &wallet.shielded_address(),
        false,
        true,
    );
    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Registered {
            merging_enabled: false
        }
    );
    assert!(wallet
        .prepare_registration(false, None, None)
        .unwrap()
        .is_none());
    assert!(wallet.prepare_merging(false, None).unwrap().is_none());
    let opt_in = wallet.prepare_merging(true, None).unwrap().unwrap();
    assert_eq!(opt_in.operation(), &Operation::Merging { enabled: true });

    // Registered with merging enabled.
    register_user(
        &backend,
        signer.pubkey(),
        &wallet.shielded_address(),
        true,
        true,
    );
    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Registered {
            merging_enabled: true
        }
    );
    assert!(wallet.prepare_merging(true, None).unwrap().is_none());
    let opt_out = wallet.prepare_merging(false, None).unwrap().unwrap();
    assert_eq!(opt_out.operation(), &Operation::Merging { enabled: false });

    // Conflict when record publishes different keys.
    let other_wallet = open_wallet(&Keypair::new(), &backend);
    register_user(
        &backend,
        signer.pubkey(),
        &other_wallet.shielded_address(),
        true,
        true,
    );
    assert_eq!(
        wallet.registration_status().unwrap(),
        RegistrationStatus::Conflict
    );
    assert_eq!(
        wallet.prepare_registration(false, None, None).err(),
        Some(WalletError::RegistrationConflict {
            owner: signer.pubkey()
        })
    );
}

#[test]
fn scan_projections_account_for_reservations_and_max_spend_inputs() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend)
        .with_max_spend_inputs(2)
        .unwrap();

    let n1 = add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, 1, 2);
    let _n2 = add_deposit_utxo(&backend, &wallet, Mint::SOL, 2_000, 2, 3);
    let _n3 = add_deposit_utxo(&backend, &wallet, Mint::SOL, 3_000, 3, 4);

    let before = wallet.scan().unwrap();
    assert_eq!(before.balance(SOL_MINT), 6_000);
    assert_eq!(before.spendable_utxos().len(), 3);
    // Capped at 2 inputs: largest two are 3_000 + 2_000 = 5_000.
    assert_eq!(before.max_spendable(SOL_MINT, 1), 5_000);
    assert_eq!(before.activity().len(), 3);
    assert!(before.activity()[0].slot >= before.activity()[2].slot);

    // Reserve n1 (1_000): reserved shows 1_000, spendable_utxos drops to 2.
    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![n1],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 1_000,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let during = wallet.scan().unwrap();
    let sol = during
        .balances()
        .into_iter()
        .find(|b| b.mint == SOL_MINT)
        .unwrap();
    assert_eq!(sol.amount, 6_000);
    assert_eq!(sol.reserved, 1_000);
    assert_eq!(sol.utxo_count, 3);
    assert_eq!(during.spendable_utxos().len(), 2);
    assert_eq!(during.max_spendable(SOL_MINT, 1), 5_000);

    wallet.cancel(pending.id()).unwrap();
    let after = wallet.scan().unwrap();
    assert_eq!(after.balances()[0].reserved, 0);
    assert_eq!(after.spendable_utxos().len(), 3);
}

#[test]
fn prepare_spend_validates_payments_and_verifies_recipient_across_rpc_and_indexer() {
    let signer = Keypair::new();
    let recipient = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let recipient_wallet = open_wallet(&recipient, &backend);

    assert_eq!(
        wallet.prepare_spend(None, Vec::new(), None, None).err(),
        Some(WalletError::NoPayments)
    );
    assert_eq!(
        wallet
            .prepare_spend(
                None,
                vec![Payment::Public {
                    recipient: recipient.pubkey(),
                    amount: 0,
                }],
                None,
                None,
            )
            .err(),
        Some(WalletError::AmountZero)
    );

    // Unregistered recipient rejected before scanning/proving.
    assert_eq!(
        wallet
            .prepare_spend(
                None,
                vec![Payment::Private {
                    recipient: recipient.pubkey(),
                    amount: 500,
                }],
                None,
                None,
            )
            .err(),
        Some(WalletError::RecipientNotRegistered {
            recipient: recipient.pubkey()
        })
    );

    // RPC and indexer disagree on recipient shielded keys -> rejected.
    register_user(
        &backend,
        recipient.pubkey(),
        &recipient_wallet.shielded_address(),
        false,
        false,
    );
    assert_eq!(
        wallet
            .prepare_spend(
                None,
                vec![Payment::Private {
                    recipient: recipient.pubkey(),
                    amount: 500,
                }],
                None,
                None,
            )
            .err(),
        Some(WalletError::RecipientKeysMismatch {
            recipient: recipient.pubkey()
        })
    );
}

#[test]
fn prepare_spend_rejects_invalid_proof_and_releases_reserved_inputs() {
    let signer = Keypair::new();
    let recipient = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let recipient_wallet = open_wallet(&recipient, &backend);
    register_user(
        &backend,
        recipient.pubkey(),
        &recipient_wallet.shielded_address(),
        false,
        true,
    );
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 5_000, 1, 2);

    // Default mock prover returns bogus Groth16 proof -> ProofInvalid AND PreparingGuard frees inputs.
    let err = wallet
        .prepare_spend(
            None,
            vec![Payment::Private {
                recipient: recipient.pubkey(),
                amount: 1_000,
            }],
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err, WalletError::ProofInvalid);
    assert_eq!(wallet.scan().unwrap().balances()[0].reserved, 0);

    // Malformed proof maps to ProofMalformed and also releases inputs.
    backend.state().prover_hook = Some(Arc::new(|_| {
        Err(ClientError::ProofParse("bad proof json".into()))
    }));
    let err = wallet
        .prepare_spend(
            None,
            vec![Payment::Private {
                recipient: recipient.pubkey(),
                amount: 1_000,
            }],
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(err, WalletError::ProofMalformed);
    assert_eq!(wallet.scan().unwrap().balances()[0].reserved, 0);
}

#[test]
fn concurrent_prepare_spend_blocks_double_selection_and_picks_disjoint_utxos() {
    let signer = Keypair::new();
    let recipient = Keypair::new();
    let backend = MockBackend::new();
    let wallet = Arc::new(open_wallet(&signer, &backend));
    let recipient_wallet = open_wallet(&recipient, &backend);
    register_user(
        &backend,
        recipient.pubkey(),
        &recipient_wallet.shielded_address(),
        false,
        true,
    );
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, 1, 2);

    // Single UTXO: Thread 1 holds it in Preparing while paused in the prover;
    // Thread 2 must fail with UtxosReserved instead of double-selecting it.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    {
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        backend.state().prover_hook = Some(Arc::new(move |_| {
            entered.wait();
            release.wait();
            Ok(invalid_proof())
        }));
    }

    let w1 = Arc::clone(&wallet);
    let r = recipient.pubkey();
    let first = std::thread::spawn(move || {
        w1.prepare_spend(
            None,
            vec![Payment::Private {
                recipient: r,
                amount: 1_000,
            }],
            None,
            None,
        )
    });
    entered.wait();
    assert_eq!(
        wallet
            .prepare_spend(
                None,
                vec![Payment::Private {
                    recipient: recipient.pubkey(),
                    amount: 1_000,
                }],
                None,
                None,
            )
            .err(),
        Some(WalletError::UtxosReserved { amount: 1_000 })
    );
    release.wait();
    assert_eq!(first.join().unwrap().err(), Some(WalletError::ProofInvalid));

    // Add a second UTXO: two concurrent prepares both reach the prover with disjoint reservations.
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, 2, 3);
    let both_proving = Arc::new(Barrier::new(2));
    {
        let both_proving = Arc::clone(&both_proving);
        backend.state().prover_hook = Some(Arc::new(move |_| {
            both_proving.wait();
            Ok(invalid_proof())
        }));
    }
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let w = Arc::clone(&wallet);
            let r = recipient.pubkey();
            std::thread::spawn(move || {
                w.prepare_spend(
                    None,
                    vec![Payment::Private {
                        recipient: r,
                        amount: 1_000,
                    }],
                    None,
                    None,
                )
            })
        })
        .collect();
    for handle in threads {
        assert_eq!(
            handle.join().unwrap().err(),
            Some(WalletError::ProofInvalid)
        );
    }
    // Both guards dropped cleanly.
    assert_eq!(wallet.state().pending.len(), 0);
}

#[test]
fn prepare_merge_validates_eligibility_registry_and_expiry() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    // Fewer than 2 UTXOs -> NothingToMerge.
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, 1, 2);
    assert_eq!(
        wallet.prepare_merge(None, None, None, None).err(),
        Some(WalletError::NothingToMerge { mint: SOL_MINT })
    );

    // Two UTXOs, no user record -> MergingDisabled.
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 2_000, 2, 3);
    assert_eq!(
        wallet.prepare_merge(None, None, None, None).err(),
        Some(WalletError::MergingDisabled)
    );

    // User record exists with merging disabled -> MergingDisabled.
    register_user(
        &backend,
        signer.pubkey(),
        &wallet.shielded_address(),
        false,
        true,
    );
    assert_eq!(
        wallet.prepare_merge(None, None, None, None).err(),
        Some(WalletError::MergingDisabled)
    );

    // User record has mismatched keys -> RegistrationConflict.
    let other_wallet = open_wallet(&Keypair::new(), &backend);
    register_user(
        &backend,
        signer.pubkey(),
        &other_wallet.shielded_address(),
        true,
        true,
    );
    assert_eq!(
        wallet.prepare_merge(None, None, None, None).err(),
        Some(WalletError::RegistrationConflict {
            owner: signer.pubkey()
        })
    );

    // Merge expiry is ~10 minutes ahead.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let exp = merge_expiry();
    assert!((now + 600..=now + 602).contains(&exp), "{exp} vs {now}");
}

#[test]
fn v1_size_check_rejects_oversized_messages() {
    let payer = Pubkey::new_unique();
    let ix = Instruction {
        program_id: Pubkey::new_unique(),
        accounts: vec![AccountMeta::new(payer, true)],
        data: vec![0u8; 4_200],
    };
    let message = compile_message(
        &payer,
        &[ix],
        Hash::new_from_array([1; 32]),
        ComputeBudgetConfig::for_instruction_count(1),
    )
    .unwrap();
    assert_eq!(
        check_v1_size(&message),
        Err(WalletError::TransactionTooLarge)
    );
}

#[test]
fn cancel_frees_inputs_invalidates_handle_and_rejects_cross_wallet_ids() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet_a = open_wallet(&signer, &backend);
    let wallet_b = open_wallet(&signer, &backend);

    let pending = prepare_reserved_tx(
        &wallet_a,
        signer.pubkey(),
        None,
        vec![[0xaa; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 500,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    assert!(wallet_a.state().reserved_nullifiers().contains(&[0xaa; 32]));

    // Cross-wallet handle rejected everywhere.
    assert_eq!(
        wallet_b.cancel(pending.id()),
        Err(WalletError::UnknownPendingTransaction)
    );
    assert_eq!(
        wallet_b.submit(pending.id(), &[]),
        Err(WalletError::UnknownPendingTransaction)
    );
    assert_eq!(
        wallet_b.reconcile(pending.id()),
        Err(WalletError::UnknownPendingTransaction)
    );

    // Cancel frees reservation and invalidates handle.
    wallet_a.cancel(pending.id()).unwrap();
    assert!(wallet_a.state().reserved_nullifiers().is_empty());
    assert_eq!(
        wallet_a.cancel(pending.id()),
        Err(WalletError::UnknownPendingTransaction)
    );
    let sig = signer.sign_message(&pending.message_bytes());
    assert_eq!(
        wallet_a.submit(pending.id(), &[sig]),
        Err(WalletError::UnknownPendingTransaction)
    );
}

#[test]
fn submit_verifies_signatures_before_mutating_state_and_handles_preflight_and_chain_failures() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x11; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 1_000,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );

    // Invalid count and invalid signature keep entry in Prepared and send nothing.
    assert_eq!(
        wallet.submit(pending.id(), &[]),
        Err(WalletError::SignatureCountMismatch {
            expected: 1,
            got: 0
        })
    );
    assert_eq!(
        wallet.submit(pending.id(), &[Signature::from([7; 64])]),
        Err(WalletError::SignatureInvalid)
    );
    assert!(backend.state().sent_transactions.is_empty());
    assert!(wallet.state().reserved_nullifiers().contains(&[0x11; 32]));

    // Preflight refusal (not AlreadyProcessed) releases inputs and invalidates handle.
    backend
        .state()
        .send_results
        .push_back(SendBehavior::Err(solana_rpc_tx_error(
            ChainError::InsufficientFundsForFee,
        )));
    let sig = signer.sign_message(&pending.message_bytes());
    assert!(matches!(
        wallet.submit(pending.id(), &[sig]),
        Err(WalletError::Client { .. })
    ));
    assert!(wallet.state().reserved_nullifiers().is_empty());
    assert_eq!(
        wallet.submit(pending.id(), &[sig]),
        Err(WalletError::UnknownPendingTransaction)
    );

    // Confirmed on-chain execution failure (NullifierAlreadyQueued) releases inputs & maps error.
    let pending2 = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x22; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 1_000,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    backend
        .state()
        .send_results
        .push_back(SendBehavior::Ok(confirmed_status(
            SLOT,
            Some(ChainError::InstructionError(
                0,
                InstructionError::Custom(ShieldedPoolError::NullifierAlreadyQueued as u32),
            )),
        )));
    let sig2 = signer.sign_message(&pending2.message_bytes());
    assert_eq!(
        wallet.submit(pending2.id(), &[sig2]),
        Err(WalletError::UtxosAlreadySpent)
    );
    assert!(wallet.state().reserved_nullifiers().is_empty());
}

#[test]
fn unknown_outcome_and_blockhash_expiry_preserve_reservations_until_reconciled() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    // Case 1: RPC transport failure + blockhash already expired -> Unknown, reservation KEPT.
    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x33; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 1_000,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let sig = signer.sign_message(&pending.message_bytes());
    {
        let mut state = backend.state();
        state.block_height = LAST_VALID_BLOCK_HEIGHT + 50; // expired!
        state
            .send_results
            .push_back(SendBehavior::Err(ClientError::Rpc("timeout".into())));
    }
    let outcome = wallet.submit(pending.id(), &[sig]).unwrap();
    assert!(matches!(
        outcome,
        TransactionOutcome::Unknown { signature, .. } if signature == sig
    ));
    assert!(!outcome.is_final());
    // Inputs MUST remain reserved; cancel and duplicate submit MUST be refused.
    assert!(wallet.state().reserved_nullifiers().contains(&[0x33; 32]));
    assert!(matches!(
        wallet.cancel(pending.id()),
        Err(WalletError::InvalidPendingState(_))
    ));
    assert!(matches!(
        wallet.submit(pending.id(), &[sig]),
        Err(WalletError::InvalidPendingState(_))
    ));

    // Later RPC history confirms and indexer indexes it -> reconcile settles and frees reservation!
    {
        let mut state = backend.state();
        state
            .history_statuses
            .entry(sig)
            .or_default()
            .push_back(Ok(Some(confirmed_status(SLOT, None))));
        state
            .indexed_by_sig
            .insert(sig, indexed_response(SLOT, SLOT, sig));
    }
    assert_eq!(
        wallet.reconcile(pending.id()).unwrap(),
        TransactionOutcome::Indexed {
            signature: sig,
            slot: SLOT,
        }
    );
    assert!(wallet.state().reserved_nullifiers().is_empty());

    // Case 2: AlreadyProcessed on preflight is NOT treated as failure -> stays Submitted.
    let pending2 = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x44; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 1_000,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let sig2 = signer.sign_message(&pending2.message_bytes());
    backend
        .state()
        .send_results
        .push_back(SendBehavior::Err(solana_rpc_tx_error(
            ChainError::AlreadyProcessed,
        )));
    backend
        .state()
        .history_statuses
        .entry(sig2)
        .or_default()
        .push_back(Ok(Some(processed_status(SLOT))));
    let outcome2 = wallet.submit(pending2.id(), &[sig2]).unwrap();
    assert!(matches!(outcome2, TransactionOutcome::Unknown { .. }));
    assert!(wallet.state().reserved_nullifiers().contains(&[0x44; 32]));
}

#[test]
fn confirmed_is_distinguished_from_indexed_and_non_pool_settles_on_confirm() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    // Non-pool tx (Registration) settles immediately to Confirmed without indexer.
    let reg = wallet
        .prepare_registration(false, None, None)
        .unwrap()
        .unwrap();
    let reg_sig = signer.sign_message(&reg.message_bytes());
    assert_eq!(
        wallet.submit(reg.id(), &[reg_sig]).unwrap(),
        TransactionOutcome::Confirmed {
            signature: reg_sig,
            slot: SLOT,
        }
    );
    assert!(wallet.state().pending.is_empty());

    // Pool tx confirmed on RPC, indexer has NOT indexed it (or has context.slot < tx.slot):
    // returns PendingIndexing, keeps state=Confirmed and keeps reservation held.
    let pool_tx = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x55; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 500,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let sig = signer.sign_message(&pool_tx.message_bytes());
    backend
        .state()
        .indexed_by_sig
        .insert(sig, indexed_response(SLOT - 1, SLOT, sig));
    assert_eq!(
        wallet.submit(pool_tx.id(), &[sig]).unwrap(),
        TransactionOutcome::PendingIndexing {
            signature: sig,
            slot: SLOT,
        }
    );
    assert!(wallet.state().reserved_nullifiers().contains(&[0x55; 32]));
    assert!(matches!(
        wallet.cancel(pool_tx.id()),
        Err(WalletError::InvalidPendingState(_))
    ));

    // Once indexer catches up to SLOT, reconcile finishes without needing RPC history again.
    backend
        .state()
        .indexed_by_sig
        .insert(sig, indexed_response(SLOT, SLOT, sig));
    assert_eq!(
        wallet.reconcile(pool_tx.id()).unwrap(),
        TransactionOutcome::Indexed {
            signature: sig,
            slot: SLOT,
        }
    );
    assert!(wallet.state().reserved_nullifiers().is_empty());
}

#[test]
fn external_signing_partial_full_and_stateless_signature_reconciliation() {
    let owner = Keypair::new();
    let sponsor = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&owner, &backend);

    // Two-signer transaction: sponsor pays fees, owner signs partially -> External state.
    let pending = prepare_reserved_tx(
        &wallet,
        sponsor.pubkey(),
        Some(owner.pubkey()),
        vec![[0x66; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 2_000,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let msg = pending.message_bytes();
    let owner_sig = owner.sign_message(&msg);
    let sponsor_sig = sponsor.sign_message(&msg);

    // Duplicate or non-signer signatures fail and keep Prepared.
    assert_eq!(
        wallet.signed_transaction(
            pending.id(),
            &[(owner.pubkey(), owner_sig), (owner.pubkey(), owner_sig)]
        ),
        Err(WalletError::SignatureInvalid)
    );
    let stranger = Keypair::new();
    assert_eq!(
        wallet.signed_transaction(
            pending.id(),
            &[(stranger.pubkey(), stranger.sign_message(&msg))]
        ),
        Err(WalletError::SignatureInvalid)
    );

    // Partial signing (owner only) exports wire with empty fee-payer slot and moves to External.
    let wire = wallet
        .signed_transaction(pending.id(), &[(owner.pubkey(), owner_sig)])
        .unwrap();
    let decoded: VersionedTransaction = wincode::deserialize(&wire).unwrap();
    assert_eq!(decoded.signatures, [Signature::default(), owner_sig]);
    assert!(matches!(
        wallet.cancel(pending.id()),
        Err(WalletError::InvalidPendingState(_))
    ));
    assert!(matches!(
        wallet.submit(pending.id(), &[sponsor_sig, owner_sig]),
        Err(WalletError::InvalidPendingState(_))
    ));
    assert!(matches!(
        wallet.reconcile(pending.id()),
        Err(WalletError::InvalidPendingState(_))
    ));

    // Reconciling External rejects a signature not made by the fee payer over the message.
    assert_eq!(
        wallet.reconcile(ReconcileTarget::External {
            id: pending.id(),
            signature: owner_sig,
        }),
        Err(WalletError::SignatureInvalid)
    );

    // Sponsor broadcasts and confirms; ReconcileTarget::External settles and frees reservation.
    {
        let mut state = backend.state();
        state
            .history_statuses
            .entry(sponsor_sig)
            .or_default()
            .push_back(Ok(Some(confirmed_status(SLOT, None))));
        state
            .indexed_by_sig
            .insert(sponsor_sig, indexed_response(SLOT, SLOT, sponsor_sig));
    }
    assert_eq!(
        wallet
            .reconcile(ReconcileTarget::External {
                id: pending.id(),
                signature: sponsor_sig,
            })
            .unwrap(),
        TransactionOutcome::Indexed {
            signature: sponsor_sig,
            slot: SLOT,
        }
    );
    assert!(wallet.state().reserved_nullifiers().is_empty());

    // Stateless post-restart reconciliation by raw signature works directly.
    assert_eq!(
        wallet
            .reconcile(ReconcileTarget::Signature {
                signature: sponsor_sig,
                last_valid_block_height: Some(0),
                needs_indexing: true,
            })
            .unwrap(),
        TransactionOutcome::Indexed {
            signature: sponsor_sig,
            slot: SLOT,
        }
    );
}

#[test]
fn submitting_guard_transitions_to_submitted_on_panic() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);

    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x77; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 500,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let sig = signer.sign_message(&pending.message_bytes());
    backend.state().send_results.push_back(SendBehavior::Panic);

    // Blocking RPC panic is caught on the client pool and treated as an unknown outcome,
    // leaving the entry in Submitted with its reservation intact.
    let outcome = wallet.submit(pending.id(), &[sig]).unwrap();
    assert!(matches!(outcome, TransactionOutcome::Unknown { .. }));
    assert!(wallet.state().reserved_nullifiers().contains(&[0x77; 32]));
    assert!(matches!(
        wallet.state().pending.get(&pending.id()).unwrap().state,
        PendingState::Submitted { signature, .. } if signature == sig
    ));

    // Reconcile recovers once RPC confirms + indexer indexes it.
    {
        let mut state = backend.state();
        state
            .history_statuses
            .entry(sig)
            .or_default()
            .push_back(Ok(Some(confirmed_status(SLOT, None))));
        state
            .indexed_by_sig
            .insert(sig, indexed_response(SLOT, SLOT, sig));
    }
    assert_eq!(
        wallet.reconcile(pending.id()).unwrap(),
        TransactionOutcome::Indexed {
            signature: sig,
            slot: SLOT,
        }
    );
    assert!(wallet.state().reserved_nullifiers().is_empty());

    // Direct unwind test for SubmittingGuard: dropping without disarm transitions Submitting -> Submitted.
    let direct = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![[0x79; 32]],
        Operation::Merge {
            mint: SOL_MINT,
            amount: 500,
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    wallet.state().pending.get_mut(&direct.id()).unwrap().state = PendingState::Submitting;
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _guard = crate::pending::SubmittingGuard::new(
            &wallet,
            direct.id(),
            sig,
            LAST_VALID_BLOCK_HEIGHT,
        );
        panic!("simulated unwind");
    }));
    assert!(unwound.is_err());
    assert!(matches!(
        wallet.state().pending.get(&direct.id()).unwrap().state,
        PendingState::Submitted { signature, .. } if signature == sig
    ));
    assert!(wallet.state().reserved_nullifiers().contains(&[0x79; 32]));

    // Also verify PreparingGuard removes entry on drop without disarm.
    let id = wallet.state().begin_preparing(wallet.id, vec![[0x88; 32]]);
    {
        let _guard = PreparingGuard::new(&wallet, id);
        assert!(wallet.state().reserved_nullifiers().contains(&[0x88; 32]));
    }
    assert!(!wallet.state().reserved_nullifiers().contains(&[0x88; 32]));
}

#[test]
fn api_key_query_parameters_are_redacted_from_client_errors() {
    let raw =
        "https://rpc.example/?api-key=super-secret&other=1 failed (https://ix/?api-key=second)";
    let masked = redact_api_keys(raw);
    assert!(!masked.contains("super-secret"), "{masked}");
    assert!(!masked.contains("second"), "{masked}");
    assert!(masked.contains("api-key=redacted&other=1"), "{masked}");
    assert!(masked.contains("api-key=redacted)"), "{masked}");

    let err: WalletError = ClientError::Rpc(raw.to_string()).into();
    let WalletError::Client { message } = err else {
        panic!("expected Client error");
    };
    assert!(!message.contains("super-secret"));
    assert!(!message.contains("second"));
}

#[test]
fn wallet_new_rejects_mismatched_nullifier_key() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let keys = LocalShieldedKeys::new(
        wallet.shielded_address(),
        vec![wallet.keys.viewing_key().clone()],
        NullifierKey::from_secret([42; 31]),
    )
    .unwrap();
    let client = SprClient::with_prover(backend.clone(), backend.clone(), backend.clone());
    assert_eq!(
        Wallet::new(signer.pubkey(), keys, client).err(),
        Some(WalletError::InvalidWalletKeys)
    );
}

#[test]
fn export_and_import_preserve_retired_viewing_keys() {
    use spr_transaction::keys::ShieldedKeys;

    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let new_view = ViewingKey::new();
    let keys = LocalShieldedKeys::new(
        ShieldedAddress {
            viewing_pubkey: new_view.pubkey(),
            ..wallet.shielded_address()
        },
        vec![new_view, wallet.keys.viewing_key().clone()],
        wallet.keys.nullifier_key().clone(),
    )
    .unwrap();
    let client = || SprClient::with_prover(backend.clone(), backend.clone(), backend.clone());
    let rotated = Wallet::new(signer.pubkey(), keys, client()).unwrap();
    let exported = rotated.export_keys();
    assert_eq!(exported.retired_viewing_private_keys.len(), 1);
    assert!(format!("{exported:?}").contains("<1 redacted>"));
    let reopened = Wallet::from_keys(signer.pubkey(), exported, client()).unwrap();
    assert_eq!(
        rotated.keys.viewing_public_keys(),
        reopened.keys.viewing_public_keys()
    );
}

#[test]
fn concurrent_prepare_rescans_when_reservation_settles_mid_scan() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = Arc::new(open_wallet(&signer, &backend));
    let n = add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, 1, 1);
    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![n],
        Operation::Spend {
            mint: SOL_MINT,
            payments: vec![],
            created_token_accounts: vec![],
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let sig = signer.sign_message(&pending.message_bytes());
    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    backend.state().pause_read = Some((Arc::clone(&entered), Arc::clone(&resume)));

    let w = Arc::clone(&wallet);
    let thread = std::thread::spawn(move || {
        w.prepare_spend(
            None,
            vec![Payment::Public {
                recipient: Pubkey::new_unique(),
                amount: 100,
            }],
            None,
            None,
        )
    });
    entered.wait();

    // First spend confirms & indexes while second spend's scan is paused.
    backend.state().slot = SLOT + 1;
    backend.state().encrypted_utxos.clear();
    backend
        .state()
        .indexed_by_sig
        .insert(sig, indexed_response(SLOT + 1, SLOT + 1, sig));
    assert!(wallet.submit(pending.id(), &[sig]).unwrap().is_final());
    backend.state().prover_hook = Some(Arc::new(|_| {
        Err(ClientError::Rpc(
            "reached prover with spent input".to_string(),
        ))
    }));
    resume.wait();

    let err = thread.join().unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            WalletError::UtxosReserved { .. } | WalletError::InsufficientPrivateBalance { .. }
        ),
        "{err:?}"
    );
}

#[test]
fn submit_does_not_treat_processed_only_status_as_confirmed() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let reg = wallet
        .prepare_registration(false, None, None)
        .unwrap()
        .unwrap();
    let sig = signer.sign_message(&reg.message_bytes());
    backend
        .state()
        .send_results
        .push_back(SendBehavior::Ok(processed_status(SLOT)));

    let outcome = wallet.submit(reg.id(), &[sig]).unwrap();
    assert!(!outcome.is_final(), "{outcome:?}");
    assert!(matches!(outcome, TransactionOutcome::Unknown { .. }));
    assert!(matches!(
        wallet.state().pending.get(&reg.id()).unwrap().state,
        PendingState::Submitted { signature, .. } if signature == sig
    ));
}

#[test]
fn signature_recovery_distinguishes_non_pool_from_shielded_pool_transactions() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let reg = wallet
        .prepare_registration(false, None, None)
        .unwrap()
        .unwrap();
    let sig = signer.sign_message(&reg.message_bytes());
    drop(wallet);

    // Reopen fresh wallet (simulating restart) and reconcile with RPC confirmed status only.
    let wallet = open_wallet(&signer, &backend);
    backend
        .state()
        .history_statuses
        .entry(sig)
        .or_default()
        .push_back(Ok(Some(confirmed_status(SLOT, None))));

    // Non-pool transaction (Registration/Merging) settles immediately to Confirmed.
    assert_eq!(
        wallet
            .reconcile(ReconcileTarget::Signature {
                signature: sig,
                last_valid_block_height: None,
                needs_indexing: false,
            })
            .unwrap(),
        TransactionOutcome::Confirmed {
            signature: sig,
            slot: SLOT,
        }
    );

    // Shielded-pool transaction still waits for indexer persistence.
    assert_eq!(
        wallet
            .reconcile(ReconcileTarget::Signature {
                signature: sig,
                last_valid_block_height: None,
                needs_indexing: true,
            })
            .unwrap(),
        TransactionOutcome::PendingIndexing {
            signature: sig,
            slot: SLOT,
        }
    );
}

#[test]
fn unattested_spend_between_v1_and_v2_size_boundaries_reaches_prover() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    for seed in 1..=40 {
        add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, seed, 1);
    }
    let scan = wallet.scan().unwrap();
    let inputs: Vec<_> = scan.spendable_utxos().into_iter().cloned().collect();
    let payer = Keypair::new().pubkey();
    let payments: Vec<_> = (0..10)
        .map(|_| Payment::Public {
            recipient: Pubkey::new_unique(),
            amount: 3_901,
        })
        .collect();
    let mut tx =
        spr_transaction::instructions::transact::ConfidentialTransaction::new(inputs, payer)
            .unwrap();
    let mut settlements = Vec::new();
    for payment in &payments {
        settlements.push(
            tx.withdraw_to(SOL_MINT, payment.amount(), payment.recipient(), None)
                .unwrap(),
        );
    }
    let signed = spr_client::SignedPrivateTransaction {
        transaction: tx.encrypt(&wallet.keys).unwrap(),
        settlement_transfers: settlements,
    };
    let sub = spr_client::Submission::new(&signed, payer, wallet.keys.nullifier_key());
    let size = |attested: bool| {
        let mut proof = spr_client::InstructionProof::placeholder(
            spr_interface::instruction::instruction_data::transact::TransactProof::zeroed(),
        );
        if !attested {
            proof.attestation = None;
        }
        let solana_message::VersionedMessage::V1(v1) = sub
            .placeholder_message(wallet.client.compute_budget(), proof)
            .unwrap()
        else {
            panic!("expected v1 message");
        };
        spr_client::TransactionSize::of(&v1).unwrap()
    };
    let v1 = size(false);
    let v2 = size(true);
    assert!(v1.fits() && !v2.fits(), "v1={v1:?}, v2={v2:?}");

    // Custom/unattested prover omits attestation in pre-prove sizing, so the 4,062-byte tx
    // reaches proof verification instead of failing early with TransactionTooLarge.
    let err = wallet
        .prepare_spend(None, payments, Some(payer), None)
        .unwrap_err();
    assert_eq!(err, WalletError::ProofInvalid, "v1={v1:?}, v2={v2:?}");
}

#[test]
fn exact_balance_sixteen_output_spend_does_not_require_merge() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let friend = Keypair::new();
    let recipient = open_wallet(&friend, &backend);
    register_user(
        &backend,
        friend.pubkey(),
        &recipient.shielded_address(),
        false,
        true,
    );
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_600, 1, 1);

    let payments: Vec<_> = (0..16)
        .map(|_| Payment::Private {
            recipient: friend.pubkey(),
            amount: 100,
        })
        .collect();
    // Exact balance (1600 == 16 * 100) needs no change output -> fits 1x16 shape -> reaches prover.
    let err = wallet
        .prepare_spend(None, payments, None, None)
        .unwrap_err();
    assert_eq!(err, WalletError::ProofInvalid);

    // Non-exact balance across 16 private outputs requires a 17th change output -> TransactionTooLarge.
    let non_exact: Vec<_> = (0..16)
        .map(|_| Payment::Private {
            recipient: friend.pubkey(),
            amount: 99,
        })
        .collect();
    let err = wallet
        .prepare_spend(None, non_exact, None, None)
        .unwrap_err();
    assert_eq!(err, WalletError::TransactionTooLarge);
}

#[test]
fn max_spendable_includes_exact_balance_spends() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_600, 1, 1);
    assert_eq!(wallet.scan().unwrap().max_spendable(SOL_MINT, 16), 1_600);
}

#[test]
fn larger_unrelated_utxo_does_not_break_exact_spend() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let friend = Keypair::new();
    let recipient = open_wallet(&friend, &backend);
    register_user(
        &backend,
        friend.pubkey(),
        &recipient.shielded_address(),
        false,
        true,
    );
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_600, 1, 1);
    let payments: Vec<_> = (0..16)
        .map(|_| Payment::Private {
            recipient: friend.pubkey(),
            amount: 100,
        })
        .collect();
    let prepare = || {
        wallet
            .prepare_spend(None, payments.clone(), None, None)
            .unwrap_err()
    };
    assert_eq!(prepare(), WalletError::ProofInvalid);
    // Receiving a larger UTXO must not break the existing exact-match spend.
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 2_000, 2, 2);
    assert_eq!(prepare(), WalletError::ProofInvalid);
}

#[test]
fn scan_does_not_show_utxo_reserved_and_settled_during_read() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = Arc::new(open_wallet(&signer, &backend));
    let n = add_deposit_utxo(&backend, &wallet, Mint::SOL, 1_000, 1, 1);
    let entered = Arc::new(Barrier::new(2));
    let resume = Arc::new(Barrier::new(2));
    backend.state().pause_read = Some((Arc::clone(&entered), Arc::clone(&resume)));

    let reader = Arc::clone(&wallet);
    let thread = std::thread::spawn(move || reader.scan().unwrap());
    entered.wait();

    // Reserve, submit, and settle the UTXO entirely while the read is paused.
    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![n],
        Operation::Spend {
            mint: SOL_MINT,
            payments: vec![],
            created_token_accounts: vec![],
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let sig = signer.sign_message(&pending.message_bytes());
    backend.state().slot = SLOT + 1;
    backend.state().encrypted_utxos.clear();
    backend
        .state()
        .indexed_by_sig
        .insert(sig, indexed_response(SLOT + 1, SLOT + 1, sig));
    let result = wallet.submit(pending.id(), &[sig]);
    resume.wait();

    assert!(result.unwrap().is_final());
    let scan = thread.join().unwrap();
    assert_eq!(wallet.scan().unwrap().spendable_utxos().len(), 0);
    assert_eq!(scan.spendable_utxos().len(), 0);
}

#[test]
fn exact_pair_survives_an_unrelated_deposit() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let friend = Keypair::new();
    let recipient = open_wallet(&friend, &backend);
    register_user(
        &backend,
        friend.pubkey(),
        &recipient.shielded_address(),
        false,
        true,
    );
    let payments: Vec<_> = (0..16)
        .map(|_| Payment::Private {
            recipient: friend.pubkey(),
            amount: 100,
        })
        .collect();
    let prepare = || {
        wallet
            .prepare_spend(None, payments.clone(), None, None)
            .unwrap_err()
    };
    for (i, amount) in [
        810, 790, 110, 120, 130, 140, 150, 160, 170, 180, 190, 200, 210, 220,
    ]
    .into_iter()
    .enumerate()
    {
        add_deposit_utxo(&backend, &wallet, Mint::SOL, amount, (i + 1) as u8, 1);
    }
    assert_eq!(prepare(), WalletError::ProofInvalid);
    add_deposit_utxo(&backend, &wallet, Mint::SOL, 811, 15, 2);
    assert_eq!(prepare(), WalletError::ProofInvalid);
}

#[test]
fn exact_spend_distinguishes_reserved_funds_from_shortfall() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let friend = Keypair::new();
    let recipient = open_wallet(&friend, &backend);
    register_user(
        &backend,
        friend.pubkey(),
        &recipient.shielded_address(),
        false,
        true,
    );
    let payments: Vec<_> = (0..8)
        .map(|_| Payment::Private {
            recipient: friend.pubkey(),
            amount: 100,
        })
        .collect();
    let prepare = || {
        wallet
            .prepare_spend(None, payments.clone(), None, None)
            .unwrap_err()
    };
    let nullifiers: Vec<_> = (1..=10)
        .map(|seed| add_deposit_utxo(&backend, &wallet, Mint::SOL, 80, seed, 1))
        .collect();
    let pending = prepare_reserved_tx(
        &wallet,
        signer.pubkey(),
        None,
        vec![nullifiers[0]],
        Operation::Spend {
            mint: SOL_MINT,
            payments: vec![],
            created_token_accounts: vec![],
        },
        LAST_VALID_BLOCK_HEIGHT,
    );
    let held = prepare();
    wallet.cancel(pending.id()).unwrap();
    assert_eq!(prepare(), WalletError::ProofInvalid);
    assert_eq!(held, WalletError::UtxosReserved { amount: 800 });
}

#[test]
fn max_spendable_uses_compatible_trees_for_exact_spend() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let friend = Keypair::new();
    let recipient = open_wallet(&friend, &backend);
    register_user(
        &backend,
        friend.pubkey(),
        &recipient.shielded_address(),
        false,
        true,
    );
    for (seed, (amount, tree)) in [(800, 0), (700, 1), (600, 2), (500, 0)]
        .into_iter()
        .enumerate()
    {
        add_deposit_on_tree(
            &backend,
            &wallet,
            Mint::SOL,
            amount,
            (seed + 1) as u8,
            1,
            tree,
        );
    }
    let scan = wallet.scan().unwrap();
    let payments: Vec<_> = (0..16)
        .map(|_| Payment::Private {
            recipient: friend.pubkey(),
            amount: 125,
        })
        .collect();
    let err = wallet
        .prepare_spend(None, payments, None, None)
        .unwrap_err();
    assert_eq!(err, WalletError::ProofInvalid);
    assert_eq!(scan.max_spendable(SOL_MINT, 16), 2_000);
}

#[test]
fn multi_tree_spend_with_change_uses_the_same_pair_as_the_reported_limit() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let recipient = Keypair::new();
    let friend = open_wallet(&recipient, &backend);
    register_user(
        &backend,
        recipient.pubkey(),
        &friend.shielded_address(),
        false,
        true,
    );
    for (seed, (amount, tree)) in [(800, 0), (700, 1), (500, 0)].into_iter().enumerate() {
        add_deposit_on_tree(
            &backend,
            &wallet,
            Mint::SOL,
            amount,
            (seed + 1) as u8,
            1,
            tree,
        );
    }
    let prepare = |amount| {
        wallet
            .prepare_spend(
                None,
                vec![Payment::Private {
                    recipient: recipient.pubkey(),
                    amount,
                }],
                None,
                None,
            )
            .unwrap_err()
    };

    assert_eq!(prepare(1_950), WalletError::ProofInvalid);
    add_deposit_on_tree(&backend, &wallet, Mint::SOL, 600, 4, 2, 2);
    assert_eq!(wallet.scan().unwrap().max_spendable(SOL_MINT, 1), 2_000);
    assert_eq!(prepare(2_000), WalletError::ProofInvalid);
    assert_eq!(prepare(1_950), WalletError::ProofInvalid);
}

#[test]
fn reported_maximum_can_be_selected_by_the_transaction_crate() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    for (seed, (amount, tree)) in [(800, 0), (700, 1), (600, 2), (500, 0)]
        .into_iter()
        .enumerate()
    {
        add_deposit_on_tree(
            &backend,
            &wallet,
            Mint::SOL,
            amount,
            (seed + 1) as u8,
            1,
            tree,
        );
    }
    let scan = wallet.scan().unwrap();
    let empty = std::collections::HashSet::new();
    let maximum =
        spr_transaction::max_spendable_amount(scan.raw.spendable.utxos(), SOL_MINT, &empty, 3);
    assert_eq!(maximum, 2_000);
    let inputs = spr_transaction::select_spend_with_limit(
        scan.raw.spendable.utxos(),
        SOL_MINT,
        maximum,
        &empty,
        3,
    )
    .unwrap();
    assert_eq!(inputs.iter().map(|u| u.utxo.amount).sum::<u64>(), maximum);
}

#[test]
fn reported_maximum_survives_a_larger_input_on_a_third_tree() {
    let signer = Keypair::new();
    let backend = MockBackend::new();
    let wallet = open_wallet(&signer, &backend);
    let recipient = Keypair::new();
    let friend = open_wallet(&recipient, &backend);
    register_user(
        &backend,
        recipient.pubkey(),
        &friend.shielded_address(),
        false,
        true,
    );
    for seed in 1..=8 {
        let tree = if seed <= 4 { 1 } else { 2 };
        add_deposit_on_tree(&backend, &wallet, Mint::SOL, 800, seed, 1, tree);
    }
    for i in 0..10u8 {
        add_deposit_on_tree(
            &backend,
            &wallet,
            Mint::SOL,
            750 - 10 * u64::from(i),
            9 + i,
            1,
            1,
        );
    }
    let prepare_max = || {
        let max = wallet.scan().unwrap().max_spendable(SOL_MINT, 16);
        assert_eq!(max, 6_400);
        let payments = vec![
            Payment::Private {
                recipient: recipient.pubkey(),
                amount: max / 16,
            };
            16
        ];
        wallet
            .prepare_spend(None, payments, None, None)
            .unwrap_err()
    };
    assert_eq!(prepare_max(), WalletError::ProofInvalid);
    add_deposit_on_tree(&backend, &wallet, Mint::SOL, 801, 19, 2, 0);
    assert_eq!(prepare_max(), WalletError::ProofInvalid);
}
