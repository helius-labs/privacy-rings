//! `DepositRequest`: the pool's proofless deposit as the client builds it,
//! against the instruction builder it wraps. No network and no prover.

use solana_hash::Hash;
use solana_keypair::{Keypair, Signer};
use solana_message::{v1, VersionedMessage};
use solana_pubkey::Pubkey;
use spr_client::{
    prover::witness::WitnessReader, transaction_size, ClientError, ComputeBudgetConfig,
    DepositEntry, DepositRequest, DepositSource, Proof, ProveRequest, Prover, Rpc, SprClient,
};
use spr_instruction::instruction::{
    AssetDeposit, CreateSplInterface, Deposit, DepositAsset, DepositBuildError, DepositSplAccounts,
};
use spr_interface::pda;
use spr_keypair::{ShieldedAddress, ShieldedKeypair};

const LAST_VALID_BLOCK_HEIGHT: u64 = 100;

/// A Solana RPC that names a blockhash and nothing else.
struct Chain;

impl Rpc for Chain {
    fn get_latest_blockhash(&self) -> Result<(Hash, u64), ClientError> {
        Ok((Hash::new_from_array([4; 32]), LAST_VALID_BLOCK_HEIGHT))
    }
}

/// An indexer a deposit never asks.
struct Unasked;

impl Rpc for Unasked {}
impl WitnessReader for Unasked {}

/// A prover a deposit never asks.
struct Unproved;

impl Prover for Unproved {
    fn prove(&self, _: &dyn ProveRequest) -> Result<Proof, ClientError> {
        Err(ClientError::Prover("a deposit needs no proof".into()))
    }
}

fn recipient() -> ShieldedAddress {
    ShieldedKeypair::from_keypair(&Keypair::new())
        .unwrap()
        .shielded_address()
        .unwrap()
}

fn sol(amount: u64) -> DepositEntry {
    DepositEntry {
        source: DepositSource::Sol,
        amount,
        memo: None,
    }
}

#[test]
fn a_deposit_is_the_pools_instruction_tagged_for_the_recipient() {
    let recipient = recipient();
    let depositor = Keypair::new().pubkey();
    let entries = [sol(1_000), sol(250)];
    let request = DepositRequest {
        recipient: &recipient,
        depositor,
        tree: pda::tree(2),
        entries: &entries,
    };

    // One output for each entry, each found by the recipient's scan through
    // its signing key's tag and owned by its owner hash, on the tree named.
    let output = |amount| AssetDeposit {
        asset: DepositAsset::Sol,
        view_tag: recipient.confidential_view_tag().unwrap(),
        owner: recipient.owner_hash().unwrap(),
        amount,
        memo: None,
    };
    let expected = Deposit {
        tree: pda::tree(2),
        depositor,
        deposits: vec![output(1_000), output(250)],
    }
    .instruction()
    .unwrap();
    assert_eq!(request.instructions().unwrap(), [expected]);

    // Nothing to deposit is the instruction builder's refusal.
    let nothing = DepositRequest {
        entries: &[],
        ..request
    };
    assert!(matches!(
        nothing.instructions(),
        Err(ClientError::DepositBuild(DepositBuildError::EmptyBatch))
    ));
}

#[test]
fn a_token_leaves_the_depositors_associated_account_unless_told_another() {
    let recipient = recipient();
    let depositor = Keypair::new().pubkey();
    let mint = Keypair::new().pubkey();
    let token_program = pda::spl_token_program_id();
    let token = |token_account, create_interface| DepositEntry {
        source: DepositSource::Spl {
            mint,
            token_program,
            token_account,
            create_interface,
        },
        amount: 7,
        memo: Some(vec![1, 2, 3]),
    };
    let built = |entry: DepositEntry| {
        DepositRequest {
            recipient: &recipient,
            depositor,
            tree: pda::tree(0),
            entries: &[entry],
        }
        .instructions()
        .unwrap()
    };
    let deposit_from = |user_token| {
        Deposit {
            tree: pda::tree(0),
            depositor,
            deposits: vec![AssetDeposit {
                asset: DepositAsset::Spl(DepositSplAccounts {
                    mint,
                    user_token,
                    token_program,
                }),
                view_tag: recipient.confidential_view_tag().unwrap(),
                owner: recipient.owner_hash().unwrap(),
                amount: 7,
                memo: Some(vec![1, 2, 3]),
            }],
        }
        .instruction()
        .unwrap()
    };
    let associated = pda::associated_token_address_with_program(&depositor, &mint, &token_program);

    assert_eq!(built(token(None, false)), [deposit_from(associated)]);
    let other = Keypair::new().pubkey();
    assert_eq!(built(token(Some(other), false)), [deposit_from(other)]);

    // The first deposit of a mint ever: the pool's interface for it is
    // created first, by the depositor, in the same transaction.
    let create = CreateSplInterface {
        authority: depositor,
        mint,
        token_program,
    }
    .instruction();
    assert_eq!(built(token(None, true)), [create, deposit_from(associated)]);
}

#[test]
fn an_interface_is_created_once_for_a_mint_however_many_entries_ask() {
    let recipient = recipient();
    let depositor = Keypair::new().pubkey();
    let token_program = pda::spl_token_program_id();
    let (first, second) = (Keypair::new().pubkey(), Keypair::new().pubkey());
    let token = |mint, create_interface| DepositEntry {
        source: DepositSource::Spl {
            mint,
            token_program,
            token_account: None,
            create_interface,
        },
        amount: 7,
        memo: None,
    };
    let create = |mint| {
        CreateSplInterface {
            authority: depositor,
            mint,
            token_program,
        }
        .instruction()
    };
    let request = |entries: &[DepositEntry]| {
        let request = DepositRequest {
            recipient: &recipient,
            depositor,
            tree: pda::tree(0),
            entries,
        };
        (
            request.instructions().unwrap(),
            request.compute_budget().cu_limit,
        )
    };
    let default = |instructions| ComputeBudgetConfig::for_instruction_count(instructions).cu_limit;

    // Two outputs of one new mint, both saying it is new: one creation, then
    // the deposit of both. A second creation would fail the transaction on
    // the registration the first made.
    let (instructions, budget) = request(&[token(first, true), token(first, true)]);
    assert_eq!(instructions.len(), 2);
    assert_eq!(instructions[0], create(first));
    // And the budget of two instructions, not three.
    assert_eq!(budget, default(2));

    // Said on one of a mint's entries only, it is still the mint's.
    let (instructions, _) = request(&[token(first, false), token(first, true)]);
    assert_eq!(instructions.len(), 2);
    assert_eq!(instructions[0], create(first));

    // Two new mints are two creations, in the order the entries name them.
    let (instructions, budget) =
        request(&[token(second, true), token(first, true), token(second, true)]);
    assert_eq!(instructions.len(), 3);
    assert_eq!(instructions[..2], [create(second), create(first)]);
    assert_eq!(budget, default(3));
}

#[test]
fn a_deposit_is_given_what_its_outputs_compute() {
    let recipient = recipient();
    let budget = |outputs: usize, create_interface: bool| {
        let mut entries = vec![sol(1); outputs];
        if create_interface {
            entries[0].source = DepositSource::Spl {
                mint: Pubkey::new_from_array([9; 32]),
                token_program: pda::spl_token_program_id(),
                token_account: None,
                create_interface: true,
            };
        }
        DepositRequest {
            recipient: &recipient,
            depositor: Pubkey::new_from_array([8; 32]),
            tree: pda::tree(0),
            entries: &entries,
        }
        .compute_budget()
        .cu_limit
    };

    // What a SOL deposit of that many outputs took, simulated on mainnet.
    // Twenty-seven is the first the default of one instruction does not
    // cover, and thirty-four the last the pool runs at all.
    for (outputs, took) in [
        (1, 37_894),
        (28, 206_756),
        (29, 212_118),
        (30, 218_356),
        (34, 244_307),
    ] {
        let given = budget(outputs, false);
        assert!(given >= took, "{outputs} outputs: {given}");
    }
    assert!(budget(28, false) > 200_000);
    // A deposit the default of one instruction covers keeps it, and an
    // interface created before it is counted as any instruction is.
    let default = |instructions| ComputeBudgetConfig::for_instruction_count(instructions).cu_limit;
    assert_eq!(budget(1, false), default(1));
    assert_eq!(budget(1, true), default(2));
    // Past that the budget grows with the outputs, and stops where the
    // runtime does.
    assert_eq!(budget(50, false), 500_000);
    assert_eq!(budget(50, true), 700_000);
    assert_eq!(budget(255, false), 1_400_000);
}

#[test]
fn a_deposit_message_is_built_for_a_fee_payer_with_its_expiry() {
    let recipient = recipient();
    let depositor = Keypair::new().pubkey();
    let sponsor = Keypair::new().pubkey();
    let entries = vec![sol(1); 50];
    let request = DepositRequest {
        recipient: &recipient,
        depositor,
        tree: pda::tree(0),
        entries: &entries,
    };
    let client = SprClient::with_prover(Chain, Unasked, Unproved).with_priority_fee(5_000);

    let built = client.deposit_message(&request, sponsor).unwrap();

    assert_eq!(built.last_valid_block_height, LAST_VALID_BLOCK_HEIGHT);
    assert_eq!(built.instructions, request.instructions().unwrap());
    assert_eq!(
        built.compute_budget,
        ComputeBudgetConfig::new(500_000).with_priority_fee(5_000)
    );
    assert_eq!(
        built.with_instructions(built.instructions.clone()).unwrap(),
        built
    );
    let VersionedMessage::V1(message) = &built.message else {
        panic!("a version 1 message");
    };
    // The fee payer first, then the depositor: both sign.
    assert_eq!(built.message.header().num_required_signatures, 2);
    assert_eq!(
        built.message.static_account_keys()[..2],
        [sponsor, depositor]
    );
    // The deposit's own compute ceiling, not a spend's, and the client's
    // priority fee.
    assert_eq!(message.config.compute_unit_limit, Some(500_000));
    assert_eq!(message.config.priority_fee, Some(5_000));

    // A depositor that pays its own fee signs once.
    let own = client.deposit_message(&request, depositor).unwrap();
    assert_eq!(own.message.header().num_required_signatures, 1);
}

#[test]
fn oversized_deposits_are_rejected_before_fetching_a_blockhash() {
    let recipient = recipient();
    let depositor = Keypair::new().pubkey();
    let sponsor = Keypair::new().pubkey();
    // `Unasked` fails any RPC call, including `get_latest_blockhash`.
    let client = SprClient::with_prover(Unasked, Unasked, Unproved).with_priority_fee(5_000);

    // One SOL output whose memo pushes the signed v1 transaction past 4,096 bytes.
    let large_memo = [DepositEntry {
        source: DepositSource::Sol,
        amount: 1,
        memo: Some(vec![7u8; 3_630]),
    }];
    let request = DepositRequest {
        recipient: &recipient,
        depositor,
        tree: pda::tree(0),
        entries: &large_memo,
    };
    let expected = transaction_size(
        &sponsor,
        &request.instructions().unwrap(),
        request.compute_budget().with_priority_fee(5_000),
    )
    .unwrap();
    assert!(!expected.fits());
    let err = client.deposit_message(&request, sponsor).unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::TransactionTooLarge {
                bytes,
                max_bytes,
                addresses,
                max_addresses,
            } if bytes == expected.bytes
                && bytes > max_bytes
                && max_bytes == v1::MAX_TRANSACTION_SIZE
                && addresses == expected.addresses
                && max_addresses == usize::from(v1::MAX_ADDRESSES)
        ),
        "unexpected error: {err:?}"
    );

    // Many outputs with short memos also exceed the 4,096-byte ceiling.
    let memo_batch = vec![
        DepositEntry {
            source: DepositSource::Sol,
            amount: 1,
            memo: Some(vec![9u8; 50]),
        };
        30
    ];
    let batch_request = DepositRequest {
        recipient: &recipient,
        depositor,
        tree: pda::tree(0),
        entries: &memo_batch,
    };
    assert!(matches!(
        client.deposit_message(&batch_request, sponsor),
        Err(ClientError::TransactionTooLarge {
            bytes,
            max_bytes,
            ..
        }) if bytes > max_bytes && max_bytes == v1::MAX_TRANSACTION_SIZE
    ));

    // A separate fee payer adds a 64-byte signature: a deposit that fits when
    // self-paid is rejected when sponsored.
    let self_paid = SprClient::with_prover(Chain, Unasked, Unproved).with_priority_fee(5_000);
    let built = self_paid.deposit_message(&request, depositor).unwrap();
    assert_eq!(built.message.header().num_required_signatures, 1);
}
