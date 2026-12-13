use std::env;

use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::{ComputeBudgetConfig, Rpc, SolanaRpc};
use spr_interface::{
    pda, SPL_TOKEN_INITIALIZE_MINT2_DISCRIMINATOR, SPL_TOKEN_MINT_ACCOUNT_LEN,
    SPL_TOKEN_MINT_TO_DISCRIMINATOR, SPL_TOKEN_PROGRAM_ID,
};
use spr_program::instruction::CreateAssociatedTokenAccount;
use spr_wallet::{ActivityKind, MintConfig, Operation, Wallet, WalletConfig};

use crate::support::*;

const TOKEN_DEPOSIT: u64 = 5_000_000;
const TOKEN_TRANSFER: u64 = 2_000_000;
const TOKEN_WITHDRAWAL: u64 = 1_000_000;
/// The application's fee on the token withdrawal: a private output to the
/// sender's wallet, as to a registered collector.
const TOKEN_FEE: u64 = 100_000;
/// Tokens sent publicly to an account without a token account, which the
/// spend creates.
const TOKEN_PUBLIC_SEND: u64 = 500_000;
/// The rent of an SPL Token account, which the fee payer of a spend that
/// creates one pays.
const TOKEN_ACCOUNT_RENT: u64 = 2_039_280;

fn send_instructions(
    rpc: &SolanaRpc,
    payer: &Keypair,
    signers: &[&dyn Signer],
    instructions: &[Instruction],
) {
    rpc.create_and_send_transaction(
        instructions,
        Address::new_from_array(payer.pubkey().to_bytes()),
        signers,
        ComputeBudgetConfig::for_instruction_count(instructions.len()),
    )
    .expect("send");
}

/// `ZOLANA_E2E_MINT`, an SPL Token mint `authority` mints, or a new one the
/// shielded pool has not registered yet: its first deposit registers it.
fn test_mint(rpc: &SolanaRpc, authority: &Keypair) -> Pubkey {
    if let Ok(mint) = env::var("ZOLANA_E2E_MINT") {
        return mint.parse().expect("ZOLANA_E2E_MINT is a base58 key");
    }
    let token_program = Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let mint = Keypair::new();
    let rent = rpc
        .get_minimum_balance_for_rent_exemption(SPL_TOKEN_MINT_ACCOUNT_LEN)
        .unwrap();
    // SystemInstruction::CreateAccount: tag, lamports, space, owner.
    let mut create = vec![0u8; 4];
    create.extend_from_slice(&rent.to_le_bytes());
    create.extend_from_slice(&(SPL_TOKEN_MINT_ACCOUNT_LEN as u64).to_le_bytes());
    create.extend_from_slice(&token_program.to_bytes());
    // InitializeMint2: six decimals, `authority` mints, no freeze authority.
    let mut initialize = vec![SPL_TOKEN_INITIALIZE_MINT2_DISCRIMINATOR, 6];
    initialize.extend_from_slice(&authority.pubkey().to_bytes());
    initialize.push(0);
    send_instructions(
        rpc,
        authority,
        &[authority, &mint],
        &[
            Instruction {
                program_id: Pubkey::default(),
                accounts: vec![
                    AccountMeta::new(authority.pubkey(), true),
                    AccountMeta::new(mint.pubkey(), true),
                ],
                data: create,
            },
            Instruction {
                program_id: token_program,
                accounts: vec![AccountMeta::new(mint.pubkey(), false)],
                data: initialize,
            },
        ],
    );
    println!("test mint {}, reuse it with ZOLANA_E2E_MINT", mint.pubkey());
    mint.pubkey()
}

/// `owner`'s associated token account of `mint`, created by `payer` if it
/// is missing.
fn token_account(rpc: &SolanaRpc, payer: &Keypair, owner: Pubkey, mint: Pubkey) -> Pubkey {
    let create = CreateAssociatedTokenAccount {
        payer: payer.pubkey(),
        owner,
        mint,
        token_program: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
    };
    let address = create.address();
    send_instructions(rpc, payer, &[payer], &[create.instruction()]);
    address
}

fn mint_to(rpc: &SolanaRpc, authority: &Keypair, mint: Pubkey, account: Pubkey, amount: u64) {
    let mut data = vec![SPL_TOKEN_MINT_TO_DISCRIMINATOR];
    data.extend_from_slice(&amount.to_le_bytes());
    send_instructions(
        rpc,
        authority,
        &[authority],
        &[Instruction {
            program_id: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(mint, false),
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(authority.pubkey(), true),
            ],
            data,
        }],
    );
}

/// The amount a token account holds: bytes 64..72 of its data.
fn public_tokens(rpc: &SolanaRpc, account: Pubkey) -> u64 {
    let data = rpc
        .get_account(Address::new_from_array(account.to_bytes()))
        .unwrap()
        .expect("token account")
        .data;
    u64::from_le_bytes(data[64..72].try_into().unwrap())
}

#[test]
#[ignore = "needs a Zolana cluster and indexer"]
fn deposits_transfers_and_withdraws_an_spl_token() {
    let sender = account("ZOLANA_E2E_SENDER_SEED");
    let recipient = account("ZOLANA_E2E_RECIPIENT_SEED");
    let mut rpc = SolanaRpc::new(required("ZOLANA_E2E_RPC_URL"));
    for (signer, needed) in [(&sender, FEES + TOKEN_ACCOUNT_RENT), (&recipient, FEES)] {
        if rpc.get_balance(signer.pubkey()).expect("balance") < needed {
            rpc.airdrop(&signer.pubkey(), FUNDING).expect("airdrop");
        }
    }
    let mint = test_mint(&rpc, &sender);
    // A mint the pool has not registered yet, a new one or the demo token on
    // a fresh pool, is registered by its first deposit.
    let new_mint = rpc
        .get_account(pda::spl_asset_registry(&mint))
        .unwrap()
        .is_none();
    let sender_tokens = token_account(&rpc, &sender, sender.pubkey(), mint);
    mint_to(&rpc, &sender, mint, sender_tokens, TOKEN_DEPOSIT);
    let recipient_tokens = token_account(&rpc, &sender, recipient.pubkey(), mint);

    let with_mint = || WalletConfig {
        mints: Some(vec![MintConfig {
            mint: mint.to_string(),
            token_program: Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID).to_string(),
        }]),
        ..config()
    };
    let mut sender_wallet = open_with(&sender, with_mint());
    let mut recipient_wallet = open_with(&recipient, with_mint());
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    let name = mint.to_string();
    let private_tokens = |wallet: &Wallet| wallet.private_balance(Some(name.clone())).unwrap();
    let sender_before = private_tokens(&sender_wallet);
    let recipient_before = private_tokens(&recipient_wallet);

    let pending = sender_wallet
        .prepare_deposit(Some(name.clone()), TOKEN_DEPOSIT, None)
        .unwrap();
    assert_eq!(
        pending.operation(),
        Operation::Deposit {
            mint: Some(name.clone()),
            amount: TOKEN_DEPOSIT,
            creates_spl_interface: new_mint,
        }
    );
    let deposit = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT
    );
    newest_of(
        &sender_wallet,
        &deposit,
        ActivityKind::Deposit,
        Some(&name),
        TOKEN_DEPOSIT,
    );

    let pending = sender_wallet
        .prepare_spend(
            vec![private(&recipient, TOKEN_TRANSFER)],
            Some(name.clone()),
            None,
            None,
        )
        .expect("prove a token transfer");
    let transfer = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER
    );
    assert_eq!(
        private_tokens(&recipient_wallet),
        recipient_before + TOKEN_TRANSFER
    );
    newest_of(
        &recipient_wallet,
        &transfer,
        ActivityKind::Received,
        Some(&name),
        TOKEN_TRANSFER,
    );
    // A wallet given no mints learns the token from the UTXOs it reads.
    let discovered = open_with(&recipient, config())
        .balances()
        .unwrap()
        .into_iter()
        .find(|balance| balance.mint.as_deref() == Some(name.as_str()))
        .expect("the received token is discovered");
    assert_eq!(discovered.amount, recipient_before + TOKEN_TRANSFER);

    // Tokens to the recipient's own token account and the application's fee
    // to the sender's wallet, in one proof.
    let public_before = public_tokens(&rpc, recipient_tokens);
    let pending = recipient_wallet
        .prepare_spend(
            vec![
                public(&recipient, TOKEN_WITHDRAWAL),
                private(&sender, TOKEN_FEE),
            ],
            Some(name.clone()),
            None,
            None,
        )
        .expect("prove a token withdrawal");
    let withdrawal = submit(&recipient_wallet, &[&recipient], pending);
    assert_eq!(
        public_tokens(&rpc, recipient_tokens),
        public_before + TOKEN_WITHDRAWAL
    );
    assert_eq!(
        private_tokens(&recipient_wallet),
        recipient_before + TOKEN_TRANSFER - TOKEN_WITHDRAWAL - TOKEN_FEE
    );
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER + TOKEN_FEE
    );
    newest_of(
        &recipient_wallet,
        &withdrawal,
        ActivityKind::Sent,
        Some(&name),
        TOKEN_WITHDRAWAL + TOKEN_FEE,
    );
    // Tokens to an account that has never held this mint: the spend creates
    // its token account, the sender paying the rent.
    let stranger = Keypair::new();
    let payments = vec![public(&stranger, TOKEN_PUBLIC_SEND)];
    let pending = sender_wallet
        .prepare_spend(payments.clone(), Some(name.clone()), None, None)
        .expect("prove a public token send to an account without a token account");
    assert_eq!(
        pending.operation(),
        Operation::Spend {
            mint: Some(name.clone()),
            payments,
            created_token_accounts: vec![stranger.pubkey().to_string()],
        }
    );
    submit(&sender_wallet, &[&sender], pending);
    let stranger_tokens = pda::associated_token_address_with_program(
        &stranger.pubkey(),
        &mint,
        &Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID),
    );
    assert_eq!(public_tokens(&rpc, stranger_tokens), TOKEN_PUBLIC_SEND);
    assert_eq!(
        private_tokens(&sender_wallet),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER + TOKEN_FEE - TOKEN_PUBLIC_SEND
    );

    // The SOL balance is not touched by token flows.
    assert!(sender_wallet
        .balances()
        .unwrap()
        .iter()
        .any(|balance| balance.mint.as_deref() == Some(name.as_str())));
}
