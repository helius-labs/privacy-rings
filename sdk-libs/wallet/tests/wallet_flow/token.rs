use std::env;

use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use spr_client::{ComputeBudgetConfig, Rpc, SolanaRpc};
use spr_instruction::instruction::CreateAssociatedTokenAccount;
use spr_interface::{
    pda, SPL_TOKEN_INITIALIZE_MINT2_DISCRIMINATOR, SPL_TOKEN_MINT_ACCOUNT_LEN,
    SPL_TOKEN_MINT_TO_DISCRIMINATOR, SPL_TOKEN_PROGRAM_ID,
};
use spr_wallet::{HistoryKind, Operation};

use crate::support::*;

const TOKEN_DEPOSIT: u64 = 5_000_000;
const TOKEN_TRANSFER: u64 = 2_000_000;
const TOKEN_WITHDRAWAL: u64 = 1_000_000;
const TOKEN_FEE: u64 = 100_000;
const TOKEN_PUBLIC_SEND: u64 = 500_000;
const TOKEN_ACCOUNT_RENT: u64 = 2_039_280;

fn send_instructions(
    rpc: &SolanaRpc,
    payer: &Keypair,
    signers: &[&dyn Signer],
    instructions: &[Instruction],
) {
    rpc.create_and_send_transaction(
        instructions,
        payer.pubkey(),
        signers,
        ComputeBudgetConfig::for_instruction_count(instructions.len()),
    )
    .expect("send");
}

fn test_mint(rpc: &SolanaRpc, authority: &Keypair) -> Pubkey {
    if let Ok(mint) = env::var("ZOLANA_E2E_MINT") {
        return mint.parse().expect("ZOLANA_E2E_MINT is a base58 key");
    }
    let token_program = Pubkey::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let mint = Keypair::new();
    let rent = rpc
        .get_minimum_balance_for_rent_exemption(SPL_TOKEN_MINT_ACCOUNT_LEN)
        .unwrap();
    let mut create = vec![0u8; 4];
    create.extend_from_slice(&rent.to_le_bytes());
    create.extend_from_slice(&(SPL_TOKEN_MINT_ACCOUNT_LEN as u64).to_le_bytes());
    create.extend_from_slice(&token_program.to_bytes());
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

fn public_tokens(rpc: &SolanaRpc, account: Pubkey) -> u64 {
    let data = rpc
        .get_account(account)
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
    let new_mint = rpc
        .get_account(pda::spl_asset_registry(&mint))
        .unwrap()
        .is_none();
    let sender_tokens = token_account(&rpc, &sender, sender.pubkey(), mint);
    mint_to(&rpc, &sender, mint, sender_tokens, TOKEN_DEPOSIT);
    let recipient_tokens = token_account(&rpc, &sender, recipient.pubkey(), mint);

    let sender_wallet = open(&sender);
    let recipient_wallet = open(&recipient);
    register(&sender_wallet, &sender);
    register(&recipient_wallet, &recipient);
    let sender_before = private_balance(&sender_wallet, mint);
    let recipient_before = private_balance(&recipient_wallet, mint);

    let pending = sender_wallet
        .prepare_deposit(Some(mint), TOKEN_DEPOSIT, None)
        .unwrap();
    assert_eq!(
        pending.operation(),
        &Operation::Deposit {
            mint,
            amount: TOKEN_DEPOSIT,
            creates_spl_interface: new_mint,
        }
    );
    let deposit = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(
        private_balance(&sender_wallet, mint),
        sender_before + TOKEN_DEPOSIT
    );
    newest_of(
        &sender_wallet,
        deposit,
        HistoryKind::Deposit,
        mint,
        TOKEN_DEPOSIT,
    );

    let pending = sender_wallet
        .prepare_spend(
            Some(mint),
            vec![private(&recipient, TOKEN_TRANSFER)],
            None,
            None,
        )
        .expect("prove a token transfer");
    let transfer = submit(&sender_wallet, &[&sender], pending);
    assert_eq!(
        private_balance(&sender_wallet, mint),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER
    );
    assert_eq!(
        private_balance(&recipient_wallet, mint),
        recipient_before + TOKEN_TRANSFER
    );
    newest_of(
        &recipient_wallet,
        transfer,
        HistoryKind::Received,
        mint,
        TOKEN_TRANSFER,
    );

    let discovered = open(&recipient)
        .scan()
        .unwrap()
        .balances()
        .into_iter()
        .find(|balance| balance.mint == mint)
        .expect("the received token is discovered");
    assert_eq!(discovered.amount, recipient_before + TOKEN_TRANSFER);

    let public_before = public_tokens(&rpc, recipient_tokens);
    let pending = recipient_wallet
        .prepare_spend(
            Some(mint),
            vec![
                public(&recipient, TOKEN_WITHDRAWAL),
                private(&sender, TOKEN_FEE),
            ],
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
        private_balance(&recipient_wallet, mint),
        recipient_before + TOKEN_TRANSFER - TOKEN_WITHDRAWAL - TOKEN_FEE
    );
    assert_eq!(
        private_balance(&sender_wallet, mint),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER + TOKEN_FEE
    );
    newest_of(
        &recipient_wallet,
        withdrawal,
        HistoryKind::Sent,
        mint,
        TOKEN_WITHDRAWAL + TOKEN_FEE,
    );

    let stranger = Keypair::new();
    let payments = vec![public(&stranger, TOKEN_PUBLIC_SEND)];
    let pending = sender_wallet
        .prepare_spend(Some(mint), payments.clone(), None, None)
        .expect("prove a public token send to an account without a token account");
    assert_eq!(
        pending.operation(),
        &Operation::Spend {
            mint,
            payments,
            created_token_accounts: vec![stranger.pubkey()],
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
        private_balance(&sender_wallet, mint),
        sender_before + TOKEN_DEPOSIT - TOKEN_TRANSFER + TOKEN_FEE - TOKEN_PUBLIC_SEND
    );
}
