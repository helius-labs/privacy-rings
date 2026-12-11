use super::*;

use solana_instruction::Instruction;
use spr_client::{
    ComputeBudgetConfig, HistoryFilters, PublicWithdrawRequest, PublicWithdrawSecret, SprClient,
    PUBLIC_WITHDRAW_CU_LIMIT,
};
use spr_interface::{
    error::ShieldedPoolError, state::SplAssetRegistry, SPL_TOKEN_ACCOUNT_AMOUNT_END,
    SPL_TOKEN_ACCOUNT_AMOUNT_OFFSET,
};
use spr_program::instruction::{AssetDeposit, PublicWithdrawSettlement, PublicWithdrawSplAccounts};
use spr_test_utils::spl::{
    create_mint, create_spl_interface, create_token_account, ensure_asset_counter, mint_to,
};

const SPL_AMOUNT: u64 = 600_000;

/// The validator, Photon and the wallet that owns every UTXO of the test.
struct Env {
    rpc: SolanaRpc,
    indexer: SprIndexer,
    client: SprClient<SolanaRpc, SprIndexer>,
    payer: Keypair,
    tree: Pubkey,
    tree_id: u16,
    owner: ShieldedKeypair,
}

impl Env {
    /// Deposit to the wallet and return the UTXO once Photon serves its
    /// inclusion proof.
    fn deposit(&mut self, deposit: AssetDeposit, asset: Mint) -> TestResult<WalletUtxo> {
        let view_tag = deposit.view_tag;
        let ix = Deposit {
            tree: self.tree,
            depositor: self.payer.pubkey(),
            deposits: vec![deposit],
        }
        .instruction()
        .map_err(|err| anyhow!("deposit instruction: {err}"))?;
        let signature =
            send_transaction(&mut self.rpc, &[ix], &self.payer.pubkey(), &[&self.payer])?;
        let deposited = wait_for_indexed_utxo(&self.indexer, view_tag, signature)
            .output_slot
            .proofless_output()
            .ok_or_else(|| anyhow!("indexed deposit output is not a proofless UTXO"))?;
        let utxo = Utxo {
            owner: self.owner.signing_pubkey(),
            asset,
            amount: deposited.amount,
            blinding: deposited.blinding,
            ring_program_id: None,
            data: Data::default(),
        };
        let nullifier_pubkey = self.owner.nullifier_key.pubkey()?;
        let utxo_hash = utxo.hash(&nullifier_pubkey, &[0u8; 32], &[0u8; 32], self.tree_id)?;
        let tree = Address::new_from_array(self.tree.to_bytes());
        let state = wait_for_merkle_proof(&self.indexer, tree, utxo_hash);
        spr_test_utils::utxo::wallet(
            utxo,
            &self.owner.nullifier_key,
            self.tree_id,
            state.leaf_index,
            None,
            None,
        )
    }

    /// Build the withdrawal through the client, which fetches both proofs from
    /// Photon.
    fn withdrawal(
        &self,
        utxo: &WalletUtxo,
        settlement: PublicWithdrawSettlement,
    ) -> TestResult<Instruction> {
        Ok(self
            .client
            .public_withdraw_instruction(PublicWithdrawRequest {
                utxo,
                secret: PublicWithdrawSecret::Wallet(&self.owner.nullifier_key),
                payer: self.payer.pubkey(),
                owner: self.payer.pubkey(),
                settlement,
                indexer_config: None,
            })?)
    }

    fn send(
        &mut self,
        ix: Instruction,
        cu_limit: u32,
    ) -> Result<Signature, spr_client::ClientError> {
        send_transaction_with_budget(
            &mut self.rpc,
            &[ix],
            &self.payer.pubkey(),
            &[&self.payer],
            ComputeBudgetConfig::new(cu_limit),
        )
    }

    /// Photon reports `signature` as the transaction that spent `nullifier`.
    fn wait_for_indexed_spend(&self, nullifier: [u8; 32], signature: Signature) -> TestResult {
        wait_for("indexed public withdrawal", || {
            let response = self.indexer.get_shielded_transactions_by_nullifiers(
                vec![nullifier],
                None,
                None,
                HistoryFilters::default(),
                None,
            )?;
            Ok(response
                .data
                .into_iter()
                .flat_map(|item| item.events)
                .any(|tx| tx.tx_signature == signature)
                .then_some(()))
        })
    }

    fn token_amount(&self, token_account: &Pubkey) -> TestResult<u64> {
        let account = self
            .rpc
            .get_account(Address::new_from_array(token_account.to_bytes()))?
            .ok_or_else(|| anyhow!("token account {token_account} not found"))?;
        let amount = account
            .data
            .get(SPL_TOKEN_ACCOUNT_AMOUNT_OFFSET..SPL_TOKEN_ACCOUNT_AMOUNT_END)
            .ok_or_else(|| anyhow!("token account {token_account} is too short"))?;
        Ok(u64::from_le_bytes(amount.try_into()?))
    }
}

/// `public_withdraw` against the real program with no prover running: the
/// client builds the instruction from Photon's proofs, the program pays the
/// recipient, Photon indexes the spend, and the chain refuses the same
/// withdrawal a second time.
#[test]
#[serial]
fn public_withdraw_sol_and_spl_through_photon() -> TestResult {
    restart_localnet();
    let rpc_url = spr_test_utils::localnet::localnet_rpc_url();
    let indexer_url = spr_test_utils::localnet::localnet_indexer_url();
    let mut rpc = SolanaRpc::new(rpc_url.clone());
    let LocalnetPool {
        payer,
        authority,
        tree,
        tree_id,
    } = initialize_pool(&mut rpc)?;
    let owner = shielded_ed25519_from_solana(&payer)?;
    let owner_field = owner_hash(&owner.signing_pubkey(), &owner.nullifier_key.pubkey()?)?;
    let mut env = Env {
        rpc,
        indexer: SprIndexer::new(indexer_url.clone()),
        client: SprClient::new(
            SolanaRpc::new(rpc_url),
            SprIndexer::new(indexer_url),
            ProverClient::local(),
        ),
        payer,
        tree,
        tree_id,
        owner,
    };
    let recipient = Keypair::new().pubkey();

    let sol = env.deposit(
        SprProgramTest::sol_shield_data(AMOUNT, owner_field),
        Mint::SOL,
    )?;
    let sol_ix = env.withdrawal(&sol, PublicWithdrawSettlement::Sol { recipient })?;
    let sol_signature = env.send(sol_ix.clone(), PUBLIC_WITHDRAW_CU_LIMIT)?;
    print_signature("public_withdraw sol", &sol_signature);
    assert_eq!(account_lamports(&env.rpc, &recipient)?, AMOUNT);
    env.wait_for_indexed_spend(sol.nullifier, sol_signature)?;

    // No forester runs here, so the nullifier is not in the tree yet and the
    // same non-inclusion proof still verifies; the nullifier queue is what
    // refuses the second spend. A different budget makes this a distinct
    // transaction, not a replay of the first signature.
    let second = env
        .send(sol_ix, PUBLIC_WITHDRAW_CU_LIMIT + 1)
        .expect_err("a second withdrawal of the same UTXO must fail");
    let already_queued = format!(
        "custom program error: {:#x}",
        ShieldedPoolError::NullifierAlreadyQueued as u32
    );
    assert!(
        second.to_string().contains(&already_queued),
        "expected {already_queued}, got: {second}"
    );
    assert_eq!(account_lamports(&env.rpc, &recipient)?, AMOUNT);

    let mint = create_mint(&env.rpc, &env.payer)?;
    ensure_asset_counter(&env.rpc, &authority)?;
    create_spl_interface(&env.rpc, &authority, &mint)?;
    let funding = create_token_account(&env.rpc, &env.payer, &mint, &env.payer.pubkey())?;
    mint_to(&env.rpc, &env.payer, &mint, &funding, SPL_AMOUNT)?;
    let registry = env
        .rpc
        .get_account(Address::new_from_array(
            pda::spl_asset_registry(&mint).to_bytes(),
        ))?
        .ok_or_else(|| anyhow!("asset registry not found"))?;
    let asset = Mint::new(
        Address::new_from_array(mint.to_bytes()),
        SplAssetRegistry::from_account_bytes(&registry.data)
            .map_err(|err| anyhow!("asset registry: {err:?}"))?
            .asset_id,
    );

    let spl = env.deposit(
        SprProgramTest::spl_shield_data(SPL_AMOUNT, owner_field, &mint, &funding),
        asset,
    )?;
    let recipient_token_account = create_token_account(&env.rpc, &env.payer, &mint, &recipient)?;
    let spl_ix = env.withdrawal(
        &spl,
        PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
            mint,
            recipient_token_account,
            token_program: SprProgramTest::token_program_id(),
        }),
    )?;
    let spl_signature = env.send(spl_ix, PUBLIC_WITHDRAW_CU_LIMIT)?;
    print_signature("public_withdraw spl", &spl_signature);
    assert_eq!(env.token_amount(&recipient_token_account)?, SPL_AMOUNT);
    env.wait_for_indexed_spend(spl.nullifier, spl_signature)?;
    Ok(())
}
