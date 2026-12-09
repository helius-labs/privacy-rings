use shielded_pool_tests::support::{
    fixtures::Pool,
    public_withdraw::{send, Deposited, Trees},
};
use solana_keypair::Keypair;
use solana_signer::Signer;
use spr_program::instruction::PublicWithdrawSettlement;
use spr_tree::TreeAccount;

/// The payer funds the nullifier PDA, so a withdrawal does not depend on the
/// tree holding lamports above its rent minimum and the fees it owes.
#[test]
fn withdrawal_succeeds_when_the_tree_has_no_spare_lamports() {
    let mut pool = Pool::initialized();
    let mut trees = Trees::new();
    let deposited = Deposited::sol(&mut pool, 2_000_000, &mut trees);
    let recipient = Keypair::new().pubkey();
    pool.rpc.airdrop(&recipient, 1_000_000).unwrap();
    let payer = pool.funded_signer(1_000_000_000);

    let mut tree_account = pool.rpc.svm.get_account(&pool.tree).unwrap();
    let rent_minimum = pool
        .rpc
        .svm
        .minimum_balance_for_rent_exemption(tree_account.data.len());
    let fee_balance = TreeAccount::from_bytes(&mut tree_account.data, pool.tree.to_bytes())
        .unwrap()
        .fee_balance();
    tree_account.lamports = rent_minimum + fee_balance;
    pool.rpc.svm.set_account(pool.tree, tree_account).unwrap();

    let instruction = deposited
        .withdraw(
            &pool,
            &trees,
            &payer,
            PublicWithdrawSettlement::Sol { recipient },
        )
        .instruction();
    send(&mut pool.rpc, &payer, &deposited.owner, instruction)
        .expect("public_withdraw with no spare tree lamports");

    assert_eq!(pool.rpc.svm.get_balance(&recipient).unwrap(), 3_000_000);
}
