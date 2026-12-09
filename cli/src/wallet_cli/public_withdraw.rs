use anyhow::{bail, Result};
use solana_signer::Signer;
use spr_client::{
    compile_message, sign_transaction, user_registry::fetch_user_record_optional_checked,
    ComputeBudgetConfig, PublicWithdrawRequest, PublicWithdrawSecret, Rpc, SolanaRpc,
    PUBLIC_WITHDRAW_CU_LIMIT,
};
use spr_keypair::ShieldedKeypairTrait;
use spr_program::instruction::{PublicWithdrawSettlement, PublicWithdrawSplAccounts};
use spr_transaction::SOL_MINT;
use spr_user_registry_interface::MergeEncryptionScheme;

use super::{
    resolve::get_network,
    sync::sync_context,
    transaction::{client, maybe_airdrop},
    util::{
        ensure_owner_spl_token_account, format_address, parse_address, parse_hex_array,
        parse_pubkey,
    },
};
use crate::args::PublicWithdrawOptions;

/// Withdraw one default-ring UTXO without a prover, cosigner, or forester.
///
/// Privacy & security warning: permanently publishes the wallet-wide
/// `nullifier_secret` on-chain (`nullifier_pk` does not rotate). It is the only
/// owner-side gate on `merge_transact` and `ring_authority_transact`, lets
/// anyone holding a UTXO blinding track spends, and requires retiring this key
/// afterwards.
pub(crate) fn run_public_withdraw(opts: PublicWithdrawOptions) -> Result<()> {
    if !opts.reveal_nullifier_secret {
        bail!(
            "refusing to publish wallet-wide nullifier_secret on-chain without --reveal-nullifier-secret.\n\
             WARNING: public-withdraw permanently discloses nullifier_secret for every past and future \
             UTXO of this wallet (including ring UTXOs). It is the only owner-side gate on merge_transact \
             and ring_authority_transact, lets anyone with a blinding track spends, and makes all merge \
             outputs decryptable. Retire this key afterwards."
        );
    }

    let asset = parse_address(&opts.mint)?;
    let network = get_network(&opts.network)?;
    let mut rpc = SolanaRpc::new(network.sync.rpc_url.clone());
    let ctx = sync_context(&opts.network.sync, &rpc)?;
    maybe_airdrop(&mut rpc, &ctx.material, network.airdrop_lamports)?;
    let client = client(rpc, &network)?;
    let recipient = parse_pubkey(&opts.to)?;
    let payer = ctx.material.funding.pubkey();

    let has_ring_utxos = ctx
        .spendable
        .utxos()
        .any(|u| u.utxo.ring_program_id.is_some() || u.ring_data_hash.is_some());
    if has_ring_utxos {
        eprintln!(
            "warning: wallet holds policy-ring UTXOs; publishing nullifier_secret removes the \
             owner-side secret gate for ring_authority_transact"
        );
    }
    match fetch_user_record_optional_checked(&client, payer) {
        Ok(Some(record)) if record.merge_encryption != MergeEncryptionScheme::Disabled => {
            eprintln!(
                "warning: wallet has merge_transact enabled; publishing nullifier_secret lets any \
                 party holding a UTXO preimage force-merge outputs of this wallet"
            );
        }
        Ok(_) => {}
        Err(err) => {
            eprintln!(
                "warning: could not check user registry merge_encryption status ({err}); \
                 if merging is enabled, publishing nullifier_secret lets any party holding a \
                 UTXO preimage force-merge outputs of this wallet"
            );
        }
    }

    let target_hash = opts
        .utxo
        .as_deref()
        .map(parse_hex_array::<32>)
        .transpose()?;

    let utxo = ctx
        .spendable
        .utxos()
        .filter(|u| {
            u.utxo.asset.asset == asset
                && u.utxo.amount > 0
                && u.utxo.ring_program_id.is_none()
                && u.ring_data_hash.is_none()
        })
        .filter(|u| target_hash.is_none_or(|h| u.utxo_hash == h))
        .max_by_key(|u| u.utxo.amount)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no matching default-ring spendable UTXO found for mint {}",
                format_address(asset)
            )
        })?;

    eprintln!(
        "warning: executing public-withdraw for utxo={} amount={} mint={}; \
         wallet-wide nullifier_secret will be published on-chain — retire this key afterwards",
        hex::encode(utxo.utxo_hash),
        utxo.utxo.amount,
        format_address(asset),
    );

    let settlement = if asset == SOL_MINT {
        PublicWithdrawSettlement::Sol { recipient }
    } else {
        let Some((recipient_ata, token_program)) =
            ensure_owner_spl_token_account(&client, &ctx.material.funding, recipient, asset)?
        else {
            bail!(
                "failed to resolve recipient ATA for SPL mint {}",
                format_address(asset)
            );
        };
        PublicWithdrawSettlement::Spl(PublicWithdrawSplAccounts {
            mint: solana_pubkey::Pubkey::new_from_array(asset.to_bytes()),
            recipient_token_account: recipient_ata,
            token_program,
        })
    };

    let nullifier_key = ctx.material.keypair.nullifier_key();
    let ix = client.public_withdraw_instruction(PublicWithdrawRequest {
        utxo,
        secret: PublicWithdrawSecret::Wallet(&nullifier_key),
        payer,
        owner: payer,
        settlement,
        indexer_config: None,
    })?;

    let (blockhash, _) = client.get_latest_blockhash()?;
    let message = compile_message(
        &payer,
        &[ix],
        blockhash,
        ComputeBudgetConfig::new(PUBLIC_WITHDRAW_CU_LIMIT),
    )?;
    let tx = sign_transaction(message, &[&ctx.material.funding])?;
    let signature = client.process_transaction(tx)?;
    println!(
        "ok public-withdraw amount={} mint={} to={} utxo={} signature={}",
        utxo.utxo.amount,
        format_address(asset),
        recipient,
        hex::encode(utxo.utxo_hash),
        signature
    );
    Ok(())
}
