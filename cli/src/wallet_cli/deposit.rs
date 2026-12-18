use anyhow::{Context, Result};
use solana_signer::Signer;
use spr_client::{
    user_registry::resolve_registered_address, DepositEntry, DepositRequest, DepositSource, Rpc,
    SolanaRpc, SprIndexer,
};
use spr_transaction::Address;

use super::{
    material::load_sender_from_resolved_sync,
    resolve::get_network_with_config,
    sync::wait_for_indexed_utxo,
    transaction::maybe_airdrop,
    util::{
        configured_spl_token_account, ensure_positive, format_address, parse_address, parse_pubkey,
        resolve_spl_token_program,
    },
};
use crate::{args::DepositOptions, cli_config::CliConfigFile};

pub(crate) fn run_deposit(opts: DepositOptions) -> Result<()> {
    ensure_positive(opts.amount)?;
    let asset = parse_address(&opts.mint)?;
    let config = CliConfigFile::load()?;
    let spl_token_account = configured_spl_token_account(&config, asset)?;
    let network = get_network_with_config(&opts.network, &config)?;
    let mut rpc = SolanaRpc::new(network.sync.rpc_url.clone());
    let indexer = SprIndexer::new(network.sync.indexer_url.clone());
    let material = load_sender_from_resolved_sync(&network.sync)?;
    maybe_airdrop(&mut rpc, &material, network.airdrop_lamports)?;
    let tree = network.tree;
    let recipient_pubkey = opts
        .to
        .as_deref()
        .map(parse_pubkey)
        .transpose()?
        .unwrap_or_else(|| material.funding.pubkey());
    let recipient = resolve_registered_address(&rpc, recipient_pubkey)?;
    let source = if asset == spr_transaction::SOL_MINT {
        DepositSource::Sol
    } else {
        let mint = solana_pubkey::Pubkey::new_from_array(asset.to_bytes());
        DepositSource::Spl {
            mint,
            token_program: resolve_spl_token_program(&rpc, &mint)?,
            token_account: Some(spl_token_account.context("SPL deposit needs a token account")?),
            create_interface: false,
        }
    };
    let entries = [DepositEntry {
        source,
        amount: opts.amount,
        memo: None,
    }];
    let request = DepositRequest {
        recipient: &recipient.address,
        depositor: material.funding.pubkey(),
        tree,
        entries: &entries,
    };
    // Wallet scans discover default-ring outputs by the recipient's signing key.
    let view_tag = recipient.address.confidential_view_tag()?;
    let signature = rpc.create_and_send_transaction(
        &request.instructions()?,
        Address::new_from_array(material.funding.pubkey().to_bytes()),
        &[&material.funding],
        request.compute_budget(),
    )?;
    let indexed = wait_for_indexed_utxo(&indexer, view_tag, signature)?;
    println!(
        "ok deposit amount={} mint={} to={} utxo_hash={} signature={}",
        opts.amount,
        format_address(asset),
        recipient_pubkey,
        hex::encode(indexed.output_slot.output_context.hash),
        signature
    );
    Ok(())
}
