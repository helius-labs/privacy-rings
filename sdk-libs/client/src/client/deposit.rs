use solana_instruction::Instruction;
use solana_pubkey::Pubkey;
use spr_instruction::instruction::{
    AssetDeposit, CreateSplInterface, Deposit, DepositAsset, DepositSplAccounts,
};
use spr_interface::pda;
use spr_keypair::ShieldedAddress;

use crate::{
    client::{
        AsyncIndexer, AsyncSprClient, BlockingIndexer, BlockingRpc, SprClient, UnsignedMessage,
    },
    error::ClientError,
    rpc::{transaction_size, AsyncRpc, ComputeBudgetConfig, MAX_COMPUTE_UNIT_LIMIT},
};

/// What the pool's `deposit` computes whatever it carries, with room for the
/// settlements of the five assets one deposit can hold. The profiled
/// instruction (`program-tests/shielded-pool/CU_BENCHMARK.md`) takes 37,900
/// units for one SOL output and 39,734 for one of a token, of which an
/// output's own share is about 6,000.
pub const DEPOSIT_CU: u32 = 100_000;

/// What each output of a deposit adds: two Poseidon hashes, its blinding and
/// its leaf. Simulated on mainnet, a SOL deposit took 37,894 units for one
/// output and 244,307 for thirty-four: about 6,250 an output.
pub const DEPOSIT_OUTPUT_CU: u32 = 8_000;

/// Where one entry of a deposit comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepositSource {
    /// The depositor's SOL.
    Sol,
    /// The depositor's tokens of `mint`, which `token_program` owns.
    Spl {
        mint: Pubkey,
        token_program: Pubkey,
        /// The token account they leave: the depositor's associated token
        /// account when `None`.
        token_account: Option<Pubkey>,
        /// Whether the pool's registration and token account for `mint` are
        /// created first, by the depositor, in the same transaction: for the
        /// first deposit of a mint ever. [`fetch_asset_id`](crate::fetch_asset_id)
        /// says whether the pool has registered it. The creation is not
        /// idempotent: set for a mint the pool already registered, it fails
        /// the transaction.
        ///
        /// It is a fact about the mint, not about the entry: set on any
        /// entry of a mint, the interface is created once for the deposit.
        create_interface: bool,
    },
}

/// One output of a deposit: `amount` of an asset, in base units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositEntry {
    pub source: DepositSource,
    pub amount: u64,
    /// Public bytes published with the output.
    pub memo: Option<Vec<u8>>,
}

/// A proofless deposit of `depositor`'s public funds into `recipient`'s
/// private balance. Source, recipient, assets and amounts are public: the
/// deposit rail hides none of them.
///
/// Each entry becomes one UTXO of the recipient's, tagged so that the
/// recipient's scan finds it. Entries of one asset are settled with one
/// transfer.
#[derive(Clone, Debug)]
pub struct DepositRequest<'a> {
    /// Whose private balance the outputs go to. It needs no registration.
    pub recipient: &'a ShieldedAddress,
    /// Whose public funds they come from. It signs the transaction.
    pub depositor: Pubkey,
    /// The tree the outputs are appended to, as its account
    /// ([`pda::tree`](spr_interface::pda::tree) of its id). The pool refuses
    /// a deposit to a tree it has paused, so there is no default here: a
    /// scan's UTXOs carry the id of the newest tree the indexer named
    /// ([`latest_tree_id`](spr_transaction::WalletUtxo::latest_tree_id)), and
    /// the pool's first tree has id 0.
    pub tree: Pubkey,
    pub entries: &'a [DepositEntry],
}

impl DepositRequest<'_> {
    /// The interfaces this deposit creates first, as `(mint, token program)`:
    /// one for each mint an entry asks it for, in the order the entries name
    /// them. Two entries of one mint ask for the same creation, and a second
    /// one would fail the transaction on the registration the first made.
    fn created_interfaces(&self) -> Vec<(Pubkey, Pubkey)> {
        let mut created: Vec<(Pubkey, Pubkey)> = Vec::new();
        for entry in self.entries {
            if let DepositSource::Spl {
                mint,
                token_program,
                create_interface: true,
                ..
            } = entry.source
            {
                if !created.iter().any(|(listed, _)| *listed == mint) {
                    created.push((mint, token_program));
                }
            }
        }
        created
    }

    /// The pool's instructions for this deposit: the creation of each
    /// interface its entries ask for, once a mint, then the one `deposit`.
    /// The depositor signs them.
    pub fn instructions(&self) -> Result<Vec<Instruction>, ClientError> {
        // A wallet's scan finds a default-ring output by the recipient's
        // signing key.
        let view_tag = self.recipient.confidential_view_tag()?;
        let owner = self.recipient.owner_hash()?;
        let mut instructions: Vec<Instruction> = self
            .created_interfaces()
            .into_iter()
            .map(|(mint, token_program)| {
                CreateSplInterface {
                    authority: self.depositor,
                    mint,
                    token_program,
                }
                .instruction()
            })
            .collect();
        let mut deposits = Vec::with_capacity(self.entries.len());
        for entry in self.entries {
            let asset = match entry.source {
                DepositSource::Sol => DepositAsset::Sol,
                DepositSource::Spl {
                    mint,
                    token_program,
                    token_account,
                    ..
                } => DepositAsset::Spl(DepositSplAccounts {
                    mint,
                    user_token: token_account.unwrap_or_else(|| {
                        pda::associated_token_address_with_program(
                            &self.depositor,
                            &mint,
                            &token_program,
                        )
                    }),
                    token_program,
                }),
            };
            deposits.push(AssetDeposit {
                asset,
                view_tag,
                owner,
                amount: entry.amount,
                memo: entry.memo.clone(),
            });
        }
        instructions.push(
            Deposit {
                tree: self.tree,
                depositor: self.depositor,
                deposits,
            }
            .instruction()?,
        );
        Ok(instructions)
    }

    /// What a transaction of [`Self::instructions`] may compute: what a
    /// transaction of that many instructions gets by default, and more when
    /// the outputs need more. One instruction's 200,000 units cover a deposit
    /// of twenty-six SOL outputs, and a message has room for about fifty.
    ///
    /// Compute is not the only bound. Simulated on mainnet, a deposit of
    /// thirty-four SOL outputs runs and one of thirty-five fails in the pool
    /// with an access violation, whatever it is given to compute: the
    /// program's memory, not its budget. Nothing here refuses such a
    /// deposit, since the bound is the program's to move.
    pub fn compute_budget(&self) -> ComputeBudgetConfig {
        let created = self.created_interfaces().len();
        let default = ComputeBudgetConfig::for_instruction_count(created + 1).cu_limit;
        // The instructions before the deposit keep what the default gives
        // each of them.
        let before = ComputeBudgetConfig::for_instruction_count(created).cu_limit;
        let outputs = u32::try_from(self.entries.len()).unwrap_or(u32::MAX);
        let deposit = DEPOSIT_CU.saturating_add(DEPOSIT_OUTPUT_CU.saturating_mul(outputs));
        ComputeBudgetConfig::new(
            default
                .max(before.saturating_add(deposit))
                .min(MAX_COMPUTE_UNIT_LIMIT),
        )
    }
}

impl<R: AsyncRpc, I: AsyncIndexer> AsyncSprClient<R, I> {
    /// The unsigned v1 message of `request`, with `payer` paying the fee, at
    /// a blockhash read now. It needs no proof and no prover. `payer` and the
    /// depositor sign it; they can be one account.
    ///
    /// Its compute ceiling is [`DepositRequest::compute_budget`], not this
    /// client's, which is a spend's. The priority fee is this client's.
    pub async fn deposit_message(
        &self,
        request: &DepositRequest<'_>,
        payer: Pubkey,
    ) -> Result<UnsignedMessage, ClientError> {
        let instructions = request.instructions()?;
        let budget = ComputeBudgetConfig {
            priority_fee_lamports: self.compute_budget().priority_fee_lamports,
            ..request.compute_budget()
        };
        // Reject oversized deposits before asking the RPC for a blockhash.
        transaction_size(&payer, &instructions, budget)?.check_fits()?;
        let blockhash = self.rpc.get_latest_blockhash().await?;
        UnsignedMessage::compile(&payer, instructions, blockhash, budget)
    }
}

impl<R: BlockingRpc, I: BlockingIndexer> SprClient<R, I> {
    /// Blocking counterpart of [`AsyncSprClient::deposit_message`].
    pub fn deposit_message(
        &self,
        request: &DepositRequest<'_>,
        payer: Pubkey,
    ) -> Result<UnsignedMessage, ClientError> {
        self.block_on(self.client.deposit_message(request, payer))
    }
}
