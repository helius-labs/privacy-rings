# Program Notes

State structs and errors are defined in `program-libs/interface`, never in the
program crate. Read `program-libs/interface/CLAUDE.md` before adding either.

## Pinocchio 0.11 API

This project uses Pinocchio, not Anchor. Key types and idioms:

- `AccountView` (not AccountInfo), `Address` (not Pubkey)
- `account.owned_by(&address)`, `account.is_signer()`, `account.address()`
- `account.try_borrow()` -> `Ref<[u8]>`, `account.try_borrow_mut()` -> `RefMut<[u8]>`
- `Ref::map(data, |d| bytemuck::from_bytes(d))` for zero-copy deserialization
- `Address::find_program_address(seeds, program_id)` -- only on Solana target, needs cfg gate
- `pinocchio::cpi::{Seed, Signer}` -- CPI signing (requires `cpi` feature)
- `pinocchio_system::create_account_with_minimum_balance_signed` -- handles both hot/cold path
- `pinocchio_system::check_id(address)` -- verify system program

## Instruction Module Pattern

**Simple instructions** (close, toggle, single-file):
- Single `.rs` file with `process_<name>_ix` containing parsing, validation, and logic inline
- `#[inline(always)]` for small functions, `#[inline(never)]` for larger ones

**Complex instructions** (create, migrate, execute):
- `mod.rs` -- declares submodules, exports `process_<name>_ix`
- `processor.rs` -- `process_<name>_ix` entry point with inline parsing/validation and business logic
- `init.rs` -- account initialization helpers (optional)
- `verify.rs` -- proof/data verification (optional)
- `apply.rs` -- state mutations during migrations (optional)

**Common structure in processor.rs:**
- Check `accounts.len() >= N`
- Validate signers, system program, PDA derivation (for creation only)
- Parse instruction data via `zero_copy_at()` or manual slicing
- Define `<Name>Accounts` struct for validated account references
- Call state helpers (`create_pda_account`, `State::init`, etc.)

**lib.rs dispatch:**
- Add `pub mod <instruction_name>;` + `use` import
- Add new tag to match: `N => process_<name>_ix(program_id, accounts, data),`

## PDA Helpers

- Account creation helpers should delegate to the Pinocchio system helpers,
  handle both hot path (`lamports == 0`) and cold path (attacker donated
  lamports), and keep signer seed handling local to the creation path.
- `verify_pda(account_key, seeds, program_id) -> Result<u8, ProgramError>` must
  be cfg-gated: use `Address::find_program_address` on Solana target and do not
  pretend host tests can derive it unless a host implementation exists.

## Accounts

1. instructions that transfer lamports take a fee payer account; instructions that do not must not take one
2. no need to verify pda derivation for initialized accounts: checking discriminator and program ownership is enough if access control does not rely on the derivation itself. If access control relies on the derivation, store the bump in the account data or send it in instruction data; account data is cleaner if the account has data
3. Every account that is read or written to must be accessed with a load prefixed function that is defined in a loader.rs file
4. PDA creation must use canonical bumps derived via `find_program_address` (verify_pda), never accept bumps from instruction data for account creation
5. init pattern:
    - must use a param struct with an init method `pub fn init(self, account: &AccountView) -> ProgramResult {`
    - must check that account is not already initialized
    - no program id check necessary; the SVM does not allow writes to an account owned by another program
    - all account struct fields must be initialized
    - account size must match the account struct size exactly
6. Recovery and owner encryption keys
    - the owner needs to sign to add or remove encryption keys other than auditor keys
7. signer checks belong in the processor or in its account validation function (e.g. `<Ix>Accounts::validate_and_parse`), not nested inside other functions
8. closing accounts
    - every account close instruction must have a dedicated rent_recipient
