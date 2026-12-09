# Interface Crate Notes

## State Struct Pattern

State structs live in `program-libs/interface/src/state/`. Reference:
`ShieldedPoolConfig`.

```rust
#[derive(Debug, Copy, Clone, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct MyState {
    pub discriminator: u8,       // first byte, from interface::state::discriminator constants
    pub field1: [u8; 32],
    pub bump: u8,
}
```

Required methods:
- `const SIZE: usize = core::mem::size_of::<Self>()`
- `const SEED: &[u8] = b"my_seed"` (for PDA-based accounts)
- `from_account_info_checked(account, program_id) -> Result<Ref<Self>, ProgramError>` -- validates owner + length + discriminator
- `init(account, ..fields, bump) -> Result<(), ProgramError>` -- checks `data[0] == 0`, writes discriminator + fields via bytemuck

Add discriminator constant to `program-libs/interface/src/state/discriminator.rs`.

## Error Pattern

All program errors must be defined in the interface crate
(`program-libs/interface/src/error.rs`), including the `From<...> for
ProgramError` conversion. The program crate does not define its own error enum;
it imports `spr_interface::error::ShieldedPoolError`, and clients import the
same definition.

```rust
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[repr(u32)]
pub enum ShieldedPoolError {
    #[error("description")]
    Variant = 7000,
}
```

- The `ProgramError` conversion target is `solana_program_error::ProgramError`,
  which Pinocchio re-exports as `pinocchio::error::ProgramError` (same type), so
  the interface crate depends on `solana-program-error`, not `pinocchio`:

  ```rust
  impl From<ShieldedPoolError> for ProgramError {
      fn from(e: ShieldedPoolError) -> Self {
          ProgramError::Custom(e as u32)
      }
  }
  ```

- Meaningful errors: every fallible path must return a specific, named variant
  that describes what failed. Do not reuse an unrelated variant as a catch-all
  and do not return a bare `ProgramError::Custom`/generic error at call sites
  when a precise variant exists or could be added.

- Error codes live in the `7000` space. Pin every code in the
  `error_codes_are_stable` test. Once a code is observable by tests or clients,
  do not renumber it casually.
