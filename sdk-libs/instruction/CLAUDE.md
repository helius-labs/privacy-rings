# Instruction Builder Notes

## Instruction Builder Pattern (spr-instruction crate)

Builders live in `sdk-libs/instruction/src/instruction/`, not in the interface
crate: the shielded-pool program links the interface and must not carry client
surface. `spr-instruction` is `no_std` and SBF-buildable, so programs that
CPI into SPP use the same builders as clients. `spr-transaction` depends on
`spr-instruction`. It cannot depend on `spr-program`, which depends on
`spr-transaction` for its ZK program features. The circuit types live in
`spr-circuit`; `spr-program` converts wallet types into them, so
`spr-keypair` and `spr-transaction` stay free of Xark. Reference:
`create_spl_interface.rs`

```rust
use alloc::vec;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use spr_interface::{instruction::tag, pda, PROGRAM_ID_PUBKEY};

pub struct CreateSplInterface {
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub token_program: Pubkey,
}

impl CreateSplInterface {
    pub fn instruction(&self) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID_PUBKEY,
            accounts: vec![
                AccountMeta::new(self.authority, true),
                AccountMeta::new_readonly(pda::protocol_config(), false),
                // ...
            ],
            data: vec![tag::CREATE_SPL_INTERFACE],
        }
    }
}
```

- Use canonical program ids from `program-libs/interface/src/lib.rs`, do not pass as parameter
- Use fixed-size arrays for instruction data, not Vec, when the instruction data is fixed
- Add `mod <name>;` + `pub use <name>::<item>;` to `sdk-libs/instruction/src/instruction/mod.rs`
- Builders are imported as `spr_program::instruction::<builder>` (re-exported
  from `spr_instruction`)
- Builders for protocol operations (protocol and fee authority administration,
  tree creation, ring activation, forester maintenance) live in
  `protocol-ops/instructions` (`spr-protocol-instructions`).
  `CreateSplInterface` stays ungated: the protocol config can open it to
  everyone, and users register their own mints.
