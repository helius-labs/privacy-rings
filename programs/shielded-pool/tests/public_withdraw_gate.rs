use pinocchio::error::ProgramError;
use shielded_pool_program::{circuit_features::PUBLIC_WITHDRAW, process_instruction, ID};
use spr_interface::{error::ShieldedPoolError, instruction::tag::PUBLIC_WITHDRAW as TAG};

/// The gate sits at the entrypoint: a build without `public-withdraw` rejects
/// the tag before it reads the instruction, and a build with it goes on to
/// parse the (here empty) instruction data.
#[test]
fn the_entrypoint_rejects_public_withdraw_unless_the_feature_is_enabled() {
    assert_eq!(PUBLIC_WITHDRAW.enabled, cfg!(feature = "public-withdraw"));
    let expected: ProgramError = if cfg!(feature = "public-withdraw") {
        ShieldedPoolError::InvalidInstructionData.into()
    } else {
        ShieldedPoolError::PublicWithdrawDisabled.into()
    };
    assert_eq!(process_instruction(&ID, &mut [], &[TAG]), Err(expected));
}
