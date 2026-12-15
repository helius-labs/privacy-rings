//! The descriptor used both by proof admission and by binary inspection.
use feature_gate::{features, hashes_with_prefix, CircuitFeature};
use spr_interface::{
    attester::{ATTESTER, ATTESTER_MARKER_PREFIX},
    shape::CONFIDENTIAL_EDDSA_SHAPES,
    verifying_keys::{CircuitId, PROVING_KEY_SHA256S},
};

const CONFIDENTIAL_EDDSA_KEYS: [[u8; 32]; CONFIDENTIAL_EDDSA_SHAPES.len()] =
    hashes_with_prefix(PROVING_KEY_SHA256S, "transfer_confidential_eddsa_");

pub const CONFIDENTIAL_EDDSA: CircuitFeature =
    features::confidential_eddsa(&CONFIDENTIAL_EDDSA_KEYS);

// Exporting retains the record, as with VK setup markers. `#[used]` adds
// GNU-retain ELF flags that the SBF loader does not accept.
#[unsafe(export_name = "spr_feature_gate_confidential_eddsa_v1")]
pub static CONFIDENTIAL_EDDSA_METADATA: [u8; CONFIDENTIAL_EDDSA.encoded_len()] =
    CONFIDENTIAL_EDDSA.encode();

/// Accept proof instructions without the attester's signature, the layout of
/// clients built before it. For a migration window; off by default.
pub(crate) const UNATTESTED_PROOFS: CircuitFeature = features::unattested_proofs();

#[unsafe(export_name = "spr_feature_gate_unattested_proofs_v1")]
pub static UNATTESTED_PROOFS_METADATA: [u8; UNATTESTED_PROOFS.encoded_len()] =
    UNATTESTED_PROOFS.encode();

/// Accept the proofless `public_withdraw` instruction. Off by default.
pub const PUBLIC_WITHDRAW: CircuitFeature = features::public_withdraw();

#[unsafe(export_name = "spr_feature_gate_public_withdraw_v1")]
pub static PUBLIC_WITHDRAW_METADATA: [u8; PUBLIC_WITHDRAW.encoded_len()] = PUBLIC_WITHDRAW.encode();

/// The accepted attester, read back by `zolana vks check`.
#[repr(C)]
struct AttesterMarker {
    prefix: [u8; 16],
    attester: [u8; 64],
}

#[unsafe(export_name = "spr_attester_v1")]
static ATTESTER_MARKER: AttesterMarker = AttesterMarker {
    prefix: ATTESTER_MARKER_PREFIX,
    attester: ATTESTER,
};

pub fn circuit_enabled(circuit: CircuitId) -> bool {
    if circuit.eddsa_owner_pk().is_none() {
        return true;
    }
    circuit
        .proving_key_sha256()
        .is_some_and(|hash| CONFIDENTIAL_EDDSA.allows(hash))
}
