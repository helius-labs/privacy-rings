use rand::{rngs::OsRng, RngCore};

use crate::constants::{Salt, SALT_LEN};

pub fn random_salt() -> Salt {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// A fresh random blinding: a 32-byte big-endian field element with a zero top
/// byte (31 random bytes right-aligned), always below the BN254 field modulus,
/// so no rejection sampling is needed.
pub fn random_blinding() -> [u8; 32] {
    let mut blinding = [0u8; 32];
    OsRng.fill_bytes(&mut blinding[1..]);
    blinding
}
