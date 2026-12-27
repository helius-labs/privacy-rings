use aes::Aes256;
use ctr::{
    cipher::{KeyIvInit, StreamCipher},
    Ctr32BE,
};

use crate::constants::CTR_NONCE_LEN;

type Aes256Ctr = Ctr32BE<Aes256>;

/// AES-256-CTR matching aes/ctr.go: J0 = nonce || 0x00000001 and the counter is
/// advanced once before the first block, so encryption starts at nonce || 2.
/// Used for transfer and merge ciphertexts (no authentication tag; integrity
/// comes from proof-committed hashes).
pub(crate) fn ctr_apply(key: &[u8; 32], nonce: &[u8; CTR_NONCE_LEN], buf: &mut [u8]) {
    let mut iv = [0u8; 16];
    iv[..CTR_NONCE_LEN].copy_from_slice(nonce);
    iv[15] = 2;
    let mut cipher = Aes256Ctr::new(key.into(), (&iv).into());
    cipher.apply_keystream(buf);
}

#[cfg(test)]
mod tests {
    use zeroize::ZeroizeOnDrop;

    use super::*;

    /// Holds only while the workspace enables the `zeroize` feature of `aes`,
    /// which clears the round keys here and inside `Aes256Gcm`.
    #[test]
    fn aes_round_keys_are_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Aes256>();
    }
}
