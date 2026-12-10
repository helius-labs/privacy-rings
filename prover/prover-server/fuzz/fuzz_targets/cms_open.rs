//! The reader of KMS's `CiphertextForRecipient` on arbitrary bytes: it opens
//! the envelope or refuses it, and never panics, overflows the stack or
//! hangs.

#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use spr_prover_server::nitro::RecipientKey;

/// The key the seed envelope is sealed to, so a mutation that keeps the
/// wrapped content key gets past the key unwrap into the content.
static RECIPIENT: LazyLock<RecipientKey> = LazyLock::new(|| {
    RecipientKey::from_pkcs8(include_bytes!(
        "../../../server/tee/testdata/openssl_cms_recipient.der"
    ))
    .expect("PKCS#8 key")
});

fuzz_target!(|envelope: &[u8]| {
    let _ = RECIPIENT.open(envelope);
});
