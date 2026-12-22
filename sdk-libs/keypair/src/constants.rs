pub const SIGNING_PUBKEY_LEN: usize = 34;

pub const BLINDING_LEN: usize = 31;

pub(crate) const ED25519_PUBKEY_LEN: usize = 32;

pub(crate) const CTR_NONCE_LEN: usize = 12;

pub const SALT_LEN: usize = 16;

pub const VIEW_TAG_LEN: usize = 32;

pub type ViewTag = [u8; VIEW_TAG_LEN];

pub type Salt = [u8; SALT_LEN];
