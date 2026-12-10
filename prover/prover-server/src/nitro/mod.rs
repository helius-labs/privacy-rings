//! `aws-nitro` mode: the host's `ParentConfig`, the Nitro Secure Module, KMS
//! `Decrypt` with a recipient and the envelope KMS answers with. Compiled in
//! both modes so the tests reach it; only `aws-nitro` mode calls it.

mod cms;
mod kms;
mod nsm;
mod parent;

pub use cms::{RecipientKey, MAX_KMS_CIPHERTEXT};
pub use kms::{kms_client, kms_tls_config, KmsDecrypt, KmsKey, KMS_TIMEOUT};
pub use nsm::Nsm;
pub use parent::{ParentConfig, PARENT_CID, PARENT_CONFIG_PORT, PARENT_CONFIG_TIMEOUT};
