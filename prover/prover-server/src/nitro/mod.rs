//! `aws-nitro` mode: the image's settings, the host's `ParentConfig`, the
//! Nitro Secure Module, KMS `Decrypt` with a recipient and the envelope KMS
//! answers with. Compiled in both modes so the tests reach it; only
//! `aws-nitro` mode calls it.

mod cms;
mod image;
mod kms;
mod nsm;
mod parent;

pub use cms::{RecipientKey, MAX_KMS_CIPHERTEXT};
pub use image::{listen, Image, IMAGE_SETTINGS, INGRESS_PORT};
pub use kms::{
    ciphertext_from_base64, kms_client, kms_tls_config, KmsCiphertext, KmsDecrypt, KmsKey,
};
pub use nsm::Nsm;
pub use parent::ParentConfig;
#[cfg(target_os = "linux")]
pub(crate) use parent::PARENT_CID;
