//! The Nitro Secure Module, which signs attestation documents.

/// An open `/dev/nsm`.
pub struct Nsm {
    #[cfg(target_os = "linux")]
    fd: i32,
}

#[cfg(target_os = "linux")]
impl Nsm {
    pub fn open() -> Result<Self, String> {
        let fd = aws_nitro_enclaves_nsm_api::driver::nsm_init();
        if fd < 0 {
            return Err("the Nitro Secure Module does not open".into());
        }
        Ok(Self { fd })
    }

    /// Blocking: a COSE_Sign1 attestation document with the given fields.
    pub fn document(
        &self,
        user_data: Option<Vec<u8>>,
        nonce: Option<Vec<u8>>,
        public_key: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        use aws_nitro_enclaves_nsm_api::api::{Request, Response};
        use serde_bytes::ByteBuf;

        let request = Request::Attestation {
            user_data: user_data.map(ByteBuf::from),
            nonce: nonce.map(ByteBuf::from),
            public_key: public_key.map(ByteBuf::from),
        };
        match aws_nitro_enclaves_nsm_api::driver::nsm_process_request(self.fd, request) {
            Response::Attestation { document } => Ok(document),
            Response::Error(code) => Err(format!("the Nitro Secure Module answered {code:?}")),
            _ => Err("the Nitro Secure Module answered something else".into()),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Nsm {
    fn drop(&mut self) {
        aws_nitro_enclaves_nsm_api::driver::nsm_exit(self.fd);
    }
}

#[cfg(not(target_os = "linux"))]
impl Nsm {
    pub fn open() -> Result<Self, String> {
        Err("aws-nitro mode runs only on Linux".into())
    }

    pub fn document(
        &self,
        _user_data: Option<Vec<u8>>,
        _nonce: Option<Vec<u8>>,
        _public_key: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        Err("aws-nitro mode runs only on Linux".into())
    }
}
