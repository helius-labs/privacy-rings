//! The API key: read at start, compared in constant time on every protected
//! route.

use http::{header, request::Parts};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Error;

const API_KEY_HEADER: &str = "x-api-key";
const API_KEY_PARAM: &str = "api-key";

/// The key protected routes require. Without one the server accepts every
/// request, which is how it runs in an enclave: there the host's gateway
/// admits a request, because an enclave can hold no key its host does not
/// know.
pub type ApiKey = Option<Zeroizing<String>>;

/// `X-API-Key`, else `Authorization: Bearer`, else the `api-key` query
/// parameter; the first one present is compared with `api_key`. Both sides
/// are hashed first, so the comparison takes the same time whatever their
/// lengths.
pub(crate) fn authorize(parts: &Parts, api_key: &ApiKey) -> Result<(), Error> {
    let Some(api_key) = api_key else {
        return Ok(());
    };
    let expected: &str = api_key;
    let header_value = |name| parts.headers.get(name).and_then(|v| v.to_str().ok());
    let presented = header_value(API_KEY_HEADER)
        .map(str::to_owned)
        .or_else(|| {
            header_value(header::AUTHORIZATION.as_str())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned)
        })
        .or_else(|| {
            form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
                .find(|(key, _)| key == API_KEY_PARAM)
                .map(|(_, value)| value.into_owned())
        })
        .map(Zeroizing::new)
        .ok_or(Error::Unauthorized)?;
    let presented = Sha256::digest(presented.as_bytes());
    let expected = Sha256::digest(expected.as_bytes());
    if bool::from(presented.ct_eq(&expected)) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
