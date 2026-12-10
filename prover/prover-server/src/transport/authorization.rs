//! The API key: read at start, compared in constant time on every protected
//! route.

use http::{header, request::Parts};
use subtle::ConstantTimeEq;

use crate::Error;

const API_KEY_HEADER: &str = "x-api-key";
const API_KEY_PARAM: &str = "api-key";

/// `X-API-Key`, else `Authorization: Bearer`, else the `api-key` query
/// parameter; the first one present is compared, in constant time.
pub fn authorize(parts: &Parts, api_key: Option<&str>) -> Result<(), Error> {
    let Some(expected) = api_key else {
        return Ok(());
    };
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
        .ok_or(Error::Unauthorized)?;
    if bool::from(presented.as_bytes().ct_eq(expected.as_bytes())) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
