//! The answer every request gets: JSON, sealed under the response key when
//! the request was encrypted.

use bytes::Bytes;
use http::{header, Response, StatusCode};
use http_body_util::Full;
use serde::Serialize;
use spr_prover_tee::{seal_response, HEADER_VERSION, VERSION};

use super::Error;

/// The answer to a request, sealed under `response_key` when there is one.
pub fn answer<T: Serialize>(
    response_key: Option<&[u8; 32]>,
    result: Result<T, Error>,
) -> Response<Full<Bytes>> {
    if let Err(error) = &result {
        if error.status().is_server_error() {
            log::error!("{}: {error}", error.code());
        }
    }
    let (status, body, retry_after) = match &result {
        Ok(value) => (StatusCode::OK, serde_json::to_vec(value), None),
        Err(error) => (
            error.status(),
            serde_json::to_vec(&serde_json::json!({
                "code": error.code(),
                "message": error.to_string(),
            })),
            error.retry_after(),
        ),
    };
    let Ok(body) = body else {
        return answer::<()>(None, Err(Error::ResponseEncryptionFailed));
    };
    let mut builder = Response::builder().status(status);
    if let Some(after) = retry_after {
        builder = builder.header(header::RETRY_AFTER, after.as_secs());
    }
    let response = match response_key {
        Some(key) => match seal_response(key, status.as_u16(), &body) {
            Ok(sealed) => builder
                .header(HEADER_VERSION, VERSION)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Full::new(Bytes::from(sealed))),
            Err(_) => return answer::<()>(None, Err(Error::ResponseEncryptionFailed)),
        },
        None => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body))),
    };
    response.unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}
