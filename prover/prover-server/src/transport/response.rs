//! The answer every request gets: JSON, sealed under the response key when
//! the request was encrypted.

use bytes::Bytes;
use http::{header, HeaderValue, Response, StatusCode};
use http_body_util::Full;
use serde::Serialize;
use spr_prover_tee::{seal_response, v2::VERSION, HEADER_VERSION};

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
    let (body, content_type) = match response_key {
        Some(key) => match seal_response(key, status.as_u16(), &body) {
            Ok(sealed) => (sealed, "application/octet-stream"),
            Err(_) => return answer::<()>(None, Err(Error::ResponseEncryptionFailed)),
        },
        None => (body, "application/json"),
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if response_key.is_some() {
        headers.insert(HEADER_VERSION, HeaderValue::from_static(VERSION));
    }
    if let Some(after) = retry_after {
        headers.insert(header::RETRY_AFTER, HeaderValue::from(after.as_secs()));
    }
    response
}
