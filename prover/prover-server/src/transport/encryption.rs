//! Opening an encrypted request: the `Spr-Tee` headers, the body limit and the
//! HPKE decryption bound to the method, route and query.

use http::{request::Parts, HeaderValue, Method};
use http_body_util::{BodyExt, Limited};
use hyper::body::Body;
use spr_prover_tee::{
    v2::{ProverKeyPair, ENC_LEN, VERSION},
    HEADER_CIPHERTEXT, HEADER_ENC, HEADER_VERSION,
};
use zeroize::Zeroizing;

use crate::Error;

/// The AES-256-GCM tag HPKE ends a ciphertext with: an encrypted body may be
/// this much longer than its route's largest plaintext.
const TAG_LEN: usize = 16;
/// Longest the server waits for a request body, so a body sent slowly does
/// not hold its memory and connection without end.
const BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// A request body and, when the request was encrypted, the key its answer is
/// sealed under.
pub struct Opened {
    pub body: Vec<u8>,
    pub response_key: Option<Zeroizing<[u8; 32]>>,
}

/// Refuses a `Spr-Tee` of another wire version. On a route that answers in
/// plaintext the header alone only names the client's version, which a
/// deployment routes on: a request is encrypted when it also carries
/// `Spr-Tee-Enc`.
pub fn check_version(parts: &Parts) -> Result<(), Error> {
    match parts.headers.get(HEADER_VERSION) {
        Some(version) if version.as_bytes() != VERSION.as_bytes() => {
            Err(Error::TeeVersionUnsupported)
        }
        _ => Ok(()),
    }
}

/// Opens an encrypted request, or reads a plaintext one when `plaintext` is
/// allowed. `max_body` is the largest plaintext of the route, so no route
/// holds more in memory than its handler accepts. The body of a GET is never
/// read: its ciphertext travels in a header, so a GET to a route without an
/// API key holds no body in memory.
pub async fn open<B>(
    parts: &Parts,
    body: B,
    key_pair: &ProverKeyPair,
    plaintext: bool,
    max_body: usize,
) -> Result<Opened, Error>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let header_value = |name| parts.headers.get(name).map(HeaderValue::as_bytes);
    let Some(version) = header_value(HEADER_VERSION) else {
        if !plaintext {
            return Err(Error::TeeRequired);
        }
        return Ok(Opened {
            body: if parts.method == Method::GET {
                Vec::new()
            } else {
                read_body(body, max_body).await?
            },
            response_key: None,
        });
    };
    if version != VERSION.as_bytes() {
        return Err(Error::TeeVersionUnsupported);
    }
    let enc = header_value(HEADER_ENC).ok_or(Error::TeeEncMissing)?;
    let enc = hex::decode(enc)
        .ok()
        .filter(|enc| enc.len() == ENC_LEN)
        .ok_or(Error::TeeEncMalformed)?;
    let ciphertext = if parts.method == Method::GET {
        let ciphertext = header_value(HEADER_CIPHERTEXT).ok_or(Error::TeeCiphertextMissing)?;
        hex::decode(ciphertext).map_err(|_| Error::TeeCiphertextMalformed)?
    } else {
        read_body(body, max_body.saturating_add(TAG_LEN)).await?
    };
    let uri = parts
        .uri
        .path_and_query()
        .map_or(parts.uri.path(), |path| path.as_str());
    let opened = key_pair
        .open(parts.method.as_str(), uri, &enc, &ciphertext)
        .map_err(|_| Error::TeeDecryptionFailed)?;
    Ok(Opened {
        body: opened.plaintext,
        response_key: Some(opened.response_key),
    })
}

async fn read_body<B>(body: B, limit: usize) -> Result<Vec<u8>, Error>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    tokio::time::timeout(BODY_READ_TIMEOUT, Limited::new(body, limit).collect())
        .await
        .map_err(|_| Error::RequestTimeout)?
        .map(|collected| Vec::from(collected.to_bytes()))
        .map_err(|e| {
            if e.downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                Error::TeeBodyTooLarge
            } else {
                Error::MalformedBody(format!("body: {e}"))
            }
        })
}
