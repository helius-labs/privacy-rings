//! `POST /prove/<key>` and `POST /prove/<key>/indexed`.

use serde_json::Value;

use super::dispatch::App;
use crate::{
    photon::{IndexedRequest, Resolved},
    proving::prove::ProveRequest,
    Error,
};

pub(super) async fn prove(app: &App, name: &str, body: Vec<u8>) -> Result<Value, Error> {
    let body = String::from_utf8(body).map_err(|_| Error::MalformedBody("not UTF-8".into()))?;
    let key = app.keys.get(name).await?;
    ProveRequest { key, body }.prove(&app.proving).await
}

pub(super) async fn prove_indexed(app: &App, name: &str, body: Vec<u8>) -> Result<Value, Error> {
    let photon = app.photon.as_ref().ok_or(Error::IndexerUnconfigured)?;
    let request = IndexedRequest::parse(&body)?;
    let key = app.keys.get(name).await?;
    let Resolved {
        request,
        resolution,
    } = request.resolve(photon).await?;
    let mut proof = ProveRequest { key, body: request }
        .prove(&app.proving)
        .await?;
    if let Value::Object(fields) = &mut proof {
        fields.insert("resolution".into(), resolution);
    }
    Ok(proof)
}
