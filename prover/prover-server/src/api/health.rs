//! `GET /health`: 200 once the server listens, and whether it resolves
//! indexed requests.

use serde_json::{json, Value};

use super::dispatch::App;

pub(super) fn health(app: &App) -> Value {
    json!({ "status": "ok", "indexed": app.photon.is_some() })
}
