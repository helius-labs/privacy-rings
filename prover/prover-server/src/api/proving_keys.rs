//! `GET /proving-keys`: every served key with its downloads and whether it is
//! loaded, and the attester public key.

use super::dispatch::App;
use crate::proving::keys::ProverKeys;

pub(super) fn proving_keys(app: &App) -> ProverKeys {
    app.keys.report(&app.proving.attester().public_key())
}
