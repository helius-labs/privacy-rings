use std::{process::ExitCode, sync::Arc};

use spr_prover_server::{
    api::{serve, App},
    config::Config,
    egress::Egress,
    photon::Photon,
    proving::{
        attester::AttesterKey,
        keys::{key_client, KeyLock, KeyStore, KeyTiming},
        prove::Proving,
    },
    secrets::Secrets,
};
use spr_prover_tee::ProverKeyPair;

#[tokio::main]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;
    let lock = KeyLock::embedded()?;
    #[cfg(feature = "insecure-local")]
    let (secrets, attestor, egress) = (
        Secrets::from_env()?,
        spr_prover_server::api::Attestor,
        Egress::direct(),
    );
    #[cfg(not(feature = "insecure-local"))]
    let (secrets, attestor, egress) = {
        let mut origins = vec![lock.base_url().to_owned()];
        origins.extend(config.indexer_url.clone());
        origins.push(Secrets::kms_endpoint()?);
        let routes = spr_prover_server::egress::Route::measured(&origins)?;
        for route in &routes {
            log::info!(
                "egress to {}:{} over vsock port {}",
                route.host,
                route.port,
                route.vsock_port
            );
        }
        let egress = Egress::over_vsock(&routes)?;
        let nsm = Arc::new(spr_prover_server::nitro::Nsm::open()?);
        let secrets = Secrets::from_kms(&nsm, &egress).await?;
        (secrets, spr_prover_server::api::Attestor::new(nsm), egress)
    };
    let attester = AttesterKey::from_bytes(&secrets.attester_key)?;
    let key_pair = ProverKeyPair::derive(&secrets.hpke_seed);
    drop(secrets);

    #[cfg(feature = "insecure-local")]
    let lock = {
        let mut lock = lock;
        if let Some(url) = &config.keys_url {
            lock = lock.with_base_url(url.clone());
        }
        if let Some(names) = &config.served_keys {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            lock = lock.only(&names);
        }
        lock
    };
    let key_client = key_client(&egress, &lock)?;
    let keys = KeyStore::new(lock, KeyTiming::default());
    let photon = config
        .indexer_url
        .map(|url| Photon::new(url, &egress))
        .transpose()?;
    let app = Arc::new(App {
        api_key: config.api_key,
        key_pair,
        keys: Arc::clone(&keys),
        proving: Proving::new(config.proving_concurrency, attester),
        photon,
        attestor,
    });
    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .map_err(|e| format!("listen on {}: {e}", config.listen_addr))?;
    log::info!("listening on {}", config.listen_addr);
    tokio::spawn(keys.load_all(key_client));
    serve(app, listener)
        .await
        .map_err(|e| format!("accept: {e}"))
}
