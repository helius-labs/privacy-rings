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
        use spr_prover_server::nitro::{Image, Nsm, IMAGE_SETTINGS};

        let image = Image::from_env(
            lock.base_url(),
            config.indexer_url.as_deref(),
            config.proving_concurrency,
        )?;
        match std::env::args().nth(1).as_deref() {
            None => {}
            Some(IMAGE_SETTINGS) => {
                println!("{}", image.record());
                return Ok(());
            }
            Some(other) => return Err(format!("unknown argument {other:?}")),
        }
        for route in &image.routes {
            log::info!(
                "egress to {}:{} over vsock port {}",
                route.host,
                route.port,
                route.vsock_port
            );
        }
        let egress = Egress::over_vsock(&image.routes)?;
        let nsm = Arc::new(Nsm::open()?);
        let secrets = Secrets::from_kms(&nsm, &egress, &image).await?;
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
    #[cfg(feature = "insecure-local")]
    let listener = {
        let listener = tokio::net::TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| format!("listen on {}: {e}", config.listen_addr))?;
        log::info!("listening on {}", config.listen_addr);
        listener
    };
    #[cfg(not(feature = "insecure-local"))]
    let listener = {
        let listener = spr_prover_server::nitro::listen()?;
        log::info!(
            "listening on vsock port {}",
            spr_prover_server::nitro::INGRESS_PORT
        );
        listener
    };
    tokio::spawn(keys.load_all(key_client));
    serve(app, listener)
        .await
        .map_err(|e| format!("accept: {e}"))
}
