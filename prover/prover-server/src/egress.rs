//! How the server's HTTPS clients reach their origins. An enclave has no
//! network: in `aws-nitro` mode each origin is a route to one vsock port of
//! the host, where a proxy carries the bytes to that origin and nowhere
//! else. TLS starts in the enclave and names the origin, so the host sees
//! ciphertext. In `local` mode the clients connect directly.

use std::{collections::HashMap, future::Future, io, path::PathBuf, sync::Arc, time::Duration};

use reqwest::Url;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::UnixListener,
};

/// vsock port of the host's proxy for the first route. Each later route
/// takes the next port.
pub const FIRST_EGRESS_PORT: u32 = 8001;
/// Pause after a failed accept, so a listener out of descriptors does not
/// spin.
pub(crate) const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// One HTTPS origin and the vsock port of the host's proxy to it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Route {
    pub host: String,
    pub port: u16,
    pub vsock_port: u32,
}

impl Route {
    /// The routes of `origins`, in their order, from `FIRST_EGRESS_PORT` up.
    /// The host derives the same list from the same image, so the order is
    /// part of the image: proving keys, indexer, KMS, as the Go server's.
    pub fn measured<S: AsRef<str>>(origins: &[S]) -> Result<Vec<Self>, String> {
        let mut routes: Vec<Self> = Vec::with_capacity(origins.len());
        for (vsock_port, origin) in (FIRST_EGRESS_PORT..).zip(origins) {
            let (host, port) = https_origin(origin.as_ref())?;
            if routes.iter().any(|route| route.host == host) {
                return Err(format!("egress to {host} has two routes"));
            }
            routes.push(Self {
                host,
                port,
                vsock_port,
            });
        }
        Ok(routes)
    }
}

/// The host and port of an HTTPS URL whose host is a DNS name. The error
/// leaves the URL out: an indexer URL may hold an API key.
fn https_origin(url: &str) -> Result<(String, u16), String> {
    let url = Url::parse(url).map_err(|_| "an egress URL does not parse".to_string())?;
    let host = url
        .domain()
        .ok_or("an egress URL does not name a DNS host")?;
    if url.scheme() != "https" {
        return Err(format!("egress to {host} is not HTTPS"));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    Ok((host.to_owned(), port))
}

/// Where the clients connect: directly, or per origin to the Unix socket of
/// that route's forwarder.
#[derive(Clone, Default)]
pub struct Egress {
    sockets: Option<Arc<HashMap<(String, u16), PathBuf>>>,
}

impl Egress {
    /// Clients connect to their origin over the network.
    pub fn direct() -> Self {
        Self::default()
    }

    /// Clients connect to the host's vsock proxies, one per route.
    #[cfg(target_os = "linux")]
    pub fn over_vsock(routes: &[Route]) -> Result<Self, String> {
        use tokio_vsock::{VsockAddr, VsockStream};

        // A name in the abstract namespace: nothing to create or remove in
        // the enclave's file system.
        let socket =
            |route: &Route| PathBuf::from(format!("\0spr-prover-egress-{}", route.vsock_port));
        Self::forward(routes, socket, |vsock_port| {
            VsockStream::connect(VsockAddr::new(crate::nitro::PARENT_CID, vsock_port))
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn over_vsock(_routes: &[Route]) -> Result<Self, String> {
        Err("aws-nitro mode runs only on Linux".into())
    }

    /// Starts one forwarder per route: it listens on the Unix socket that
    /// `socket` names and carries each connection to what `dial` opens for
    /// the route's vsock port. Call it inside the runtime.
    pub fn forward<D, F, S>(
        routes: &[Route],
        socket: impl Fn(&Route) -> PathBuf,
        dial: D,
    ) -> Result<Self, String>
    where
        D: Fn(u32) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<S>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let dial = Arc::new(dial);
        let mut sockets = HashMap::with_capacity(routes.len());
        for route in routes {
            let path = socket(route);
            let listener = UnixListener::bind(&path)
                .map_err(|e| format!("egress to {}: listen: {e}", route.host))?;
            tokio::spawn(forward(listener, route.clone(), Arc::clone(&dial)));
            sockets.insert((route.host.clone(), route.port), path);
        }
        Ok(Self {
            sockets: Some(Arc::new(sockets)),
        })
    }

    /// The builder of a client for the origin of `url`. With routes, the
    /// origin must have one, and every connection of the client goes to that
    /// route's proxy: a request or redirect to another host reaches a server
    /// whose certificate does not name it, and fails. Such a client sends
    /// only over TLS 1.3, since the host carries its bytes; a TLS
    /// configuration the caller supplies sets its own versions.
    pub fn client(&self, url: &str) -> Result<reqwest::ClientBuilder, String> {
        let builder = reqwest::Client::builder();
        let Some(sockets) = &self.sockets else {
            return Ok(builder);
        };
        let (host, port) = https_origin(url)?;
        let socket = sockets
            .get(&(host.clone(), port))
            .ok_or_else(|| format!("egress refused: {host}:{port} has no route"))?;
        Ok(builder
            .unix_socket(socket.clone())
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_3))
    }
}

async fn forward<D, F, S>(listener: UnixListener, route: Route, dial: Arc<D>)
where
    D: Fn(u32) -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<S>> + Send + 'static,
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host: Arc<str> = route.host.into();
    loop {
        let mut client = match listener.accept().await {
            Ok((client, _)) => client,
            Err(e) => {
                log::error!("egress to {host}: accept: {e}");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let connect = dial(route.vsock_port);
        let host = Arc::clone(&host);
        tokio::spawn(async move {
            let mut proxy = match connect.await {
                Ok(proxy) => proxy,
                Err(e) => {
                    log::warn!("egress to {host}: vsock port {}: {e}", route.vsock_port);
                    return;
                }
            };
            if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut proxy).await {
                log::debug!("egress to {host}: {e}");
            }
        });
    }
}
