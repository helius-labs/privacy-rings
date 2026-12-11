//! Egress routes: their vsock ports, and a client that reaches its origin
//! through a route's forwarder with TLS ending at the origin.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use rustls::{
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore, ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion,
};
use spr_prover_server::{
    egress::{Egress, Route, FIRST_EGRESS_PORT},
    nitro::kms_tls_config,
};

/// Self-signed for `localhost`, ECDSA P-256.
const TLS_SERVER_CERT: &[u8] = include_bytes!("fixtures/nitro/tls_server_cert.der");
const TLS_SERVER_KEY: &[u8] = include_bytes!("fixtures/nitro/tls_server_key.der");

#[test]
fn routes_take_the_vsock_ports_in_the_order_of_their_origins() {
    let routes = Route::measured(&[
        "https://keys.example.net/zopro/v1",
        "https://photon.example.org:8443/key-in-the-path",
        "https://kms.eu-north-1.amazonaws.com/",
    ])
    .expect("routes");
    let route = |host: &str, port, vsock_port| Route {
        host: host.to_owned(),
        port,
        vsock_port,
    };
    assert_eq!(FIRST_EGRESS_PORT, 8001);
    assert_eq!(
        routes,
        [
            route("keys.example.net", 443, 8001),
            route("photon.example.org", 8443, 8002),
            route("kms.eu-north-1.amazonaws.com", 443, 8003),
        ]
    );
}

#[test]
fn an_origin_that_is_not_one_https_dns_host_has_no_route() {
    let cases: [(&str, &[&str]); 5] = [
        (
            "egress to photon.example.org is not HTTPS",
            &["http://photon.example.org/secret-key"],
        ),
        (
            "an egress URL does not name a DNS host",
            &["https://10.0.0.7/secret-key"],
        ),
        (
            "an egress URL does not name a DNS host",
            &["https://[::1]/secret-key"],
        ),
        ("an egress URL does not parse", &["photon.example.org"]),
        (
            "egress to photon.example.org has two routes",
            &[
                "https://photon.example.org/a",
                "https://photon.example.org:8443/b",
            ],
        ),
    ];
    for (want, origins) in cases {
        assert_eq!(Route::measured(origins), Err(want.to_string()));
    }
}

/// An HTTPS origin on a local TCP port, standing in for the server behind
/// the host's vsock proxy. It offers only the key exchange KMS must accept.
fn origin() -> SocketAddr {
    let provider = CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    };
    origin_offering(provider, &rustls::version::TLS13)
}

/// The same, offering one TLS version with the key exchanges of `provider`.
fn origin_offering(
    provider: CryptoProvider,
    version: &'static SupportedProtocolVersion,
) -> SocketAddr {
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .expect("protocol version")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(TLS_SERVER_CERT.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TLS_SERVER_KEY.to_vec())),
            )
            .expect("server certificate"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let (Ok(socket), Ok(connection)) = (socket, ServerConnection::new(Arc::clone(&config)))
            else {
                continue;
            };
            let mut stream = StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(1) => request.push(byte[0]),
                    _ => break,
                }
            }
            if request.starts_with(b"GET /hello ") {
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nconnection: close\r\n\r\norigin",
                );
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    });
    address
}

/// A directory for the forwarders' sockets, short enough for a socket path.
struct SocketDir(PathBuf);

impl SocketDir {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("spr-egress-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("socket directory");
        Self(dir)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An egress with one route, to `https://localhost`, whose vsock port leads
/// to `origin`. Records the vsock ports the forwarder dialed.
fn egress_to(origin: SocketAddr, sockets: &SocketDir) -> (Egress, Arc<Mutex<Vec<u32>>>) {
    let directory = sockets.0.clone();
    egress_on(origin, move |route| {
        directory.join(route.vsock_port.to_string())
    })
}

/// The same, with the forwarder's socket named by `socket`.
fn egress_on(
    origin: SocketAddr,
    socket: impl Fn(&Route) -> PathBuf,
) -> (Egress, Arc<Mutex<Vec<u32>>>) {
    let routes = Route::measured(&["https://localhost/"]).expect("route");
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&dialed);
    let egress = Egress::forward(&routes, socket, move |vsock_port| {
        record.lock().expect("dialed").push(vsock_port);
        tokio::net::TcpStream::connect(origin)
    })
    .expect("egress");
    (egress, dialed)
}

fn client(egress: &Egress, url: &str) -> Result<reqwest::Client, String> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(TLS_SERVER_CERT.to_vec()))
        .expect("root");
    Ok(egress
        .client(url)?
        .use_preconfigured_tls(kms_tls_config(roots).expect("KMS TLS configuration"))
        .build()
        .expect("client"))
}

#[tokio::test]
async fn a_client_reaches_its_origin_over_the_route_with_the_kms_tls_settings() {
    let sockets = SocketDir::new("reach");
    let (egress, dialed) = egress_to(origin(), &sockets);
    let client = client(&egress, "https://localhost/").expect("route");
    for _ in 0..2 {
        let answer = client
            .get("https://localhost/hello")
            .send()
            .await
            .expect("answer");
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.text().await.expect("body"), "origin");
    }
    assert_eq!(*dialed.lock().expect("dialed"), [8001, 8001]);
}

/// The enclave names its sockets in the abstract namespace, which only
/// Linux has.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_route_works_over_a_socket_in_the_abstract_namespace() {
    let name = format!("\0spr-prover-egress-test-{}", std::process::id());
    let (egress, dialed) = egress_on(origin(), move |_| PathBuf::from(&name));
    let client = client(&egress, "https://localhost/").expect("route");
    let answer = client
        .get("https://localhost/hello")
        .send()
        .await
        .expect("answer");
    assert_eq!(answer.text().await.expect("body"), "origin");
    assert_eq!(*dialed.lock().expect("dialed"), [8001]);
}

#[tokio::test]
async fn an_origin_without_a_route_gets_no_client() {
    let sockets = SocketDir::new("refuse");
    let (egress, dialed) = egress_to(origin(), &sockets);
    for (want, url) in [
        (
            "egress refused: other.example.org:443 has no route",
            "https://other.example.org/",
        ),
        (
            "egress refused: localhost:8443 has no route",
            "https://localhost:8443/",
        ),
        ("egress to localhost is not HTTPS", "http://localhost/"),
    ] {
        match egress.client(url) {
            Ok(_) => panic!("{url}: got a client"),
            Err(error) => assert_eq!(error, want),
        }
    }
    assert!(dialed.lock().expect("dialed").is_empty());
}

#[tokio::test]
async fn a_request_to_another_host_fails_at_the_routes_origin() {
    let sockets = SocketDir::new("other");
    let (egress, dialed) = egress_to(origin(), &sockets);
    let client = client(&egress, "https://localhost/").expect("route");
    let error = client
        .get("https://other.example.org/hello")
        .send()
        .await
        .expect_err("the certificate names localhost");
    assert!(error.is_connect(), "{error:?}");
    // The request went to the route's proxy and to no other place.
    assert_eq!(*dialed.lock().expect("dialed"), [8001]);
}

/// Photon and the key downloads take the client's own TLS settings, so the
/// route sets their floor.
#[tokio::test]
async fn a_routed_client_sends_only_over_https_and_tls_1_3() {
    for (name, version, reached) in [
        ("tls13", &rustls::version::TLS13, true),
        ("tls12", &rustls::version::TLS12, false),
    ] {
        let sockets = SocketDir::new(name);
        let origin = origin_offering(aws_lc_rs::default_provider(), version);
        let (egress, dialed) = egress_to(origin, &sockets);
        let root = reqwest::Certificate::from_der(TLS_SERVER_CERT).expect("root");
        let client = egress
            .client("https://localhost/")
            .expect("route")
            .add_root_certificate(root)
            .build()
            .expect("client");
        let answer = client.get("https://localhost/hello").send().await;
        assert_eq!(answer.is_ok(), reached, "{name}: {answer:?}");
        let error = client
            .get("http://localhost/hello")
            .send()
            .await
            .expect_err("not HTTPS");
        assert!(error.is_builder(), "{name}: {error:?}");
        // Only the HTTPS request reached the route's proxy.
        assert_eq!(*dialed.lock().expect("dialed"), [8001], "{name}");
    }
}

#[tokio::test]
async fn direct_egress_gives_any_origin_a_client() {
    let egress = Egress::direct();
    for url in ["https://other.example.org/", "http://127.0.0.1:8784/"] {
        assert!(egress.client(url).is_ok(), "{url}");
    }
}
