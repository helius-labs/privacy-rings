//! Proves a live TEE prover end to end through the SDK, encrypted to its attested key.

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use anyhow::{bail, ensure, Context, Result};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    Url,
};
use spr_client::{
    error::ClientError,
    prover::{
        known_proving_keys,
        tee::{SignedTeePolicy, TeeNetwork, TeePolicy},
        ExpectedProvingKey, Proof, ProofCompressed, ProveRequest, Prover, ProverClient,
        RuntimeKeyMetadata,
    },
};
use spr_interface::attester::{attester_digest, is_low_s, Groth16Proof, ProofAttestation};
use zeroize::Zeroizing;

pub struct TeeCheckOptions {
    pub prover_url: String,
    /// A caller-supplied reviewed policy JSON file.
    pub policy: Option<PathBuf>,
    /// The network whose served policy is downloaded and verified against the
    /// release keys the SDK pins, as a wallet does. One of the two is required.
    pub signed_policy: Option<TeeNetwork>,
    /// A raw prover request body and the proving key it targets.
    pub proof: Option<(PathBuf, String)>,
    /// Sent with every request. A deployment that serves several enclave
    /// generations routes on one, so a generation that is not the active one
    /// can be checked.
    pub headers: HeaderMap,
    /// Hosts reached at a given address instead of the one DNS names, so the
    /// check can run through a tunnel into a network the prover's edge admits.
    pub resolve: Vec<(String, IpAddr)>,
}

struct RawRequest {
    body: String,
    key: ExpectedProvingKey,
}

impl ProveRequest for RawRequest {
    fn body(&self) -> Result<Zeroizing<String>, ClientError> {
        Ok(Zeroizing::new(self.body.clone()))
    }

    fn proving_key(&self) -> Result<ExpectedProvingKey, ClientError> {
        Ok(self.key.clone())
    }
}

impl TeeCheckOptions {
    pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let usage =
            "usage: tee-check <prover-url> (--policy <policy.json> | --signed-policy <mainnet|devnet>) [--header <name>=<value>]... [--resolve <host>=<ip>]... [--prove <request.json> <key name>]";
        let mut options = Self {
            prover_url: args.next().context(usage)?,
            policy: None,
            signed_policy: None,
            proof: None,
            headers: HeaderMap::new(),
            resolve: Vec::new(),
        };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--policy" => options.policy = Some(PathBuf::from(args.next().context(usage)?)),
                "--signed-policy" => {
                    let name = args.next().context(usage)?;
                    let network = TeeNetwork::ALL
                        .into_iter()
                        .find(|network| network.as_str() == name)
                        .with_context(|| format!("no signed policy for network {name:?}"))?;
                    options.signed_policy = Some(network);
                }
                "--prove" => {
                    options.proof = Some((
                        PathBuf::from(args.next().context(usage)?),
                        args.next().context(usage)?,
                    ))
                }
                "--header" => {
                    let header = args.next().context(usage)?;
                    let (name, value) = header
                        .split_once('=')
                        .with_context(|| format!("header {header:?} is not <name>=<value>"))?;
                    options.headers.append(
                        HeaderName::from_bytes(name.as_bytes())
                            .with_context(|| format!("header name {name:?}"))?,
                        HeaderValue::from_str(value)
                            .with_context(|| format!("header {name} value"))?,
                    );
                }
                "--resolve" => {
                    let entry = args.next().context(usage)?;
                    let (host, ip) = entry
                        .split_once('=')
                        .with_context(|| format!("{entry:?} is not <host>=<ip>"))?;
                    let ip = ip.parse().with_context(|| format!("address {ip:?}"))?;
                    options.resolve.push((host.to_owned(), ip));
                }
                other => bail!("tee-check unexpected arg {other:?}"),
            }
        }
        ensure!(
            options.policy.is_some() != options.signed_policy.is_some(),
            "tee-check takes one of --policy <policy.json> and --signed-policy <network>"
        );
        Ok(options)
    }

    pub fn run(self) -> Result<()> {
        let mut url = Url::parse(&self.prover_url)?;
        // The key comes from the environment, a command line argument shows in the process list.
        if let Ok(key) = std::env::var("PROVER_API_KEY") {
            url.query_pairs_mut().append_pair("api-key", &key);
        }
        let policy = match &self.policy {
            Some(path) => {
                let json = fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                Some(
                    TeePolicy::from_file_json(&json)
                        .with_context(|| format!("policy {}", path.display()))?,
                )
            }
            None => None,
        };
        let mut http = reqwest::blocking::Client::builder().default_headers(self.headers);
        for (host, ip) in &self.resolve {
            // The port is the URL's: reqwest ignores the one given here.
            http = http.resolve(host, SocketAddr::new(*ip, 0));
        }
        let http = http.build().context("HTTP client")?;
        let prover = ProverClient::with_client(url.into(), http);
        let prover = match (policy, self.signed_policy) {
            (Some(policy), _) => prover.with_tee(policy),
            (None, Some(network)) => {
                println!("policy: the signed {} policy", network.as_str());
                prover.with_signed_tee(SignedTeePolicy::for_network(network))
            }
            (None, None) => bail!("tee-check requires a policy"),
        };

        let attested = prover.attest().context("attestation")?;
        println!("attested {attested}");
        let report = prover
            .check_proving_keys()
            .context("encrypted proving key check")?;
        println!(
            "encrypted proving key check passed, {} keys",
            report.keys.len()
        );
        // Read over the attested channel, so this is the key a program build
        // can name as its attester.
        if let Some(attester) = report.attester {
            println!("attester {}", hex::encode(attester));
        }

        if let Some((path, name)) = self.proof {
            let sha256 = known_proving_keys()
                .find(|(known, _)| *known == name)
                .map(|(_, sha256)| sha256)
                .with_context(|| format!("{name} is not a known proving key"))?;
            let request = RawRequest {
                body: fs::read_to_string(&path)?,
                key: ExpectedProvingKey { name, sha256 },
            };
            let proof = prover.prove(&request).context("encrypted proof")?;
            println!("encrypted proof returned from {}", request.key.name);
            match report.attester {
                Some(attester) => {
                    let signer = proof_signer(&request, proof).context("proof attestation")?;
                    ensure!(
                        signer == attester,
                        "the proof is signed by {}, not by the prover's attester",
                        hex::encode(signer)
                    );
                    println!("proof signed by the attester");
                }
                None => println!("the prover names no attester, proof signature not checked"),
            }
        }
        Ok(())
    }
}

/// The secp256k1 key (`x || y`) that signed `proof`, recovered the way the
/// program recovers it: from the digest over the circuit's verifying key, the
/// request's public input hash and the proof points as an instruction carries
/// them.
fn proof_signer(request: &RawRequest, proof: Proof) -> Result<[u8; 64]> {
    let name = &request.key.name;
    let keys = RuntimeKeyMetadata::compiled().verifying_keys;
    let delta = keys
        .get(name)
        .with_context(|| format!("{name} has no compiled verifying key"))?;
    let vk_delta_g2: [u8; 128] = bytes(&delta.delta_g2).context("verifying key delta")?;
    let body: serde_json::Value = serde_json::from_str(&request.body).context("request JSON")?;
    let public_input_hash: [u8; 32] = bytes(
        body.get("publicInputHash")
            .and_then(|hash| hash.as_str())
            .context("the request has no publicInputHash")?,
    )
    .context("publicInputHash")?;

    let proof = ProofCompressed::try_from(proof)?;
    let attestation = proof
        .attestation
        .context("the proof carries no attestation")?;
    let ProofAttestation::Secp256k1 {
        signature,
        recovery_id,
    } = &attestation;
    ensure!(is_low_s(signature), "the attestation has a high s");
    let commitment = proof
        .commitment
        .as_ref()
        .map(|commitment| (&commitment.commitment, &commitment.commitment_pok));
    let digest = attester_digest(
        &vk_delta_g2,
        &public_input_hash,
        &Groth16Proof {
            a: &proof.a,
            b: &proof.b,
            c: &proof.c,
            commitment,
        },
    )
    .map_err(|error| anyhow::anyhow!("attester digest: {error:?}"))?;
    let recovered = VerifyingKey::recover_from_prehash(
        &digest,
        &Signature::from_slice(signature).context("signature")?,
        RecoveryId::from_byte(*recovery_id).context("recovery id")?,
    )
    .context("the attestation recovers no key")?;
    let point = recovered.to_sec1_point(false);
    point
        .as_bytes()
        .get(1..)
        .and_then(|key| key.try_into().ok())
        .context("recovered key")
}

/// Big-endian bytes of a hex string, with or without `0x`, left-padded to `N`.
fn bytes<const N: usize>(hex_string: &str) -> Result<[u8; N]> {
    let digits = hex_string.strip_prefix("0x").unwrap_or(hex_string);
    let padded = format!("{digits:0>width$}", width = N * 2);
    hex::decode(&padded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .with_context(|| format!("{hex_string:?} is not {N} bytes of hex"))
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::SigningKey;

    use super::*;

    const KEY: &str = "transfer_confidential_2_2.key";

    fn vector(field: &str) -> Vec<u8> {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/attester.json")).unwrap();
        hex::decode(vector[field].as_str().unwrap()).unwrap()
    }

    fn request(public_input_hash: &str) -> RawRequest {
        RawRequest {
            body: format!(r#"{{"publicInputHash":"{public_input_hash}"}}"#),
            key: ExpectedProvingKey {
                name: KEY.into(),
                sha256: [0; 32],
            },
        }
    }

    /// A proof of valid points signed by the test attester over `KEY`'s
    /// verifying key and the public input hash 7.
    fn signed_proof() -> Proof {
        // The BN254 G1 generator (1, 2), which compresses.
        let mut g1 = [0u8; 64];
        g1[31] = 1;
        g1[63] = 2;
        let mut proof = Proof {
            a: g1,
            b: [3; 128],
            c: g1,
            commitment: None,
            attestation: None,
        };
        let compressed = ProofCompressed::try_from(proof).unwrap();
        let keys = RuntimeKeyMetadata::compiled().verifying_keys;
        let mut public_input_hash = [0u8; 32];
        public_input_hash[31] = 7;
        let digest = attester_digest(
            &bytes(&keys[KEY].delta_g2).unwrap(),
            &public_input_hash,
            &Groth16Proof {
                a: &compressed.a,
                b: &compressed.b,
                c: &compressed.c,
                commitment: None,
            },
        )
        .unwrap();
        let (signature, recovery_id) = SigningKey::from_slice(&vector("secretKey"))
            .unwrap()
            .sign_prehash_recoverable(&digest);
        let mut attestation = [0u8; 65];
        attestation[..64].copy_from_slice(&signature.to_bytes());
        attestation[64] = recovery_id.to_byte();
        proof.attestation = Some(ProofAttestation::secp256k1(attestation));
        proof
    }

    #[test]
    fn a_proof_recovers_its_signer_only_for_the_statement_it_was_signed_over() {
        let attester = vector("publicKey");
        // The request writes the hash as the prover takes it: `0x`, no padding.
        let signer = proof_signer(&request("0x7"), signed_proof()).unwrap();
        assert_eq!(signer.as_slice(), attester);

        let other = proof_signer(&request("0x8"), signed_proof());
        assert!(other.map_or(true, |signer| signer.as_slice() != attester));

        let mut unsigned = signed_proof();
        unsigned.attestation = None;
        assert!(proof_signer(&request("0x7"), unsigned).is_err());
    }

    #[test]
    fn headers_and_resolve_entries_are_parsed() {
        let options = TeeCheckOptions::parse(
            [
                "https://prover.example",
                "--signed-policy",
                "devnet",
                "--header",
                "spr-tee-generation=tee-5",
            ]
            .map(String::from)
            .into_iter(),
        )
        .unwrap();
        assert_eq!(options.headers["spr-tee-generation"], "tee-5");
        assert_eq!(options.signed_policy, Some(TeeNetwork::Devnet));
        for policies in [
            &["https://prover.example"][..],
            &[
                "https://prover.example",
                "--policy",
                "p.json",
                "--signed-policy",
                "devnet",
            ],
            &["https://prover.example", "--signed-policy", "testnet"],
        ] {
            assert!(TeeCheckOptions::parse(policies.iter().map(|arg| arg.to_string())).is_err());
        }
        let no_value = [
            "https://prover.example",
            "--policy",
            "p.json",
            "--header",
            "spr-tee-generation",
        ];
        assert!(TeeCheckOptions::parse(no_value.map(String::from).into_iter()).is_err());

        let options = TeeCheckOptions::parse(
            [
                "https://prover.example",
                "--policy",
                "p.json",
                "--resolve",
                "prover.example=127.0.0.1",
            ]
            .map(String::from)
            .into_iter(),
        )
        .unwrap();
        assert_eq!(
            options.resolve,
            [("prover.example".to_owned(), IpAddr::from([127, 0, 0, 1]))]
        );
        let no_address = [
            "https://prover.example",
            "--resolve",
            "prover.example=tunnel",
        ];
        assert!(TeeCheckOptions::parse(no_address.map(String::from).into_iter()).is_err());
    }
}
