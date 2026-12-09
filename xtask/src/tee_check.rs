//! Proves a live TEE prover end to end through the SDK, encrypted to its attested key.

use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

use anyhow::{bail, ensure, Context, Result};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue},
    Url,
};
use solana_secp256k1_recover::secp256k1_recover;
use spr_client::{
    error::ClientError,
    prover::{
        known_proving_keys, ExpectedProvingKey, Proof, ProofCompressed, ProveRequest, Prover,
        ProverClient, RuntimeKeyMetadata,
    },
};
use spr_interface::attester::{attester_digest, is_low_s, Groth16Proof, ProofAttestation};
use zeroize::Zeroizing;

use crate::prover_tee::ProverTee;

pub struct TeeCheckOptions {
    pub prover_url: String,
    /// The policy the prover must attest to: a network's signed policy,
    /// downloaded and verified against the release keys the SDK pins as a
    /// wallet does, or a caller-supplied reviewed policy file.
    pub tee: ProverTee,
    /// A raw prover request body and the proving key it targets.
    pub proof: Option<(PathBuf, String)>,
    /// Sent with every request, the signed policy download included, so
    /// never a secret. A deployment that serves several enclave generations
    /// routes on one, so a generation that is not the active one can be
    /// checked.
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
            "usage: tee-check <prover-url> (--signed-policy <mainnet|devnet> | --policy <policy.json>) [--header <name>=<value>]... [--resolve <host>=<ip>]... [--prove <request.json> <key name>]";
        let prover_url = args.next().context(usage)?;
        let mut tee = None;
        let mut proof = None;
        let mut headers = HeaderMap::new();
        let mut resolve = Vec::new();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--signed-policy" | "--policy" => {
                    if tee.is_some() {
                        bail!("tee-check takes one of --signed-policy and --policy, once");
                    }
                    let value = args.next().context(usage)?;
                    let policy = match arg.as_str() {
                        "--signed-policy" => ProverTee::network(&value),
                        _ => ProverTee::file(&PathBuf::from(value)),
                    };
                    tee = Some(policy.with_context(|| arg.clone())?);
                }
                "--prove" => {
                    proof = Some((
                        PathBuf::from(args.next().context(usage)?),
                        args.next().context(usage)?,
                    ))
                }
                "--header" => {
                    let header = args.next().context(usage)?;
                    let (name, value) = header
                        .split_once('=')
                        .with_context(|| format!("header {header:?} is not <name>=<value>"))?;
                    headers.append(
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
                    resolve.push((host.to_owned(), ip));
                }
                other => bail!("tee-check unexpected arg {other:?}"),
            }
        }
        let Some(tee) = tee else {
            bail!("tee-check requires --signed-policy <mainnet|devnet> or --policy <policy.json>");
        };
        Ok(Self {
            prover_url,
            tee,
            proof,
            headers,
            resolve,
        })
    }

    pub fn run(self) -> Result<()> {
        let mut url = Url::parse(&self.prover_url)?;
        // The key comes from the environment, a command line argument shows in the process list.
        if let Ok(key) = std::env::var("PROVER_API_KEY") {
            url.query_pairs_mut().append_pair("api-key", &key);
        }
        let mut http = reqwest::blocking::Client::builder().default_headers(self.headers);
        for (host, ip) in &self.resolve {
            // The port is the URL's: reqwest ignores the one given here.
            http = http.resolve(host, SocketAddr::new(*ip, 0));
        }
        let http = http.build().context("HTTP client")?;
        if let ProverTee::Network(network) = &self.tee {
            println!("policy: the signed {} policy", network.as_str());
        }
        let prover = self.tee.apply(ProverClient::with_client(url.into(), http));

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
            // Every proof instruction carries the attester's signature, so a
            // prover that names no attester returns no usable proof.
            let attester = report
                .attester
                .context("the prover names no attester to check the proof's signature against")?;
            let signer = proof_signer(&request, proof).context("proof attestation")?;
            ensure!(
                signer == attester,
                "the proof is signed by {}, not by the prover's attester",
                hex::encode(signer)
            );
            println!("proof signed by the attester");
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
    secp256k1_recover(&digest, *recovery_id, signature)
        .map(|key| key.to_bytes())
        .map_err(|error| anyhow::anyhow!("the attestation recovers no key: {error}"))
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
    use spr_client::prover::tee::{TeeNetwork, TeePolicy};

    use super::*;

    const POLICY: &str = include_str!("../../prover/tee/testdata/probe_policy.json");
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

    fn parse(args: &[&str]) -> Result<TeeCheckOptions> {
        TeeCheckOptions::parse(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn parses_a_signed_or_fixed_policy_and_rejects_missing_or_conflicting_flags() {
        let options = parse(&["https://prover.example", "--signed-policy", "devnet"]).unwrap();
        assert_eq!(options.tee, ProverTee::Network(TeeNetwork::Devnet));

        let path = std::env::temp_dir().join(format!(
            "zolana-tee-check-policy-{}.json",
            std::process::id()
        ));
        fs::write(&path, POLICY).unwrap();
        let file = path.display().to_string();
        let options = parse(&["https://prover.example", "--policy", &file]).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(
            options.tee,
            ProverTee::Fixed(TeePolicy::from_file_json(POLICY).unwrap())
        );

        let missing = parse(&["https://prover.example"]).err().unwrap();
        assert_eq!(
            missing.to_string(),
            "tee-check requires --signed-policy <mainnet|devnet> or --policy <policy.json>"
        );

        for conflict in [
            &[
                "https://prover.example",
                "--signed-policy",
                "devnet",
                "--policy",
                "/nonexistent/policy.json",
            ][..],
            &[
                "https://prover.example",
                "--signed-policy",
                "devnet",
                "--signed-policy",
                "mainnet",
            ],
        ] {
            let error = parse(conflict).err().unwrap();
            assert_eq!(
                error.to_string(),
                "tee-check takes one of --signed-policy and --policy, once",
                "{conflict:?}"
            );
        }

        for (flag, value) in [
            ("--signed-policy", "testnet"),
            ("--policy", "/nonexistent/policy.json"),
        ] {
            let error = parse(&["https://prover.example", flag, value])
                .err()
                .unwrap();
            assert_eq!(error.to_string(), flag, "{error:#}");
        }
    }

    #[test]
    fn headers_and_resolve_entries_are_parsed() {
        let options = parse(&[
            "https://prover.example",
            "--signed-policy",
            "devnet",
            "--header",
            "spr-tee-generation=tee-5",
        ])
        .unwrap();
        assert_eq!(options.headers["spr-tee-generation"], "tee-5");
        let no_value = [
            "https://prover.example",
            "--signed-policy",
            "devnet",
            "--header",
            "spr-tee-generation",
        ];
        assert!(parse(&no_value).is_err());

        let options = parse(&[
            "https://prover.example",
            "--signed-policy",
            "devnet",
            "--resolve",
            "prover.example=127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            options.resolve,
            [("prover.example".to_owned(), IpAddr::from([127, 0, 0, 1]))]
        );
        let no_address = [
            "https://prover.example",
            "--signed-policy",
            "devnet",
            "--resolve",
            "prover.example=tunnel",
        ];
        assert!(parse(&no_address).is_err());
    }
}
