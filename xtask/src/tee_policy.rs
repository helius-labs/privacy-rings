//! Writes a standalone deployment policy for review.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use rand_core::{OsRng, TryRngCore};
use reqwest::Url;
use spr_client::{
    prover::tee::{
        v2::{self, inspect, Attestation, AttestedIdentity, VERSION},
        NitroMeasurement, TeePolicy, TeePolicyFile, ATTESTATION_PATH, HEADER_VERSION,
        MAX_ATTESTATION_BYTES,
    },
    ProverClient,
};

const MEASURE: &str = "prover/server/nitro/build-eif.sh";

pub struct TeePolicyOptions {
    pub prover_url: String,
    pub policy: PathBuf,
    /// Start a new pin instead of extending the pinned one.
    pub replace: bool,
    pub expect_pcrs: Option<PathBuf>,
    pub pin_key: bool,
}

struct Pin<'a> {
    current: Option<&'a v2::TeePolicy>,
    identity: &'a AttestedIdentity,
    built: Option<&'a NitroMeasurement>,
    pin_key: bool,
}

impl TeePolicyOptions {
    pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let usage = "usage: tee-policy <prover-url> --policy <file> [--replace] [--expect-pcrs <file>] [--pin-key]";
        let mut options = Self {
            prover_url: args.next().context(usage)?,
            policy: PathBuf::new(),
            replace: false,
            expect_pcrs: None,
            pin_key: false,
        };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--replace" => options.replace = true,
                "--expect-pcrs" => options.expect_pcrs = Some(args.next().context(usage)?.into()),
                "--pin-key" => options.pin_key = true,
                "--policy" => options.policy = args.next().context(usage)?.into(),
                other => bail!("tee-policy unexpected arg {other:?}"),
            }
        }
        if options.policy.as_os_str().is_empty() {
            bail!("{usage}");
        }
        Ok(options)
    }

    pub fn run(self, root: &Path) -> Result<()> {
        // The key comes from the environment, a command line argument shows in the process list.
        let mut prover_url = Url::parse(&self.prover_url)?;
        if let Ok(key) = std::env::var("PROVER_API_KEY") {
            prover_url.query_pairs_mut().append_pair("api-key", &key);
        }
        let built = self.expect_pcrs.as_deref().map(read_pcrs).transpose()?;
        let attestation = fetch_attestation(&prover_url)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let identity = inspect(&attestation, now)?;

        let policy_path = root.join(&self.policy);
        let current = if !self.replace && policy_path.try_exists()? {
            match TeePolicy::from_file_json(&fs::read_to_string(&policy_path)?)? {
                TeePolicy::V2(policy) => Some(*policy),
                TeePolicy::V1(_) => bail!(
                    "{} pins a v1 deployment; --replace writes a v2 pin over it",
                    self.policy.display()
                ),
            }
        } else {
            None
        };
        let policy = Pin {
            current: current.as_ref(),
            identity: &identity,
            built: built.as_ref(),
            pin_key: self.pin_key,
        }
        .extend()?;

        let prover = ProverClient::new(prover_url.into()).with_fixed_tee(policy.clone());
        let attested = prover
            .attest()
            .context("prover fails the candidate policy")?;
        prover
            .check_proving_keys()
            .context("encrypted proving key check failed")?;
        write_pin(&policy_path, policy)?;
        println!("pinned {attested}");
        Ok(())
    }
}

impl Pin<'_> {
    /// The pinned measurements plus the live prover's, refusing a prover the pin cannot extend to.
    fn extend(self) -> Result<v2::TeePolicy> {
        let Self {
            current,
            identity,
            built,
            pin_key,
        } = self;
        let measurement = &identity.identity.measurement;
        matches_build(measurement, built)?;
        let mut policy = current
            .cloned()
            .unwrap_or_else(|| v2::TeePolicy::new(Vec::new()));
        if policy
            .hpke_public_key
            .is_some_and(|pinned| pinned != identity.hpke_public_key)
        {
            bail!("prover holds another key than the pinned one, rerun with --replace");
        }
        if pin_key {
            policy.hpke_public_key = Some(identity.hpke_public_key);
        }
        push_new(&mut policy.measurements, measurement.clone());
        Ok(policy)
    }
}

fn matches_build(live: &NitroMeasurement, built: Option<&NitroMeasurement>) -> Result<()> {
    let built = built.with_context(|| {
        format!("pinning an aws-nitro prover needs --expect-pcrs <file>, the measurements.json of {MEASURE}")
    })?;
    if live != built {
        bail!("live PCR0 to PCR2 differ from --expect-pcrs, refusing to pin");
    }
    Ok(())
}

fn read_pcrs(path: &Path) -> Result<NitroMeasurement> {
    let json = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_pcrs(&json).with_context(|| format!("reading {}", path.display()))
}

fn parse_pcrs(json: &str) -> Result<NitroMeasurement> {
    let file: serde_json::Value = serde_json::from_str(json)?;
    // Only build-eif.sh writes source: "measure"; refuse other PCR records,
    // such as raw `nitro-cli describe-eif` output.
    if file.get("source").and_then(serde_json::Value::as_str) != Some("measure") {
        bail!("the PCR file is not the measurements.json of {MEASURE}");
    }
    let pcr = |name: &str| -> Result<[u8; 48]> {
        let value = file
            .get(name)
            .and_then(serde_json::Value::as_str)
            .with_context(|| format!("{name} is missing"))?;
        hex::FromHex::from_hex(value).with_context(|| format!("{name} is not 48 bytes of hex"))
    };
    Ok(NitroMeasurement {
        pcr0: pcr("PCR0")?,
        pcr1: pcr("PCR1")?,
        pcr2: pcr("PCR2")?,
    })
}

fn fetch_attestation(prover_url: &Url) -> Result<Attestation> {
    let mut nonce = [0u8; 32];
    OsRng.try_fill_bytes(&mut nonce)?;
    let mut url = prover_url.clone();
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("prover URL cannot take a path"))?
        .pop_if_empty()
        .extend(
            ATTESTATION_PATH
                .split('/')
                .filter(|segment| !segment.is_empty()),
        );
    url.query_pairs_mut()
        .append_pair("nonce", &hex::encode(nonce));
    // reqwest errors print the URL, and the URL carries the API key.
    // A deployment that runs provers of two wire versions routes on the header.
    let response = reqwest::blocking::Client::new()
        .get(url)
        .header(HEADER_VERSION, VERSION)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|e| anyhow::anyhow!("attestation request failed, {}", e.without_url()))?;
    let mut body = Vec::new();
    response
        .take(MAX_ATTESTATION_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| anyhow::anyhow!("attestation read failed, {}", e.kind()))?;
    if body.len() > MAX_ATTESTATION_BYTES {
        bail!("attestation exceeds {MAX_ATTESTATION_BYTES} bytes");
    }
    serde_json::from_slice(&body).context("attestation is malformed")
}

fn push_new<T: PartialEq>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

fn write_pin(path: &Path, policy: v2::TeePolicy) -> Result<()> {
    let file = serde_json::to_string_pretty(&TeePolicyFile {
        deployment: Some(policy.into()),
    })?;
    fs::write(path, format!("{file}\n"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use spr_client::prover::tee::v2::HPKE_PUBLIC_KEY_LEN;

    use super::*;

    #[test]
    fn policy_generation_requires_a_caller_supplied_file() {
        assert!(TeePolicyOptions::parse(["https://prover.example".into()].into_iter()).is_err());
        let options = TeePolicyOptions::parse(
            [
                "https://prover.example".into(),
                "--policy".into(),
                "reviewed-policy.json".into(),
            ]
            .into_iter(),
        )
        .unwrap();
        assert_eq!(options.policy, PathBuf::from("reviewed-policy.json"));
    }

    fn measurement(pcr2: u8) -> NitroMeasurement {
        NitroMeasurement {
            pcr0: [1; 48],
            pcr1: [2; 48],
            pcr2: [pcr2; 48],
        }
    }

    /// A captured `v1` document under a `v2` key: inspection checks only what
    /// AWS signs, not the report data.
    fn live(fixture: &str) -> AttestedIdentity {
        let fixture: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let document = hex::decode(
            fixture["attestation"]["evidence"]["document"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let attestation = Attestation::nitro([0x22; HPKE_PUBLIC_KEY_LEN], document);
        inspect(&attestation, fixture["captured_at"].as_u64().unwrap()).unwrap()
    }

    #[test]
    fn pin_key_pins_the_attested_nitro_key() {
        let nitro = live(include_str!(
            "../../prover/tee/testdata/nitro_live_attestation.json"
        ));
        let found = &nitro.identity.measurement;
        let pin = |current, pin_key| {
            Pin {
                current,
                identity: &nitro,
                built: Some(found),
                pin_key,
            }
            .extend()
        };
        assert_eq!(pin(None, false).unwrap().hpke_public_key, None);
        let pinned = pin(None, true).unwrap();
        assert_eq!(pinned.hpke_public_key, Some(nitro.hpke_public_key));
        assert_eq!(
            pin(Some(&pinned), false).unwrap().hpke_public_key,
            Some(nitro.hpke_public_key)
        );
        let mut other = v2::TeePolicy::new(vec![found.clone()]);
        other.hpke_public_key = Some([0; HPKE_PUBLIC_KEY_LEN]);
        assert!(pin(Some(&other), true).is_err());
        let unbuilt = Pin {
            current: None,
            identity: &nitro,
            built: None,
            pin_key: true,
        };
        assert!(unbuilt.extend().is_err());
    }

    #[test]
    fn a_nitro_pin_needs_the_built_pcrs_and_their_match() {
        let live = measurement(3);
        assert!(matches_build(&live, None).is_err());
        assert!(matches_build(&live, Some(&measurement(4))).is_err());
        assert!(matches_build(&live, Some(&measurement(3))).is_ok());
    }

    #[test]
    fn the_pcr_file_keeps_pcr0_to_pcr2_and_ignores_the_rest() {
        let mut file = serde_json::json!({
            "source": "measure",
            "HashAlgorithm": "Sha384 { ... }",
            "PCR0": "01".repeat(48),
            "PCR1": "02".repeat(48),
            "PCR2": "03".repeat(48),
            "nitro_cli": "1.4.2",
        });
        assert_eq!(parse_pcrs(&file.to_string()).unwrap(), measurement(3));
        file["source"] = "describe-eif".into();
        assert!(parse_pcrs(&file.to_string()).is_err());
        file.as_object_mut().unwrap().remove("source");
        assert!(parse_pcrs(&file.to_string()).is_err());
        file["source"] = "measure".into();
        file["PCR2"] = "03".repeat(47).into();
        assert!(parse_pcrs(&file.to_string()).is_err());
        file.as_object_mut().unwrap().remove("PCR2");
        assert!(parse_pcrs(&file.to_string()).is_err());
    }
}
