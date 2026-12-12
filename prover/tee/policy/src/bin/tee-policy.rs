//! Builds, signs and verifies a network's signed TEE prover policy.
//!
//!   tee-policy build  <network>.json --manifest <release.json> [--version N] [--expires-in-days 90] [--freshness-key K]...
//!   tee-policy sign   <network>.json --key alias/zolana-tee-policy-signer-1
//!   tee-policy sign   <network>.json --key yubikey[:<slot>][@<serial>]
//!   tee-policy public-key --key <key>
//!   tee-policy verify <network>.json [--previous <file>] [--min-days-left 14]
//!   tee-policy verify-served <file or https URL> [--min-hours-left 24]
//!
//! Keys are KMS key ids, ARNs or aliases, or `yubikey[:<slot>][@<serial>]` in a build with
//! the `yubikey` feature: an Ed25519 key in a PIV slot of the one YubiKey that
//! is plugged in, slot 9c unless named, or of the one with that serial number.
//! Nothing here holds a private key.

use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, ensure, Context, Result};
use aws_config::{meta::region::RegionProviderChain, BehaviorVersion};
use clap::{Parser, Subcommand};
use spr_prover_tee::{SignedPart, MAX_SIGNED_POLICY_BYTES};
use spr_tee_policy::{
    kms::{kms_public_key, KmsSigner},
    manifest,
    piv::Slot,
    release::{self, MAX_RELEASE_DAYS},
};

/// The keys live in eu-north-1 unless AWS_REGION says otherwise.
const DEFAULT_REGION: &str = "eu-north-1";
const MAX_AGE_SECS: u64 = 600;

#[derive(Parser)]
#[command(about = "Builds, signs and verifies the signed TEE prover policy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Writes an unsigned release part for the network the file is named after.
    Build {
        file: PathBuf,
        /// The zolana-infra release manifest. The release part approves its
        /// serving generations of this build's wire version; a generation
        /// names another version in `tee_version`.
        #[arg(long)]
        manifest: PathBuf,
        /// Defaults to one above the file's current version, else 1.
        #[arg(long)]
        version: Option<u64>,
        #[arg(long, default_value_t = MAX_RELEASE_DAYS)]
        expires_in_days: u64,
        /// A KMS key or a lowercase hex key; repeat for several. Defaults to
        /// alias/zolana-tee-policy-freshness-<network>.
        #[arg(long = "freshness-key")]
        freshness_keys: Vec<String>,
    },
    /// Adds one release signer's signature.
    Sign {
        file: PathBuf,
        /// A KMS key, or `yubikey[:<slot>][@<serial>]`.
        #[arg(long)]
        key: String,
    },
    /// Prints a key as release signers are pinned: lowercase hex.
    PublicKey {
        /// A KMS key, or `yubikey[:<slot>][@<serial>]`.
        #[arg(long)]
        key: String,
    },
    /// Verifies a release part against the release keys the SDK pins.
    Verify {
        file: PathBuf,
        /// The release part this one replaces; the version must be above it.
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long, default_value_t = 14)]
        min_days_left: u64,
    },
    /// Verifies the file clients download, as they do.
    VerifyServed {
        source: String,
        #[arg(long, default_value_t = 24)]
        min_hours_left: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    match Cli::parse().command {
        Command::Build {
            file,
            manifest: manifest_path,
            version,
            expires_in_days,
            freshness_keys,
        } => {
            ensure!(
                (1..=MAX_RELEASE_DAYS).contains(&expires_in_days),
                "a release part lasts 1 to {MAX_RELEASE_DAYS} days"
            );
            let network = network_of(&file)?;
            let version = match version {
                Some(version) => version,
                None if file.exists() => release::peek(&read(&file)?)?.version + 1,
                None => 1,
            };
            let manifest: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&manifest_path)?)
                    .with_context(|| format!("read {}", manifest_path.display()))?;
            let keys = if freshness_keys.is_empty() {
                vec![format!("alias/zolana-tee-policy-freshness-{network}")]
            } else {
                freshness_keys
            };
            let mut public_keys = Vec::new();
            for key in keys {
                ensure!(
                    yubikey_slot(&key)?.is_none(),
                    "a freshness key is a KMS key: the function that signs with it holds no YubiKey"
                );
                public_keys.push(public_key(&key).await?);
            }
            let part = release::build(
                &network,
                version,
                now + expires_in_days * 86_400,
                public_keys,
                manifest::policy(&manifest, MAX_AGE_SECS)?,
            )?;
            write(&file, &part)?;
            println!("{}: {network} version {version}, unsigned", file.display());
        }
        Command::Sign { file, key } => {
            let mut part = read(&file)?;
            let public_key = match yubikey_slot(&key)? {
                Some(slot) => sign_with_yubikey(&mut part, slot).await?,
                None => {
                    let client = aws_sdk_kms::Client::new(&aws().await);
                    release::sign(&mut part, &KmsSigner::new(client, key).await?).await?
                }
            };
            write(&file, &part)?;
            println!(
                "{public_key} signed {}, {} signatures",
                file.display(),
                part.signatures.len()
            );
        }
        Command::PublicKey { key } => println!("{}", public_key(&key).await?),
        Command::Verify {
            file,
            previous,
            min_days_left,
        } => {
            let previous = previous.as_deref().map(read).transpose()?;
            let approved = release::verify(&read(&file)?, now, min_days_left, previous.as_ref())?;
            println!(
                "{}: {} version {}, verified",
                file.display(),
                approved.network,
                approved.version
            );
        }
        Command::VerifyServed {
            source,
            min_hours_left,
        } => {
            let body = if source.starts_with("https://") {
                let response = reqwest::get(&source).await?.error_for_status()?;
                response.bytes().await?.to_vec()
            } else {
                std::fs::read(&source).with_context(|| format!("read {source}"))?
            };
            ensure!(
                body.len() <= MAX_SIGNED_POLICY_BYTES,
                "{source} is too large"
            );
            let verified = release::verify_served(&body, now, min_hours_left)?;
            println!(
                "{source}: {} version {}, in force until {} (Unix seconds), verified",
                verified.release.network,
                verified.release.version,
                verified.expires_at()
            );
        }
    }
    Ok(())
}

async fn aws() -> aws_config::SdkConfig {
    let region = RegionProviderChain::default_provider().or_else(DEFAULT_REGION);
    aws_config::defaults(BehaviorVersion::latest())
        .region(region)
        .load()
        .await
}

/// A lowercase hex key as given, or the key of a YubiKey slot or of a KMS key
/// id or alias.
async fn public_key(key: &str) -> Result<String> {
    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(key.to_ascii_lowercase());
    }
    if let Some(slot) = yubikey_slot(key)? {
        return yubikey_public_key(slot);
    }
    let client = aws_sdk_kms::Client::new(&aws().await);
    Ok(hex::encode(kms_public_key(&client, key).await?))
}

/// A PIV slot, and the serial number of its YubiKey when one is named.
type YubiKeySlot = (Slot, Option<u32>);

/// The slot `key` names as `yubikey[:<slot>][@<serial>]`; nothing for a KMS key.
fn yubikey_slot(key: &str) -> Result<Option<YubiKeySlot>> {
    let Some(rest) = key.strip_prefix("yubikey") else {
        return Ok(None);
    };
    let (slot, serial) = match rest.split_once('@') {
        Some((slot, serial)) => {
            let serial = serial
                .parse()
                .with_context(|| format!("{serial:?} is no YubiKey serial number"))?;
            (slot, Some(serial))
        }
        None => (rest, None),
    };
    let slot = match slot.strip_prefix(':') {
        Some(slot) => slot.parse()?,
        None if slot.is_empty() => Slot::SIGNATURE,
        None => return Ok(None),
    };
    Ok(Some((slot, serial)))
}

/// Shows the signer what the YubiKey is about to sign, then signs: the PIN
/// and the touch approve the release printed here.
#[cfg(feature = "yubikey")]
async fn sign_with_yubikey(part: &mut SignedPart, (slot, serial): YubiKeySlot) -> Result<String> {
    let signer = spr_tee_policy::yubikey::open(slot, serial)?;
    let key = signer.key();
    eprintln!("{}", serde_json::to_string_pretty(&release::peek(part)?)?);
    eprintln!(
        "YubiKey {} signs this release with slot {slot}, key {}{}",
        signer.serial(),
        hex::encode(key.public_key),
        if key.touch_required {
            ": touch it when it blinks"
        } else {
            ""
        }
    );
    release::sign(part, &signer).await
}

#[cfg(feature = "yubikey")]
fn yubikey_public_key((slot, serial): YubiKeySlot) -> Result<String> {
    let signer = spr_tee_policy::yubikey::open(slot, serial)?;
    Ok(hex::encode(signer.key().public_key))
}

#[cfg(not(feature = "yubikey"))]
async fn sign_with_yubikey(_part: &mut SignedPart, _key: YubiKeySlot) -> Result<String> {
    bail!(NO_YUBIKEY)
}

#[cfg(not(feature = "yubikey"))]
fn yubikey_public_key(_key: YubiKeySlot) -> Result<String> {
    bail!(NO_YUBIKEY)
}

#[cfg(not(feature = "yubikey"))]
const NO_YUBIKEY: &str = "this build reads KMS keys only: build tee-policy with --features yubikey";

fn network_of(file: &Path) -> Result<String> {
    match file.file_stem().and_then(|stem| stem.to_str()) {
        Some(network) if !network.is_empty() => Ok(network.into()),
        _ => bail!("name the file <network>.json"),
    }
}

fn read(file: &Path) -> Result<SignedPart> {
    let bytes = std::fs::read(file).with_context(|| format!("read {}", file.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a release part", file.display()))
}

fn write(file: &Path, part: &SignedPart) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(part)?;
    bytes.push(b'\n');
    std::fs::write(file, bytes).with_context(|| format!("write {}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_yubikey_slot_apart_from_a_kms_key() {
        let named = |key| {
            let (slot, serial) = yubikey_slot(key).unwrap()?;
            Some((slot.to_string(), serial))
        };
        assert_eq!(named("yubikey"), Some(("9c".into(), None)));
        assert_eq!(named("yubikey:82"), Some(("82".into(), None)));
        assert_eq!(
            named("yubikey@36932985"),
            Some(("9c".into(), Some(36_932_985)))
        );
        assert_eq!(
            named("yubikey:82@36932985"),
            Some(("82".into(), Some(36_932_985)))
        );
        for kms in [
            "alias/zolana-tee-policy-signer-1",
            "alias/yubikey",
            "yubikey-signer",
            "1234abcd-12ab-34cd-56ef-1234567890ab",
        ] {
            assert_eq!(named(kms), None, "{kms}");
        }
        for malformed in [
            "yubikey:9b",
            "yubikey:",
            "yubikey@",
            "yubikey:82@nano",
            "yubikey@-1",
        ] {
            assert!(yubikey_slot(malformed).is_err(), "{malformed}");
        }
    }
}
