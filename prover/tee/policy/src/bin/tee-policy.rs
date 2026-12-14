//! Builds, signs and verifies a network's signed TEE prover policy.
//!
//!   tee-policy build  <network>.json --manifest <release.json> [--version N] [--expires-in-days 90] [--freshness-key K]...
//!   tee-policy sign   <network>.json --key alias/zolana-tee-policy-signer-1
//!   tee-policy sign   <network>.json --yubikey
//!   tee-policy message <network>.json --out <file>
//!   tee-policy attach <network>.json --public-key <hex> --signature <hex>
//!   tee-policy verify <network>.json [--previous <file>] [--min-days-left 14]
//!   tee-policy verify-served <file or https URL> [--min-hours-left 24]
//!
//! Keys are KMS key ids, ARNs or aliases; nothing here holds a private key. A
//! release signer with a YubiKey signs through Yubico's `ykman`. Any other
//! signer outside KMS signs the bytes `message` writes, and `attach` adds that
//! signature.

use std::{
    fs::File,
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, ensure, Context, Result};
use aws_config::{meta::region::RegionProviderChain, BehaviorVersion};
use clap::{Parser, Subcommand};
use spr_prover_tee::{SignedPart, MAX_SIGNED_POLICY_BYTES};
use spr_tee_policy::{
    kms::{kms_public_key, KmsSigner},
    manifest, pins,
    release::{self, MAX_RELEASE_DAYS},
};

/// The keys live in eu-north-1 unless AWS_REGION says otherwise.
const DEFAULT_REGION: &str = "eu-north-1";
const MAX_AGE_SECS: u64 = 600;
/// Run by Yubico's `ykman`, from this checkout.
const YUBIKEY_SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/yubikey_sign.py");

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
    /// Adds one release signer's signature: a KMS key's, or that of the
    /// YubiKey attached to this machine.
    Sign {
        file: PathBuf,
        /// A KMS key id, ARN or alias.
        #[arg(long, required_unless_present = "yubikey")]
        key: Option<String>,
        /// Sign with the Ed25519 key in PIV slot 9c of the one YubiKey
        /// attached, through Yubico's `ykman`.
        #[arg(long, conflicts_with = "key")]
        yubikey: bool,
    },
    /// Prints the release and writes the bytes a release signer outside KMS
    /// signs with plain Ed25519.
    Message {
        file: PathBuf,
        /// A file that does not exist yet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Adds a release signer's signature made over the `message` bytes.
    Attach {
        file: PathBuf,
        /// Lowercase hex of the signer's 32-byte Ed25519 key.
        #[arg(long)]
        public_key: String,
        /// Lowercase hex of the 64-byte signature.
        #[arg(long)]
        signature: String,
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
        Command::Sign { file, key, .. } => {
            let mut part = read(&file)?;
            let public_key = match key {
                Some(key) => {
                    let kms = aws_sdk_kms::Client::new(&aws().await);
                    release::sign(&mut part, &KmsSigner::new(kms, key).await?).await?
                }
                None => {
                    println!("{}", serde_json::to_string_pretty(&release::peek(&part)?)?);
                    let (key, signature) = yubikey_sign(&release::message(&part)?)?;
                    release::attach(&mut part, key, signature)?
                }
            };
            write_signed(&file, &part, &public_key, now)?;
        }
        Command::Message { file, out } => {
            let part = read(&file)?;
            let message = release::message(&part)?;
            // Never the release part itself, by name or through a link.
            File::create_new(&out)
                .and_then(|mut file| file.write_all(&message))
                .with_context(|| {
                    format!("write {}, a file that does not exist yet", out.display())
                })?;
            println!("{}", serde_json::to_string_pretty(&release::peek(&part)?)?);
            println!(
                "{}: {} bytes to sign with plain Ed25519",
                out.display(),
                message.len()
            );
        }
        Command::Attach {
            file,
            public_key,
            signature,
        } => {
            let mut part = read(&file)?;
            let public_key = release::attach(&mut part, fixed(&public_key)?, fixed(&signature)?)?;
            write_signed(&file, &part, &public_key, now)?;
        }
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

/// A lowercase hex key as given, or the key of a KMS key id or alias.
async fn public_key(key: &str) -> Result<String> {
    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(key.to_ascii_lowercase());
    }
    let client = aws_sdk_kms::Client::new(&aws().await);
    Ok(hex::encode(kms_public_key(&client, key).await?))
}

/// Writes a part `public_key` just signed, unless the SDK pins no such release
/// key for the network: clients ignore that signature.
fn write_signed(file: &Path, part: &SignedPart, public_key: &str, now: u64) -> Result<()> {
    let network = release::peek(part)?.network;
    let (keys, threshold) = pins::release_keys(&network)?;
    ensure!(
        keys.iter().any(|key| hex::encode(key) == public_key),
        "{public_key} is not a release key the SDK pins for {network}"
    );
    let signed = release::signed_by(part, &keys, now)?;
    write(file, part)?;
    println!(
        "{public_key} signed {}: {signed} of the {threshold} signatures clients need, from {} pinned keys",
        file.display(),
        keys.len()
    );
    Ok(())
}

/// The key in PIV slot 9c of the YubiKey attached and its plain Ed25519
/// signature over `message`. `ykman` asks for the PIN on the terminal, and the
/// key for a touch when its slot requires one.
fn yubikey_sign(message: &[u8]) -> Result<([u8; 32], [u8; 64])> {
    let output = std::process::Command::new("ykman")
        .args(["script", "--force", YUBIKEY_SCRIPT, &hex::encode(message)])
        .stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .output()
        .context("run ykman, Yubico's YubiKey Manager CLI")?;
    ensure!(output.status.success(), "the YubiKey did not sign");
    let printed = String::from_utf8(output.stdout).context("read what ykman printed")?;
    let (key, signature) = printed
        .trim()
        .split_once(' ')
        .context("ykman printed no key and signature")?;
    Ok((fixed(key)?, fixed(signature)?))
}

fn fixed<const N: usize>(hex: &str) -> Result<[u8; N]> {
    hex::decode(hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .with_context(|| format!("{hex} is not {N} bytes of hex"))
}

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
