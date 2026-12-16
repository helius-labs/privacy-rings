//! Enforces the dependency rules on the Xark circuit framework (see the root
//! CLAUDE.md):
//!
//! - on-chain crates (`programs/`, `program-libs/`) never link Xark or
//!   `spr-circuit`;
//! - the wallet SDK crates (`spr-keypair`, `spr-transaction`, `spr-instruction`)
//!   stay free of them: circuit types live in `spr-circuit`;
//! - `spr-program` reaches them only through optional dependencies, so its
//!   on-chain features (`cpi`, `compression`, `verifier`) do not pull them in.
//!
//! These rules cover the normal and build graph, so tests may pull in what they
//! need. Crates under `protocol-ops/` must also keep those graphs free of `sdk-libs`.
//!
//! Only `xtask` turns on `spr-client`'s `fixed-tee-policy`, in any dependency
//! kind: a workspace build unifies the feature on through `xtask`, so a crate
//! that named it would ship fixed prover pins and still pass every such build.
//! `spr-client` turns it on for its own tests alone, through a dev-dependency
//! on itself: a feature that listed it would hand fixed pins to every dependent.

use std::{path::Path, process::Command};

use anyhow::{bail, Context, Result};
use serde_json::Value;

const CIRCUIT_CRATES: &[&str] = &[
    "spr-circuit",
    "xark",
    "xark-cli",
    "xark-groth16",
    "xark-wasm",
];
const CIRCUIT_FREE_SDK: &[&str] = &["spr-keypair", "spr-transaction", "spr-instruction"];
const OPTIONAL_CIRCUIT: &[&str] = &["spr-program"];
const FIXED_TEE_POLICY: (&str, &str) = ("spr-client", "fixed-tee-policy");
/// `xtask` attests provers no signed policy covers yet.
const FIXED_TEE_POLICY_USER: &str = "xtask";

struct Dependency {
    name: String,
    /// The name the package gives the dependency, which its features forward under.
    rename: Option<String>,
    optional: bool,
    dev: bool,
    sdk: bool,
    features: Vec<String>,
}

struct Package {
    name: String,
    dependencies: Vec<Dependency>,
    /// What the package's own features turn on, `<dependency>/<feature>` entries included.
    forwards: Vec<String>,
    protocol: bool,
    onchain: bool,
}

pub fn run(root: &Path) -> Result<()> {
    let violations = violations(&packages(root)?);
    if violations.is_empty() {
        println!("check-deps: ok");
        return Ok(());
    }
    for violation in &violations {
        eprintln!("check-deps: {violation}");
    }
    bail!("{} dependency rule violation(s)", violations.len())
}

fn packages(root: &Path) -> Result<Vec<Package>> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .output()
        .context("running cargo metadata")?;
    if !output.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let metadata: Value = serde_json::from_slice(&output.stdout).context("cargo metadata json")?;
    metadata
        .get("packages")
        .and_then(Value::as_array)
        .context("cargo metadata has no packages")?
        .iter()
        .map(|package| {
            let field = |key: &str| {
                package
                    .get(key)
                    .and_then(Value::as_str)
                    .with_context(|| format!("a package without {key}"))
            };
            let dependencies = package
                .get("dependencies")
                .and_then(Value::as_array)
                .context("a package without dependencies")?
                .iter()
                .map(|dependency| {
                    Ok(Dependency {
                        name: dependency
                            .get("name")
                            .and_then(Value::as_str)
                            .context("a dependency without a name")?
                            .to_string(),
                        rename: dependency
                            .get("rename")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        optional: dependency
                            .get("optional")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        dev: dependency.get("kind").and_then(Value::as_str) == Some("dev"),
                        sdk: dependency
                            .get("path")
                            .and_then(Value::as_str)
                            .is_some_and(|path| path.contains("/sdk-libs/")),
                        features: strings(dependency.get("features")),
                    })
                })
                .collect::<Result<_>>()?;
            let manifest = field("manifest_path")?;
            Ok(Package {
                name: field("name")?.to_string(),
                protocol: manifest.contains("/protocol-ops/"),
                onchain: manifest.contains("/programs/") || manifest.contains("/program-libs/"),
                forwards: package
                    .get("features")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|features| features.values())
                    .flat_map(|enabled| strings(Some(enabled)))
                    .collect(),
                dependencies,
            })
        })
        .collect()
}

fn strings(list: Option<&Value>) -> Vec<String> {
    list.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn violations(packages: &[Package]) -> Vec<String> {
    let mut violations = Vec::new();
    for package in packages {
        let (client, fixed) = FIXED_TEE_POLICY;
        if package.name == client {
            // A feature cannot list itself, so a match is `default` or another
            // feature. The client's dev-dependency on itself reaches no dependent.
            if package.forwards.iter().any(|enabled| enabled == fixed) {
                violations.push(format!(
                    "{client} turns on {fixed} from another of its features: every crate that depends on it would hold fixed prover pins"
                ));
            }
        } else if package.name != FIXED_TEE_POLICY_USER {
            let turns_on = package
                .dependencies
                .iter()
                .filter(|dependency| dependency.name == client)
                .any(|dependency| {
                    let forwarded = dependency.rename.as_deref().unwrap_or(client);
                    dependency.features.iter().any(|feature| feature == fixed)
                        || package.forwards.iter().any(|enabled| {
                            *enabled == format!("{forwarded}/{fixed}")
                                || *enabled == format!("{forwarded}?/{fixed}")
                        })
                });
            if turns_on {
                violations.push(format!(
                    "{} turns on {client}/{fixed}: fixed prover pins are for xtask operator tooling",
                    package.name
                ));
            }
        }
        if package.protocol {
            for dependency in package
                .dependencies
                .iter()
                .filter(|dependency| !dependency.dev && dependency.sdk)
            {
                violations.push(format!("{} depends on SDK crate {}: protocol operations use program-libs and protocol crates", package.name, dependency.name));
            }
        }
        for dependency in package.dependencies.iter().filter(|dependency| {
            !dependency.dev && CIRCUIT_CRATES.contains(&dependency.name.as_str())
        }) {
            let name = package.name.as_str();
            if package.onchain {
                violations.push(format!(
                    "{name} depends on {}: on-chain crates do not link the circuit framework",
                    dependency.name
                ));
            } else if CIRCUIT_FREE_SDK.contains(&name) {
                violations.push(format!(
                    "{name} depends on {}: circuit types live in spr-circuit",
                    dependency.name
                ));
            } else if OPTIONAL_CIRCUIT.contains(&name) && !dependency.optional {
                violations.push(format!(
                    "{name} depends on {} unconditionally: keep it behind a client feature",
                    dependency.name
                ));
            }
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_crates_reject_sdk_dependencies_including_optional_ones() {
        let packages = [Package {
            name: "forester".into(),
            protocol: true,
            onchain: false,
            forwards: vec![],
            dependencies: vec![Dependency {
                name: "spr-client".into(),
                rename: None,
                optional: true,
                dev: false,
                sdk: true,
                features: vec![],
            }],
        }];
        assert_eq!(violations(&packages), vec!["forester depends on SDK crate spr-client: protocol operations use program-libs and protocol crates"]);
    }

    fn package(name: &str, onchain: bool, dependency: &str, optional: bool) -> Package {
        Package {
            name: name.into(),
            protocol: false,
            onchain,
            forwards: vec![],
            dependencies: vec![Dependency {
                name: dependency.into(),
                rename: None,
                optional,
                dev: false,
                sdk: false,
                features: vec![],
            }],
        }
    }

    #[test]
    fn onchain_crates_reject_the_circuit_framework() {
        let packages = [package("shielded-pool-program", true, "spr-circuit", true)];
        assert_eq!(violations(&packages), vec!["shielded-pool-program depends on spr-circuit: on-chain crates do not link the circuit framework"]);
    }

    #[test]
    fn wallet_sdk_crates_reject_the_circuit_framework() {
        let packages = [package("spr-transaction", false, "xark", true)];
        assert_eq!(
            violations(&packages),
            vec!["spr-transaction depends on xark: circuit types live in spr-circuit"]
        );
    }

    #[test]
    fn spr_program_reaches_the_circuit_framework_only_optionally() {
        let required = [package("spr-program", false, "xark-groth16", false)];
        assert_eq!(violations(&required), vec!["spr-program depends on xark-groth16 unconditionally: keep it behind a client feature"]);
        let optional = [package("spr-program", false, "xark-groth16", true)];
        assert!(violations(&optional).is_empty());
    }

    #[test]
    fn only_xtask_and_the_client_tests_turn_on_fixed_prover_pins() {
        let refused = "spr-cli turns on spr-client/fixed-tee-policy: fixed prover pins are for xtask operator tooling";
        for dev in [false, true] {
            let mut named = package("spr-cli", false, "spr-client", false);
            named.dependencies[0].dev = dev;
            assert!(violations(&[named]).is_empty());

            let mut named = package("spr-cli", false, "spr-client", false);
            named.dependencies[0].dev = dev;
            named.dependencies[0].features = vec!["fixed-tee-policy".into()];
            assert_eq!(violations(&[named]), vec![refused]);
        }
        for forward in [
            "spr-client/fixed-tee-policy",
            "spr-client?/fixed-tee-policy",
        ] {
            let mut forwarded = package("spr-cli", false, "spr-client", false);
            forwarded.forwards = vec![forward.into()];
            assert_eq!(violations(&[forwarded]), vec![refused]);
        }
        // A feature forwards under the name the package gives the dependency.
        for forward in ["client/fixed-tee-policy", "client?/fixed-tee-policy"] {
            let mut renamed = package("spr-cli", false, "spr-client", false);
            renamed.dependencies[0].rename = Some("client".into());
            renamed.forwards = vec![forward.into()];
            assert_eq!(violations(&[renamed]), vec![refused]);
        }
        let mut other = package("spr-cli", false, "spr-api", false);
        other.forwards = vec!["fixed-tee-policy".into()];
        assert!(violations(&[other]).is_empty());

        let mut xtask = package(FIXED_TEE_POLICY_USER, false, "spr-client", false);
        xtask.dependencies[0].features = vec!["fixed-tee-policy".into()];
        assert!(violations(&[xtask]).is_empty());
    }

    #[test]
    fn the_client_turns_on_fixed_prover_pins_for_its_tests_alone() {
        // What `cargo metadata` reports for the client: its features, and the
        // dev-dependency on itself that its tests build with.
        let mut client = package("spr-client", false, "spr-client", false);
        client.dependencies[0].dev = true;
        client.dependencies[0].features = vec!["fixed-tee-policy".into()];
        client.forwards = vec!["dep:reqwest".into(), "reqwest".into()];
        assert!(violations(&[client]).is_empty());

        // `default = ["reqwest", "fixed-tee-policy"]`, or any feature listing it.
        let mut shipped = package("spr-client", false, "spr-client", false);
        shipped.dependencies[0].dev = true;
        shipped.forwards = vec!["reqwest".into(), "fixed-tee-policy".into()];
        assert_eq!(
            violations(&[shipped]),
            vec!["spr-client turns on fixed-tee-policy from another of its features: every crate that depends on it would hold fixed prover pins"]
        );
    }

    #[test]
    fn circuit_crates_and_dev_dependencies_are_allowed() {
        let mut packages = [package("timelock-escrow-program", false, "xark", false)];
        assert!(violations(&packages).is_empty());
        packages[0].onchain = true;
        packages[0].dependencies[0].dev = true;
        assert!(violations(&packages).is_empty());
    }
}
