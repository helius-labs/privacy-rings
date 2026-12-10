//! The enclave measurements a zolana-infra release manifest serves.

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use spr_prover_tee::{TeePolicy, VERSION};

const PRIMARY: &str = "tee-1";
/// The wire version of a generation whose record names none.
const FIRST_VERSION: &str = "v1";

/// The PCRs of the generations the manifest serves at this build's wire
/// version, in `nitro_serving` order. A record names its version in
/// `tee_version`. A client of one version cannot talk to an enclave of another,
/// and each version's clients download their own policy file, so a file lists
/// only the images its readers can reach.
pub fn measurements(manifest: &Value) -> Result<Vec<Value>> {
    let mut generations = manifest
        .get("nitro_generations")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if !generations.contains_key(PRIMARY) {
        if let Some(original) = manifest.get("nitro_measurements").filter(|v| !v.is_null()) {
            generations.insert(PRIMARY.into(), original.clone());
        }
    }
    let serving: Vec<String> = match manifest.get("nitro_serving").and_then(Value::as_array) {
        Some(names) if !names.is_empty() => names
            .iter()
            .map(|name| {
                name.as_str()
                    .map(str::to_owned)
                    .context("nitro_serving holds a non-string")
            })
            .collect::<Result<_>>()?,
        _ => vec![manifest
            .get("nitro_active_generation")
            .and_then(Value::as_str)
            .unwrap_or(PRIMARY)
            .to_owned()],
    };
    let mut measurements = Vec::new();
    for name in &serving {
        let Some(record) = generations.get(name) else {
            bail!("nitro_serving names an unknown generation: {name}");
        };
        if tee_version(name, record)? != VERSION {
            continue;
        }
        measurements.push(pcrs(name, record)?);
    }
    if measurements.is_empty() {
        bail!("the manifest serves no {VERSION} generation");
    }
    Ok(measurements)
}

fn pcrs(name: &str, record: &Value) -> Result<Value> {
    let mut pcrs = Map::new();
    for i in 0..3 {
        let pcr = record
            .get(format!("PCR{i}"))
            .and_then(Value::as_str)
            .with_context(|| format!("{name} has no PCR{i}"))?;
        pcrs.insert(format!("pcr{i}"), pcr.to_lowercase().into());
    }
    Ok(Value::Object(pcrs))
}

/// `v` and a number: a misspelled version would drop the generation from
/// every version's file without a word.
fn tee_version<'a>(name: &str, record: &'a Value) -> Result<&'a str> {
    let Some(version) = record.get("tee_version") else {
        return Ok(FIRST_VERSION);
    };
    version
        .as_str()
        .filter(|version| {
            version
                .strip_prefix('v')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .with_context(|| format!("{name} has a tee_version that is not v<number>: {version}"))
}

/// The aws-nitro policy of the generations the manifest serves.
pub fn policy(manifest: &Value, max_age_secs: u64) -> Result<TeePolicy> {
    let policy = json!({
        "platform": "aws-nitro",
        "measurements": measurements(manifest)?,
        "gpu": "optional",
        "max_age_secs": max_age_secs,
    });
    serde_json::from_value(policy)
        .context("the manifest's measurements are not an aws-nitro policy")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Value {
        json!({
            "nitro_measurements": { "PCR0": "A".repeat(96), "PCR1": "b".repeat(96), "PCR2": "c".repeat(96), "tee_version": VERSION },
            "nitro_generations": { "tee-2": { "PCR0": "d".repeat(96), "PCR1": "b".repeat(96), "PCR2": "e".repeat(96), "tee_version": VERSION } },
            "nitro_active_generation": "tee-2",
            "nitro_serving": ["tee-1", "tee-2"],
        })
    }

    #[test]
    fn the_serving_generations_in_order() {
        let pcr0: Vec<_> = measurements(&manifest())
            .unwrap()
            .iter()
            .map(|m| m["pcr0"].clone())
            .collect();
        assert_eq!(pcr0, [json!("a".repeat(96)), json!("d".repeat(96))]);
        policy(&manifest(), 600).unwrap();
    }

    #[test]
    fn serving_defaults_to_the_active_generation() {
        let mut manifest = manifest();
        manifest.as_object_mut().unwrap().remove("nitro_serving");
        let pcr0: Vec<_> = measurements(&manifest)
            .unwrap()
            .iter()
            .map(|m| m["pcr0"].clone())
            .collect();
        assert_eq!(pcr0, [json!("d".repeat(96))]);
    }

    /// Another version's generation is served beside this one's and stays
    /// out of this version's file.
    #[test]
    fn a_generation_of_another_wire_version_is_left_out() {
        let mut manifest = manifest();
        manifest["nitro_generations"]["tee-3"] = json!({
            "PCR0": "f".repeat(96), "PCR1": "b".repeat(96), "PCR2": "0".repeat(96),
            "tee_version": "v0",
        });
        manifest["nitro_serving"] = json!(["tee-3", "tee-2"]);
        let pcr0: Vec<_> = measurements(&manifest)
            .unwrap()
            .iter()
            .map(|m| m["pcr0"].clone())
            .collect();
        assert_eq!(pcr0, [json!("d".repeat(96))]);

        manifest["nitro_serving"] = json!(["tee-3"]);
        let none = measurements(&manifest).unwrap_err().to_string();
        assert!(none.contains("serves no"), "{none}");

        // A record that names no version is a generation of the first one.
        manifest["nitro_generations"]["tee-3"]
            .as_object_mut()
            .unwrap()
            .remove("tee_version");
        assert_eq!(measurements(&manifest).is_ok(), VERSION == FIRST_VERSION);

        for misspelled in [json!("V1"), json!("2"), json!("v"), json!(2), Value::Null] {
            manifest["nitro_generations"]["tee-3"]["tee_version"] = misspelled.clone();
            assert!(measurements(&manifest).is_err(), "{misspelled}");
        }
    }

    #[test]
    fn an_unknown_generation_is_refused() {
        let mut manifest = manifest();
        manifest["nitro_serving"] = json!(["tee-9"]);
        assert!(measurements(&manifest).is_err());
    }
}
