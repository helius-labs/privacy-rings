//! A prover TEE option exported in the environment must not fail a
//! `vks check` that contacts no prover; the same option typed without
//! `--prover-url` is still refused.

use std::process::Command;

const CLI: &str = env!("CARGO_BIN_EXE_zolana");
const TEE_VARIABLES: [&str; 3] = [
    "ZOLANA_PROVER_TEE",
    "ZOLANA_PROVER_TEE_NETWORK",
    "ZOLANA_PROVER_TEE_POLICY",
];

/// What an offline `vks check` prints for a program file that does not exist.
fn offline_check(variable: Option<(&str, &str)>, flags: &[&str]) -> String {
    let mut command = Command::new(CLI);
    command.args(["vks", "check", "--so", "/nonexistent/program.so"]);
    command.args(flags);
    for name in TEE_VARIABLES {
        command.env_remove(name);
    }
    if let Some((name, value)) = variable {
        command.env(name, value);
    }
    let output = command.output().expect("run zolana");
    assert!(!output.status.success(), "the program file does not exist");
    [output.stdout, output.stderr]
        .iter()
        .map(|stream| String::from_utf8_lossy(stream))
        .collect()
}

#[test]
fn an_exported_tee_option_leaves_an_offline_check_alone() {
    let offline = offline_check(None, &[]);
    assert!(offline.contains("failed to read"), "{offline}");
    for variable in [
        ("ZOLANA_PROVER_TEE", "true"),
        ("ZOLANA_PROVER_TEE_NETWORK", "devnet"),
        ("ZOLANA_PROVER_TEE_NETWORK", ""),
        ("ZOLANA_PROVER_TEE_NETWORK", "not-a-network"),
        ("ZOLANA_PROVER_TEE_POLICY", "/tmp/policy.json"),
    ] {
        assert_eq!(
            offline_check(Some(variable), &[]),
            offline,
            "{variable:?} must not change a check that contacts no prover"
        );
    }
}

#[test]
fn a_typed_tee_flag_still_requires_a_prover() {
    for flags in [&["--prover-tee"][..], &["--prover-tee-network", "devnet"]] {
        let printed = offline_check(None, flags);
        assert!(
            printed.contains("--prover-url <PROVER_URL>") && printed.contains("zolana vks check"),
            "{flags:?}: {printed}"
        );
        assert!(!printed.contains("failed to read"), "{flags:?}: {printed}");
    }
}
