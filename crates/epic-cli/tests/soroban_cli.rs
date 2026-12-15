//! D1 review: a partial run's human output must not read as clean on
//! stdout. The INCOMPLETE errors went only to stderr, after a green
//! "No vulnerabilities found." and "100% complete".

use std::process::Command;

#[test]
fn partial_run_human_output_is_not_clean() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../epic-soroban/tests/fixtures/soroban-parse-failure"
    );
    let out = Command::new(env!("CARGO_BIN_EXE_epic"))
        .args(["soroban-audit", fixture, "--format", "human"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(!stdout.contains("No vulnerabilities found"), "{stdout}");
    assert!(!stdout.contains("100% complete"), "{stdout}");
    assert!(stdout.contains("INCOMPLETE"), "{stdout}");
}
