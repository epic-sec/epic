//! `epic audit` exit codes, the same scheme as `soroban-audit`:
//! 0 clean, 1 findings at or above --fail-on, 2 partial, 3 tool error.
//! Before 0.5.1 it always exited 0, even on Critical findings or a path
//! that did not exist.

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> String {
    format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn audit(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_epic"))
        .arg("audit")
        .args(args)
        .output()
        .unwrap()
}

/// A fresh directory under the system temp dir, removed first if a previous
/// run left it behind.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("epic-audit-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    dir
}

#[test]
fn critical_findings_exit_1_by_default() {
    let out = audit(&[&fixture("vulnerable_program"), "--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn fail_on_never_exits_0_with_findings() {
    let out = audit(&[
        &fixture("vulnerable_program"),
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    assert_eq!(out.status.code(), Some(0));
    // JSON stays a bare array of findings.
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!v.as_array().unwrap().is_empty());
}

#[test]
fn safe_program_exits_0() {
    let out = audit(&[&fixture("safe_program"), "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn missing_path_exits_3_without_claiming_completion() {
    let out = audit(&["/nonexistent/epic-audit-path"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3));
    assert!(!stdout.contains("100% complete"), "{stdout}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("no such path"));
}

#[test]
fn no_handlers_is_partial_exit_2() {
    let dir = scratch("empty");
    std::fs::write(dir.join("src/lib.rs"), "pub fn not_a_handler() {}\n").unwrap();
    let out = audit(&[dir.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    assert!(!stdout.contains("100% complete"), "{stdout}");
    assert!(stdout.contains("INCOMPLETE"), "{stdout}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A file that fails to parse makes the run partial even though the other
/// file has handlers and no findings, and outranks `--fail-on never`.
#[test]
fn parse_failure_is_partial_exit_2() {
    let dir = scratch("parse-failure");
    std::fs::copy(
        format!("{}/src/lib.rs", fixture("safe_program")),
        dir.join("src/lib.rs"),
    )
    .unwrap();
    std::fs::write(dir.join("src/broken.rs"), "pub fn {{{ not rust\n").unwrap();
    let out = audit(&[
        dir.to_str().unwrap(),
        "--format",
        "json",
        "--fail-on",
        "never",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("broken.rs"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn explain_knows_the_soroban_rules() {
    for id in ["EPIC-SOROBAN-001", "EPIC-SOROBAN-002"] {
        let out = Command::new(env!("CARGO_BIN_EXE_epic"))
            .args(["explain", id])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("Unknown rule ID"), "{id}: {stdout}");
    }
}
