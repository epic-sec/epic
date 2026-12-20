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

fn human(fixture: &str) -> String {
    let path = format!(
        "{}/../epic-soroban/tests/fixtures/{fixture}",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = Command::new(env!("CARGO_BIN_EXE_epic"))
        .args(["soroban-audit", &path, "--format", "human"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A `require_auth` exists (line 14) but only on one branch. The report
/// must say that check does not guard the write, not that none exists.
#[test]
fn non_guarding_require_auth_is_named() {
    let out = human("soroban-withdraw-one-branch-vulnerable");
    assert!(!out.contains("no signer check found"), "{out}");
    assert!(
        out.contains("require_auth at line 14 does not guard this write on every path"),
        "{out}"
    );
}

/// 002: the guarding `require_auth` is on a different address.
#[test]
fn wrong_address_require_auth_is_named() {
    let out = human("soroban-002-old-admin-only");
    assert!(!out.contains("no signer check found"), "{out}");
    assert!(
        out.contains("require_auth at line 17 is on `admin`, not on `new_admin`"),
        "{out}"
    );
}

/// No `require_auth` anywhere: say so, without the Solana-specific word.
#[test]
fn absent_check_is_reported_neutrally() {
    let out = human("soroban-set-admin-vulnerable");
    assert!(
        out.contains("no authorization check found in this function"),
        "{out}"
    );
}

/// The footer was the old Upgrade Intelligence tagline.
#[test]
fn footer_is_neutral() {
    let out = human("soroban-set-admin-vulnerable");
    assert!(!out.contains("Know your upgrade before mainnet"), "{out}");
    assert!(
        out.contains(concat!("EPIC v", env!("CARGO_PKG_VERSION"))),
        "{out}"
    );
}

/// Field corpus: an INCOMPLETE run still printed "Final Verdict: SECURE",
/// and parse failures listed the file but not why it failed.
#[test]
fn partial_run_verdict_is_not_secure_and_names_parse_error() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../epic-soroban/tests/fixtures/soroban-parse-failure"
    );
    let out = Command::new(env!("CARGO_BIN_EXE_epic"))
        .args(["soroban-audit", fixture, "--format", "human"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("SECURE"), "{stdout}");
    assert!(stdout.contains("NOT VERIFIED"), "{stdout}");
    // `path: <syn error>`, not a bare path.
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("lib.rs: ") && l.len() > l.find("lib.rs: ").unwrap() + 8),
        "{stderr}"
    );
}
