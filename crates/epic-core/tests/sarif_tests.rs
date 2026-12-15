//! Review finding #4: SARIF must not report an incomplete run as a clean
//! one. A 0-entrypoint run used to emit `executionSuccessful: true` with no
//! notifications while the process exited 2, so a CI consumer reading
//! SARIF -- the whole reason the format exists -- saw a blind spot as a
//! pass.

use epic_core::sarif::{generate_sarif, generate_sarif_with_status};

fn parse(s: &str) -> serde_json::Value {
    serde_json::from_str(s).expect("valid JSON")
}

#[test]
fn blind_spot_marks_the_run_unsuccessful() {
    let v = parse(&generate_sarif_with_status(&[], &[], true));
    let inv = &v["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    let notes = inv["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0]["message"]["text"]
        .as_str()
        .unwrap()
        .contains("0 entrypoints"));
}

#[test]
fn parse_failure_marks_the_run_unsuccessful() {
    let v = parse(&generate_sarif_with_status(
        &[],
        &["src/lib.rs".to_string()],
        false,
    ));
    let inv = &v["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    assert_eq!(
        inv["toolExecutionNotifications"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn complete_run_is_successful() {
    let v = parse(&generate_sarif_with_status(&[], &[], false));
    let inv = &v["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    assert!(inv["toolExecutionNotifications"]
        .as_array()
        .unwrap()
        .is_empty());
}

/// The Anchor path keeps its original output: no `invocations` key at all.
#[test]
fn anchor_sarif_has_no_invocations() {
    let v = parse(&generate_sarif(&[]));
    assert!(v["runs"][0].get("invocations").is_none());
}

/// Every rule a result can carry must be in the driver's catalog, or a
/// SARIF viewer has no name or description for it. EPIC-SOROBAN-001 was
/// missing.
#[test]
fn catalog_lists_the_soroban_rules() {
    let v = parse(&generate_sarif(&[]));
    let ids: Vec<&str> = v["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for id in ["EPIC-SOROBAN-001", "EPIC-SOROBAN-002"] {
        assert!(ids.contains(&id), "{id} missing from {ids:?}");
    }
}
