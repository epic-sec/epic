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

fn epic(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_epic"))
        .args(args)
        .output()
        .unwrap()
}

/// Every command refuses a path that does not exist. `check` used to
/// print "Syntax OK" and `coverage` an all-zero report, both exiting 0.
#[test]
fn every_command_rejects_a_missing_path() {
    let missing = "/no/such/epic/path";
    for args in [
        vec!["check", missing],
        vec!["coverage", missing],
        vec!["diff", missing, missing],
        vec!["audit", missing],
        vec!["soroban-audit", missing],
    ] {
        let out = epic(&args);
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("Syntax OK"), "{args:?}: {stdout}");
    }
}

/// One file that is not UTF-8, or does not parse, no longer aborts
/// `check`: it is listed and the run exits 2.
#[test]
fn check_lists_unreadable_and_unparseable_files() {
    let dir = scratch("check");
    std::fs::write(dir.join("src/good.rs"), "pub fn f() {}\n").unwrap();
    std::fs::write(dir.join("src/binary.rs"), [0xff, 0xfe, 0x00, 0x62]).unwrap();
    std::fs::write(dir.join("src/broken.rs"), "pub fn f( {\n").unwrap();
    let out = epic(&["check", dir.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("2 of 3 file(s)"), "{stderr}");
    assert!(stderr.contains("binary.rs"), "{stderr}");
    assert!(stderr.contains("broken.rs"), "{stderr}");

    std::fs::remove_file(dir.join("src/binary.rs")).unwrap();
    std::fs::remove_file(dir.join("src/broken.rs")).unwrap();
    let out = epic(&["check", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Syntax OK. 1 file(s) parsed."));
    let _ = std::fs::remove_dir_all(dir);
}

/// Source nested thousands of brackets deep overflowed the stack and
/// aborted the process (SIGABRT, no report). It is now a skipped file and
/// a partial run, for both frontends.
#[test]
fn deeply_nested_source_is_skipped_not_a_crash() {
    let dir = scratch("deep");
    let n = 50_000;
    std::fs::write(
        dir.join("src/lib.rs"),
        format!(
            "pub fn f() {{ let _x = {}1{}; }}\n",
            "(".repeat(n),
            ")".repeat(n)
        ),
    )
    .unwrap();
    for cmd in ["audit", "soroban-audit", "check", "coverage"] {
        let out = epic(&[cmd, dir.to_str().unwrap()]);
        let code = out.status.code();
        assert!(
            matches!(code, Some(0) | Some(2)),
            "{cmd}: exit {code:?} (None means killed by a signal)"
        );
    }
    let out = epic(&["soroban-audit", dir.to_str().unwrap(), "--format", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "partial");
    assert!(
        v["parse_errors"][0]["error"]
            .as_str()
            .unwrap()
            .contains("levels deep"),
        "{v}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A source file that cannot be read as UTF-8 was skipped in silence, so
/// its handlers vanished from a run that still read as complete.
#[test]
fn unreadable_source_file_makes_the_run_partial() {
    let dir = scratch("nonutf8");
    std::fs::write(
        dir.join("src/lib.rs"),
        "use soroban_sdk::*;\npub mod extra;\n#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    pub fn ping(_env: Env) {}\n}\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/extra.rs"), [0xff, 0xfe, 0x00, 0x62]).unwrap();
    let out = epic(&["soroban-audit", dir.to_str().unwrap(), "--format", "json"]);
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["status"], "partial", "{v}");
    assert_eq!(v["entrypoints"], 1, "{v}");
    assert!(
        v["parse_failures"][0]
            .as_str()
            .unwrap()
            .ends_with("extra.rs"),
        "{v}"
    );

    let out = epic(&["audit", dir.to_str().unwrap(), "--format", "json"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("extra.rs"));
    let _ = std::fs::remove_dir_all(dir);
}

/// `explain` has a card for every rule either frontend can report, takes
/// the id in any case, and fails on an id it does not know.
#[test]
fn explain_covers_every_rule_and_rejects_unknown_ids() {
    for id in [
        "EPIC-SEC-001",
        "EPIC-SEC-002",
        "EPIC-SEC-003",
        "EPIC-SEC-004",
        "EPIC-SEC-005",
        "EPIC-SEC-006",
        "EPIC-SEC-007",
        "EPIC-SEC-ARITH",
        "EPIC-SEC-PDA",
        "EPIC-SEC-TOKEN",
        "epic-soroban-001",
    ] {
        let out = epic(&["explain", id]);
        assert_eq!(out.status.code(), Some(0), "{id}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(&id.to_ascii_uppercase()), "{id}: {stdout}");
    }
    let out = epic(&["explain", "EPIC-SEC-999"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Known rules:"));
}

/// The brand colour is the logo's gold. Colour is on only when asked for
/// (or on a terminal), and none of the old cyan/blue/magenta is left.
#[test]
fn human_output_is_gold_and_plain_when_piped() {
    let run = |envs: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_epic"));
        cmd.args(["explain", "EPIC-SEC-001"])
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR_FORCE")
            .env_remove("COLORTERM");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        String::from_utf8_lossy(&cmd.output().unwrap().stdout).into_owned()
    };

    let piped = run(&[]);
    assert!(!piped.contains('\u{1b}'), "{piped:?}");

    let truecolor = run(&[("CLICOLOR_FORCE", "1"), ("COLORTERM", "truecolor")]);
    assert!(truecolor.contains("38;2;232;176;74"), "{truecolor:?}");

    let ansi256 = run(&[("CLICOLOR_FORCE", "1")]);
    assert!(ansi256.contains("38;5;179"), "{ansi256:?}");

    for out in [&truecolor, &ansi256] {
        for old in [
            "\u{1b}[34m",
            "\u{1b}[35m",
            "\u{1b}[36m",
            ";34m",
            ";35m",
            ";36m",
        ] {
            assert!(!out.contains(old), "old colour {old:?} in {out:?}");
        }
    }
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

/// `cargo package` leaves a full copy of the program under `target/`.
/// It was audited as a second program, doubling every finding. Findings
/// also come out in one order on every machine, by file then line.
#[test]
fn build_output_is_not_audited_and_findings_are_ordered() {
    let findings = |dir: &std::path::Path| -> Vec<(String, u64)> {
        let out = audit(&[dir.to_str().unwrap(), "--format", "json"]);
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        v.as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["location"]["file"].as_str().unwrap().to_string(),
                    f["location"]["line"].as_u64().unwrap(),
                )
            })
            .collect()
    };

    let dir = scratch("target-dir");
    let _ = std::fs::remove_dir_all(dir.join("src"));
    copy_dir(std::path::Path::new(&fixture("vulnerable_program")), &dir);
    std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
    let before = findings(&dir);
    assert!(!before.is_empty());

    copy_dir(
        std::path::Path::new(&fixture("vulnerable_program")),
        &dir.join("target/package/p-0.1.0"),
    );
    copy_dir(
        std::path::Path::new(&fixture("vulnerable_program")),
        &dir.join("node_modules/dep"),
    );
    let after = findings(&dir);
    assert_eq!(before, after);

    let mut sorted = after.clone();
    sorted.sort();
    assert_eq!(after, sorted);
    let _ = std::fs::remove_dir_all(dir);
}
