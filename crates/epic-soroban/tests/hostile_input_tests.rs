//! Input nobody writes by hand: generated or hostile source that used to
//! kill the process (stack overflow, out of memory) or keep it busy for
//! minutes. Found by `fuzz/` and by stress runs of the CLI; each test is
//! one of those inputs. An audit of an untrusted repository must end, and
//! end with a report.

use epic_core::findings::RuleDiagnostic;
use epic_soroban::{audit, SorobanReport};
use std::path::PathBuf;

/// A crate in the system temp dir whose `src/lib.rs` is one contract with
/// one entrypoint, `f`, around `body` -- after `items` at module level.
fn audit_contract(name: &str, items: &str, body: &str) -> SorobanReport {
    let src = format!(
        "#![no_std]\n\
         use soroban_sdk::{{contract, contractimpl, Address, Env}};\n\
         #[contract] pub struct C;\n\
         {items}\n\
         #[contractimpl]\n\
         impl C {{\n    pub fn f(env: Env, admin: Address, x: u32) {{\n{body}\n    }}\n}}\n"
    );
    audit_source(name, &src)
}

fn audit_source(name: &str, src: &str) -> SorobanReport {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("epic-hostile-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), src).unwrap();
    let report = audit(dir.to_str().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    report
}

const WRITE: &str = "env.storage().instance().set(&1u32, &x);";

fn rule_001(report: &SorobanReport) -> Vec<&RuleDiagnostic> {
    report
        .findings
        .iter()
        .filter(|d| d.rule_id == "EPIC-SOROBAN-001")
        .collect()
}

/// Nesting without brackets, 20,000 levels deep, on this test thread's
/// 2 MB stack. Before the guard each of these overflowed the stack --
/// even the CLI's 256 MB one at a few times this depth -- and the process
/// died with no report. Now the file is a reported parse failure.
#[test]
fn deep_chains_are_a_parse_failure_not_a_stack_overflow() {
    let n = 20_000;
    let chains = [
        ("assign", format!("let mut a = 0; {}1;", "a = ".repeat(n))),
        ("closure", format!("let v = {}x;", "|| ".repeat(n))),
        ("call", format!("let v = x{};", "()".repeat(n))),
        ("method", format!("let v = x{};", ".f()".repeat(n))),
        (
            "else-if",
            format!("if x == 0 {{}} {}", "else if x == 1 {} ".repeat(n)),
        ),
        (
            "generic",
            format!("let v: {}u8{} = y;", "Vec<".repeat(n), ">".repeat(n)),
        ),
        ("fn-type", format!("let v: {}u8 = y;", "fn() -> ".repeat(n))),
        ("break", format!("loop {{ {}; }}", "break ".repeat(n))),
    ];
    for (name, chain) in chains {
        let report = audit_contract(name, "", &format!("{chain}\n{WRITE}"));
        assert_eq!(report.entrypoints, 0, "{name}");
        assert_eq!(report.parse_failures.len(), 1, "{name}");
        let error = &report.parse_failures[0].error;
        assert!(
            error.contains("tokens without a `;` or `,`"),
            "{name}: {error}"
        );
        assert!(report.is_partial(), "{name}");
    }
}

/// A function with 1,500 conditional, unguarded writes: 1,500 findings.
/// Each path search used to scan the whole edge list per node, and each
/// finding kept its whole route; the audit took minutes and, a few times
/// larger, all the memory there was. Routes are now capped.
#[test]
fn thousands_of_unguarded_writes_in_one_function() {
    let n = 1_500;
    let body = format!("if x == 1 {{ {WRITE} }}\n").repeat(n);
    let started = std::time::Instant::now();
    let report = audit_contract("many-writes", "", &body);
    assert!(report.parse_failures.is_empty());
    let found = rule_001(&report);
    assert_eq!(found.len(), n);
    for d in &found {
        let steps = d.witness.as_ref().expect("a route").path.len();
        assert!(steps <= 2 * 64 + 2, "route of {steps} steps");
    }
    // The last write is some 4,500 nodes from the entry: its route is cut.
    let last = found.iter().max_by_key(|d| d.location.line).unwrap();
    let route = &last.witness.as_ref().unwrap().path;
    assert!(route.iter().any(|s| s.label.contains("steps omitted")));
    assert!(
        started.elapsed().as_secs() < 120,
        "took {:?}",
        started.elapsed()
    );
}

/// A short route is reported whole, exactly as before.
#[test]
fn an_ordinary_route_is_not_shortened() {
    let report = audit_contract(
        "short-route",
        "",
        &format!("if x == 1 {{ return; }}\n{WRITE}"),
    );
    let found = rule_001(&report);
    assert_eq!(found.len(), 1);
    let route = &found[0].witness.as_ref().unwrap().path;
    assert!(
        route.iter().all(|s| s.label.starts_with("node ")),
        "{route:?}"
    );
}

/// 20,000 early returns ahead of one write. Finding whether a block had
/// already exited was a scan of every exit so far.
#[test]
fn thousands_of_early_returns() {
    let body = "if x == 1 { return; }\n".repeat(20_000) + WRITE;
    let report = audit_contract("many-returns", "", &body);
    assert!(report.parse_failures.is_empty());
    assert_eq!(rule_001(&report).len(), 1);
}

/// A long `else if` chain is compiled link by link. It used to copy the
/// rest of the chain at every link. The result is what a short chain
/// gives: only the branch without `require_auth` leaves the write open.
#[test]
fn a_long_else_if_chain() {
    let links = "else if x == 1 { admin.require_auth(); } ".repeat(400);
    let guarded = format!(
        "if x == 0 {{ admin.require_auth(); }} {links} else {{ admin.require_auth(); }}\n{WRITE}"
    );
    let report = audit_contract("else-if-guarded", "", &guarded);
    assert!(report.parse_failures.is_empty());
    assert!(rule_001(&report).is_empty(), "{:#?}", report.findings);

    let open = format!("if x == 0 {{ admin.require_auth(); }} {links} else {{ }}\n{WRITE}");
    let report = audit_contract("else-if-open", "", &open);
    assert_eq!(rule_001(&report).len(), 1);

    let returns = format!(
        "if x == 0 {{ return; }} {} else {{ admin.require_auth(); }}\n{WRITE}",
        "else if x == 1 { return; } ".repeat(400)
    );
    let report = audit_contract("else-if-returns", "", &returns);
    assert!(rule_001(&report).is_empty(), "{:#?}", report.findings);
}

/// A crate with 5,000 entrypoints. Each one's analysis copied the name of
/// every function in the crate.
#[test]
fn thousands_of_entrypoints() {
    let n = 5_000;
    let entrypoints: String = (0..n)
        .map(|i| format!("    pub fn f{i}(env: Env, a: Address) {{ helper(&env); }}\n"))
        .collect();
    let src = format!(
        "use soroban_sdk::{{contract, contractimpl, Address, Env}};\n\
         #[contract] pub struct C;\n\
         fn helper(env: &Env) {{ env.storage().instance().set(&1u32, &2u32); }}\n\
         #[contractimpl]\nimpl C {{\n{entrypoints}}}\n"
    );
    let report = audit_source("many-entrypoints", &src);
    assert_eq!(report.entrypoints, n);
    assert_eq!(rule_001(&report).len(), n);
}

/// A helper as long as the functions above: its guard status is decided
/// by dominance, which kept a dominator set per node (quadratic memory).
#[test]
fn a_very_long_helper() {
    let helper = format!(
        "fn guard(env: &Env, admin: &Address, x: u32) {{\n    admin.require_auth();\n{}}}\n",
        "    if x == 1 { let _ = env; }\n".repeat(5_000)
    );
    let report = audit_contract(
        "long-helper",
        &helper,
        &format!("guard(&env, &admin, x);\n{WRITE}"),
    );
    assert!(report.parse_failures.is_empty());
    assert!(rule_001(&report).is_empty(), "{:#?}", report.findings);
}

/// A crate whose module tree leads to things that are not source files:
/// a symlink to `/dev/zero` (endless), a file too large to be source.
/// The device is not a file, so the `mod` naming it has no file, as if
/// it were missing; the oversized file is a reported failure. Either way
/// the audit ends and the rest of the crate is analyzed.
#[cfg(unix)]
#[test]
fn special_files_in_the_module_tree() {
    let dir = std::env::temp_dir().join(format!("epic-hostile-{}-special", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "use soroban_sdk::{contract, contractimpl, Env};\n\
         mod device;\nmod huge;\n\
         #[contract] pub struct C;\n\
         #[contractimpl]\nimpl C { pub fn f(env: Env, x: u32) { env.storage().instance().set(&1u32, &x); } }\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("/dev/zero", dir.join("src/device.rs")).unwrap();
    let huge = std::fs::File::create(dir.join("src/huge.rs")).unwrap();
    huge.set_len(epic_core::source::MAX_FILE_BYTES + 1).unwrap();

    let report = audit(dir.to_str().unwrap());
    assert_eq!(report.entrypoints, 1);
    assert_eq!(rule_001(&report).len(), 1);
    assert_eq!(
        report.parse_failures.len(),
        1,
        "{:?}",
        report.parse_failures
    );
    assert!(report.parse_failures[0].file.ends_with("huge.rs"));
    assert!(report.parse_failures[0]
        .error
        .contains("larger than 64 MiB"));

    // The same device with no crate root: every `.rs` path is tried.
    let loose = dir.join("loose");
    std::fs::create_dir_all(&loose).unwrap();
    std::os::unix::fs::symlink("/dev/zero", loose.join("x.rs")).unwrap();
    let report = audit(loose.to_str().unwrap());
    assert_eq!(report.entrypoints, 0);
    assert!(report.is_partial());
    let _ = std::fs::remove_dir_all(&dir);
}
