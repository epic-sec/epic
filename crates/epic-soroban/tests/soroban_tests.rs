use epic_core::cfg::FactConfidence;
use epic_soroban::run_soroban_audit;

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name)
}

fn rule_findings(name: &str, rule: &str) -> Vec<epic_core::findings::RuleDiagnostic> {
    run_soroban_audit(&fixture_path(name))
        .into_iter()
        .filter(|d| d.rule_id == rule)
        .collect()
}

/// EPIC-SOROBAN-001 findings only: several 001 fixtures (`set-admin-fixed`
/// among them) are, correctly, 002's wrong-address shape too.
fn findings(name: &str) -> Vec<epic_core::findings::RuleDiagnostic> {
    rule_findings(name, "EPIC-SOROBAN-001")
}

fn findings_002(name: &str) -> Vec<epic_core::findings::RuleDiagnostic> {
    rule_findings(name, "EPIC-SOROBAN-002")
}

#[test]
fn test_a_set_admin_no_auth_flags() {
    let f = findings("soroban-set-admin-vulnerable");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted);
}

#[test]
fn test_a_set_admin_fixed_is_clean() {
    assert!(findings("soroban-set-admin-fixed").is_empty());
}

#[test]
fn test_b_withdraw_one_branch_flags() {
    let f = findings("soroban-withdraw-one-branch-vulnerable");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted);
}

#[test]
fn test_b_withdraw_fixed_is_clean() {
    assert!(findings("soroban-withdraw-one-branch-fixed").is_empty());
}

#[test]
fn test_c_escrow_helper_missing_call_flags() {
    let f = findings("soroban-escrow-helper-vulnerable");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted);
}

#[test]
fn test_c_escrow_helper_called_is_clean() {
    assert!(findings("soroban-escrow-helper-fixed").is_empty());
}

#[test]
fn test_d_write_then_auth_is_clean() {
    assert!(findings("soroban-write-then-auth").is_empty());
}

#[test]
fn test_e_auth_both_branches_is_clean() {
    assert!(findings("soroban-auth-both-branches").is_empty());
}

#[test]
fn test_f_match_panic_arm_is_clean() {
    assert!(findings("soroban-match-panic-arm").is_empty());
}

#[test]
fn test_h_err_before_auth_is_clean() {
    // Round 2 task 3: verified empirically that returning Err rolls back
    // earlier storage writes in the same invocation -- `return Err(..)`
    // and a tail `Err(..)` are abort exits, not normal completions.
    assert!(findings("soroban-err-before-auth").is_empty());
}

#[test]
fn test_i_second_hop_auth_is_inconclusive() {
    // Round 2 task 4: the only require_auth is three calls deep
    // (check -> check_mid -> check_inner); EPIC follows a helper's calls
    // one level further, not two, so this must land as INCONCLUSIVE, not a
    // guess either way.
    let f = findings("soroban-second-hop-inconclusive");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Inconclusive);
}

#[test]
fn test_helper_delegates_entire_sink_flags() {
    // Found running against real CoinFabrik scout-soroban fixtures: a sink
    // delegated into a one-hop helper reached via a module-qualified path
    // must still be found, and a same-named #[cfg(test)] function must not
    // make the helper's name ambiguous.
    let f = findings("soroban-helper-delegates-sink");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted);
}

#[test]
fn test_g_helper_conditional_auth_flags_or_inconclusive() {
    let f = findings("soroban-helper-conditional-auth");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert!(matches!(
        f[0].confidence,
        FactConfidence::Asserted | FactConfidence::Inconclusive
    ));
}

/// Review finding #3: every sink in a straight-line handler used to report
/// the CFG node's first statement line, because `flatten_blocks` discarded
/// `StatementNode.line_number`. Three sinks, three distinct lines.
#[test]
fn test_each_sink_reports_its_own_line() {
    let f = findings("soroban-sink-line-numbers");
    let mut lines: Vec<usize> = f.iter().map(|d| d.location.line).collect();
    lines.sort_unstable();
    assert_eq!(lines, vec![14, 15, 16], "{f:#?}");
}

/// Review finding #1, false-positive direction: an auth helper bound with
/// `let` was never scanned, so the handler read as unauthenticated.
#[test]
fn test_let_bound_auth_helper_is_clean() {
    let f = findings("soroban-let-bound-auth-helper");
    assert!(f.is_empty(), "{f:#?}");
}

/// Review finding #1, false-negative direction: a sink inside a helper
/// reached through a `let` binding was never exposed at the call site.
#[test]
fn test_let_bound_sink_helper_flags() {
    let f = findings("soroban-let-bound-sink-helper");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted);
}

/// Probe for review finding #2: a helper whose `if` authenticates and
/// returns on one branch and panics on the other always authenticates on
/// any completing path, so the caller's write is guarded.
#[test]
fn test_if_both_branches_exit_helper_is_clean() {
    let f = findings("soroban-if-both-branches-exit");
    assert!(f.is_empty(), "{f:#?}");
}

/// Probe for review finding #6: an unfiltered `WalkDir` indexes a second
/// copy of the tree (as `cargo package` leaves under `target/`), making
/// every helper name ambiguous and silently downgrading a real Asserted
/// finding to Inconclusive. Built at runtime because `**/target/` is
/// gitignored.
#[test]
fn test_duplicate_tree_under_target_does_not_downgrade() {
    let src = fixture_path("soroban-helper-delegates-sink");
    let tmp = std::env::temp_dir().join("epic-soroban-dup-tree-probe");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src")).unwrap();
    std::fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"counter\"\n").unwrap();
    let lib = std::fs::read_to_string(format!("{src}/src/lib.rs")).unwrap();
    std::fs::write(tmp.join("src/lib.rs"), &lib).unwrap();

    let baseline = run_soroban_audit(tmp.to_str().unwrap());
    assert_eq!(baseline.len(), 1, "baseline: {baseline:#?}");
    assert_eq!(baseline[0].confidence, FactConfidence::Asserted);

    // a second copy of the same tree, exactly where `cargo package` puts it
    let dup = tmp.join("target/package/counter-0.1.0/src");
    std::fs::create_dir_all(&dup).unwrap();
    std::fs::write(dup.join("lib.rs"), &lib).unwrap();

    let after = run_soroban_audit(tmp.to_str().unwrap());
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(
        after.len(),
        1,
        "a vendored copy under target/ changed the finding count: {after:#?}"
    );
    assert_eq!(
        after[0].confidence,
        FactConfidence::Asserted,
        "a vendored copy under target/ downgraded a real finding: {after:#?}"
    );
}

/// Review finding #8: `cfg(all(test, ..))` was not recognized, so a
/// same-named test fn made the real helper ambiguous and downgraded the
/// finding to Inconclusive.
#[test]
fn test_cfg_all_test_helper_stays_resolvable() {
    let f = findings("soroban-cfg-all-test-helper");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(
        f[0].confidence,
        FactConfidence::Asserted,
        "helper went ambiguous, so the finding downgraded: {f:#?}"
    );
}

/// Leak #11: a file-level `#![cfg(test)]` mock contract is not a
/// deployable entrypoint.
#[test]
fn test_file_level_cfg_test_is_not_an_entrypoint() {
    let f = findings("soroban-file-level-cfg-test");
    assert!(f.is_empty(), "{f:#?}");
}

/// A crate whose root is `#![cfg(test)]` is test-only all the way down:
/// the modules it declares are not deployable code either.
#[test]
fn test_cfg_test_crate_root_gates_its_modules() {
    let f = findings("soroban-test-crate-root");
    assert!(f.is_empty(), "{f:#?}");
}

/// Auditing a workspace root walks each member crate's module tree: a
/// member's `tests/` directory is not reached, a harness crate under
/// `tests/` is INFO, and the real contract's finding is still reported.
#[test]
fn test_workspace_root_skips_member_test_code() {
    use epic_core::findings::RuleSeverity;
    let f = findings("soroban-workspace-root");
    assert_eq!(f.len(), 2, "{f:#?}");
    let real: Vec<_> = f
        .iter()
        .filter(|d| d.severity != RuleSeverity::Info)
        .collect();
    assert_eq!(real.len(), 1, "{f:#?}");
    assert!(real[0].message.contains("`set_limit`"), "{f:#?}");
    assert!(
        real[0]
            .location
            .file
            .ends_with("contracts/vault/src/lib.rs"),
        "{f:#?}"
    );
    let info: Vec<_> = f
        .iter()
        .filter(|d| d.severity == RuleSeverity::Info)
        .collect();
    assert!(info[0].message.contains("`seed`"), "{f:#?}");
}

/// A workspace root is audited member by member: the result is the
/// members' own results put together, so a helper in one crate cannot
/// answer for a call in another.
#[test]
fn test_workspace_root_equals_its_members() {
    let root = fixture_path("soroban-workspace-root");
    let whole = epic_soroban::audit(&root);
    let mut parts = Vec::new();
    let mut entrypoints = 0;
    for member in [
        "contracts/registry",
        "contracts/vault",
        "tests/test-harness",
    ] {
        let one = epic_soroban::audit(&format!("{root}/{member}"));
        entrypoints += one.entrypoints;
        parts.extend(one.findings);
    }
    assert_eq!(whole.entrypoints, entrypoints);
    let key = |d: &epic_core::findings::RuleDiagnostic| {
        (d.location.file.clone(), d.location.line, d.message.clone())
    };
    let mut a: Vec<_> = whole.findings.iter().map(key).collect();
    let mut b: Vec<_> = parts.iter().map(key).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b);
}

/// Item (a) / leak #15: a `__constructor` write is deploy-time
/// informational, while the same write in an ordinary entrypoint stays
/// Critical. Both directions in one fixture.
#[test]
fn test_constructor_is_deploy_time_info() {
    use epic_core::findings::RuleSeverity;
    let f = findings("soroban-constructor-deploy-time");
    assert_eq!(f.len(), 2, "{f:#?}");

    let ctor: Vec<_> = f
        .iter()
        .filter(|d| d.message.contains("__constructor"))
        .collect();
    assert_eq!(ctor.len(), 1, "{f:#?}");
    assert_eq!(ctor[0].severity, RuleSeverity::Info, "{f:#?}");
    assert!(ctor[0].message.contains("deploy-time only"), "{f:#?}");

    let ordinary: Vec<_> = f
        .iter()
        .filter(|d| d.message.contains("`set_admin`"))
        .collect();
    assert_eq!(ordinary.len(), 1, "{f:#?}");
    assert_eq!(ordinary[0].severity, RuleSeverity::Critical, "{f:#?}");
}

/// Item (c) / leak #12, positive case: a Merkle-proof claim gates the
/// transfer and binds the recipient, so it is authorized without any
/// `require_auth`.
#[test]
fn test_proof_gated_and_bound_is_clean() {
    let f = findings("soroban-proof-gated-and-bound");
    assert!(f.is_empty(), "{f:#?}");
}

/// Item (c), negative case: gating without binding must still fire. The
/// proof is valid but the funds go to `caller`, whom it attests nothing
/// about. `amount` is attested, which is why the binding test looks at the
/// recipient argument specifically.
#[test]
fn test_proof_gated_but_not_bound_still_flags() {
    let f = findings("soroban-proof-gated-not-bound");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// Item (c), negative case: a proof comparison whose failing branch does
/// not abort gates nothing, so the write is still reachable unguarded.
#[test]
fn test_proof_without_abort_still_flags() {
    let f = findings("soroban-proof-no-abort");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// Item (c), inconclusive case: when the attested value cannot be followed
/// to any identifier, whether the recipient is bound is unanswerable --
/// INCONCLUSIVE, never a guess in either direction.
#[test]
fn test_proof_unfollowable_binding_is_inconclusive() {
    let f = findings("soroban-proof-unfollowable-binding");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Inconclusive, "{f:#?}");
}

/// Item (d): a helper with two unguarded writes of the same kind surfaces
/// both at the same call-site line, with identical rule, function,
/// location and message. Deduped to one.
#[test]
fn test_duplicate_exposed_sinks_are_deduped() {
    let f = findings("soroban-dedupe-exposed-sinks");
    assert_eq!(f.len(), 1, "{f:#?}");
}

/// Pins the type-annotated half of review finding #4. One real write-back,
/// and the in-memory `balances.set(..)` is not reported -- because
/// `convert_stmt` names a `Pat::Type` binding "destructured", so the
/// storage alias never registers under `balances`. The untyped variant is
/// the test below.
#[test]
fn test_storage_read_into_local_reports_only_the_writeback() {
    let f = findings("soroban-storage-read-into-local");
    assert_eq!(f.len(), 1, "{f:#?}");
    // Check which statement it landed on by source text, not a hardcoded
    // line, so editing the fixture's comment cannot break this.
    let src = std::fs::read_to_string(format!(
        "{}/src/lib.rs",
        fixture_path("soroban-storage-read-into-local")
    ))
    .unwrap();
    let reported = src.lines().nth(f[0].location.line - 1).unwrap();
    assert!(
        reported.contains("env.storage()"),
        "expected the real write-back, got line {}: {reported:?}",
        f[0].location.line
    );
}

/// Review finding #4, untyped half: the alias pass registered any `let`
/// whose initializer mentioned `.storage()` -- including a `.get(..)`
/// result -- so the in-memory `balances.set(..)` was reported as a second
/// storage write.
#[test]
fn test_untyped_storage_read_into_local_reports_only_the_writeback() {
    let f = findings("soroban-storage-read-into-local-untyped");
    assert_eq!(f.len(), 1, "{f:#?}");
    let src = std::fs::read_to_string(format!(
        "{}/src/lib.rs",
        fixture_path("soroban-storage-read-into-local-untyped")
    ))
    .unwrap();
    let reported = src.lines().nth(f[0].location.line - 1).unwrap();
    assert!(
        reported.contains("env.storage()"),
        "expected the real write-back, got line {}: {reported:?}",
        f[0].location.line
    );
}

/// Review finding #5: a crate that fails to parse must be reported as an
/// incomplete run, not a clean one. `run_soroban_audit` threw
/// `parse_failures` away, so zero findings from a crate that never parsed
/// was indistinguishable from zero findings from a clean one.
#[test]
fn test_parse_failure_is_reported_as_partial() {
    let report = epic_soroban::audit(&fixture_path("soroban-parse-failure"));
    assert_eq!(report.findings.len(), 0);
    assert_eq!(report.entrypoints, 0);
    assert_eq!(
        report.parse_failures.len(),
        1,
        "{:?}",
        report.parse_failures
    );
    assert!(
        report.is_partial(),
        "a parse failure must mark the run partial"
    );
}

/// The other side of #5: a crate that really is clean must not be reported
/// as partial, or the signal is worthless.
#[test]
fn test_clean_crate_is_not_partial() {
    let report = epic_soroban::audit(&fixture_path("soroban-002-both-authorized"));
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert!(report.entrypoints > 0);
    assert!(report.parse_failures.is_empty());
    assert!(!report.is_partial());
}

/// Review finding #1: `Self::f(..)` must not bind to a same-named free
/// function. `HelperIndex` holds only free fns, so matching on the last
/// path segment alone laundered a genuinely unguarded write.
#[test]
fn test_self_qualified_call_does_not_bind_to_free_fn() {
    let f = findings("soroban-self-qualified-helper");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// Review finding #2: `env` is an ambient handle, not data, and must never
/// satisfy the proof binding requirement.
#[test]
fn test_proof_binding_ignores_ambient_env() {
    let f = findings("soroban-proof-ambient-recipient");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// Review finding #3: a chained zero-arg accessor such as `.to_bytes()`
/// must not make the whole function's proof analysis unfollowable.
#[test]
fn test_chained_accessor_does_not_force_inconclusive() {
    let f = findings("soroban-proof-chained-accessor");
    assert!(f.is_empty(), "{f:#?}");
}

/// D1 review: a proof comparison whose *matching* branch aborts is not a
/// gate -- passing it means the proof did not match.
#[test]
fn test_proof_inverted_gate_still_flags() {
    let f = findings("soroban-proof-inverted-gate");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// D1 review: only values feeding the *gated* comparison are attested, not
/// every value hashed anywhere in the function.
#[test]
fn test_proof_unrelated_hash_does_not_attest() {
    let f = findings("soroban-proof-unrelated-hash");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// D1 review: an enum variant or callee name shared by leaf and sink is not
/// a binding.
#[test]
fn test_proof_variant_name_is_not_a_binding() {
    let f = findings("soroban-proof-variant-name-binding");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted, "{f:#?}");
}

/// D1 review: a recipient shadowed after the proof check is not the
/// attested one. Name-based binding cannot tell them apart, so the write
/// must not read as clean.
#[test]
fn test_proof_shadowed_recipient_is_not_clean() {
    let f = findings("soroban-proof-shadowed-recipient");
    assert_eq!(f.len(), 1, "{f:#?}");
}

/// Sinks and authorizations nested inside another statement are placed on
/// the paths they run on: exactly the lines marked `// !` are reported
/// Asserted, the one marked `// ?` Inconclusive, and nothing else.
#[test]
fn test_nested_control_flow_sinks_and_auth() {
    assert_marked_lines("soroban-001-nested-control-flow");
}

/// `transfer_from` / `burn` / `burn_from` / `approve` are sinks when the
/// address the token will ask to sign is this contract, and `mint` always;
/// with a user address in that position the token enforces the signature
/// and nothing is reported.
#[test]
fn test_token_sinks_on_contract_authority() {
    assert_marked_lines("soroban-001-token-sinks");
    let f = findings("soroban-001-token-sinks");
    for label in [
        "allowance spend (.transfer_from)",
        "token burn (.burn)",
        "token approval (.approve)",
        "token mint (.mint)",
    ] {
        assert!(
            f.iter().any(|d| d.message.contains(label)),
            "{label}: {f:#?}"
        );
    }
}

/// Exactly the lines marked `// !` are reported Asserted, the ones marked
/// `// ?` Inconclusive, and nothing else.
fn assert_marked_lines(name: &str) {
    let src = std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}/src/lib.rs",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let marked = |mark: &str| -> Vec<usize> {
        src.lines()
            .enumerate()
            .filter(|(_, l)| l.trim_end().ends_with(mark))
            .map(|(i, _)| i + 1)
            .collect()
    };
    let f = findings(name);
    let lines = |c: FactConfidence| -> Vec<usize> {
        let mut v: Vec<usize> = f
            .iter()
            .filter(|d| d.confidence == c)
            .map(|d| d.location.line)
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(lines(FactConfidence::Asserted), marked("// !"), "{f:#?}");
    assert_eq!(
        lines(FactConfidence::Inconclusive),
        marked("// ?"),
        "{f:#?}"
    );
    assert_eq!(
        f.len(),
        marked("// !").len() + marked("// ?").len(),
        "{f:#?}"
    );
}

/// D1 review: a helper call that may not run (right of `||`, in a closure,
/// in a nested `if`) is not confirmed auth.
#[test]
fn test_conditional_helper_call_is_not_auth() {
    let f = findings("soroban-conditional-helper-call");
    assert_eq!(f.len(), 3, "{f:#?}");
    assert!(
        f.iter().all(|d| d.confidence == FactConfidence::Asserted),
        "{f:#?}"
    );
}

/// D1 review: `cfg(any(test, feature = "x"))` is not test-only;
/// `cfg(any(test, feature = "testutils"))` is, since testutils cannot build
/// for wasm.
#[test]
fn test_cfg_any_test_feature_is_analyzed() {
    let f = findings("soroban-cfg-any-test-feature");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert!(f[0].message.contains("`admin_set`"), "{f:#?}");
}

/// D1 review nit: a source module that happens to be named `target`
/// (`src/target/mod.rs`) is not a build directory and must be analyzed.
/// Built at runtime because `**/target/` is gitignored.
#[test]
fn test_src_module_named_target_is_analyzed() {
    let tmp = std::env::temp_dir().join("epic-soroban-src-target-probe");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src/target")).unwrap();
    std::fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"c\"\n").unwrap();
    std::fs::write(tmp.join("src/lib.rs"), "mod target;\n").unwrap();
    std::fs::write(
        tmp.join("src/target/mod.rs"),
        "use soroban_sdk::{contract, contractimpl, Env, Symbol};\n\
         #[contract] pub struct C;\n\
         #[contractimpl] impl C {\n\
             pub fn set(env: Env, v: u32) {\n\
                 env.storage().instance().set(&Symbol::new(&env, \"v\"), &v);\n\
             }\n\
         }\n",
    )
    .unwrap();
    // a real build dir next to Cargo.toml is still skipped
    std::fs::create_dir_all(tmp.join("target/package/c/src")).unwrap();
    std::fs::write(
        tmp.join("target/package/c/src/lib.rs"),
        std::fs::read_to_string(tmp.join("src/target/mod.rs")).unwrap(),
    )
    .unwrap();

    let report = epic_soroban::audit(tmp.to_str().unwrap());
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(report.entrypoints, 1, "{:#?}", report.findings);
    assert_eq!(report.findings.len(), 1, "{:#?}", report.findings);
}

// ---- EPIC-SOROBAN-002: authorization on the wrong address ----

fn assert_one_002(name: &str, confidence: FactConfidence) {
    let f = findings_002(name);
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, confidence, "{f:#?}");
    if confidence == FactConfidence::Asserted {
        let w = f[0]
            .witness
            .as_ref()
            .expect("Asserted 002 carries a witness");
        assert!(!w.path.is_empty(), "{f:#?}");
    }
}

#[test]
fn test_002_old_admin_only_flags() {
    assert_one_002("soroban-002-old-admin-only", FactConfidence::Asserted);
    assert!(findings("soroban-002-old-admin-only").is_empty());
}

#[test]
fn test_002_alias_written_flags() {
    assert_one_002("soroban-002-alias-written", FactConfidence::Asserted);
}

#[test]
fn test_002_helper_writes_param_flags() {
    assert_one_002("soroban-002-helper-writes-param", FactConfidence::Asserted);
    let f = findings_002("soroban-002-helper-writes-param");
    assert!(f[0].message.contains("through `write_admin`"), "{f:#?}");
}

#[test]
fn test_002_conditional_new_auth_flags() {
    assert_one_002("soroban-002-conditional-new-auth", FactConfidence::Asserted);
}

#[test]
fn test_002_both_authorized_is_clean() {
    let f = run_soroban_audit(&fixture_path("soroban-002-both-authorized"));
    assert!(f.is_empty(), "{f:#?}");
}

#[test]
fn test_002_alias_authorized_is_clean() {
    let f = run_soroban_audit(&fixture_path("soroban-002-alias-authorized"));
    assert!(f.is_empty(), "{f:#?}");
}

#[test]
fn test_002_assoc_helper_authorizes_is_clean() {
    let f = run_soroban_audit(&fixture_path("soroban-002-assoc-helper-authorizes"));
    assert!(f.is_empty(), "{f:#?}");
}

/// Storing the address that authorized is not a wrong-address write, and a
/// write with no auth at all is 001's alone.
#[test]
fn test_002_stores_authorizer_and_defers_to_001() {
    let f = run_soroban_audit(&fixture_path("soroban-002-stores-authorizer"));
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].rule_id, "EPIC-SOROBAN-001", "{f:#?}");
    assert!(f[0].message.contains("`unguarded`"), "{f:#?}");
}

#[test]
fn test_002_closure_auth_is_inconclusive() {
    assert_one_002(
        "soroban-002-closure-auth-inconclusive",
        FactConfidence::Inconclusive,
    );
}

/// A closure called on the spot always runs, so the nominee did authorize.
#[test]
fn test_002_called_closure_auth_is_clean() {
    assert!(findings_002("soroban-002-iife-auth-clean").is_empty());
}

#[test]
fn test_002_constant_branch() {
    let f = findings_002("soroban-002-constant-branch");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert!(f[0].message.contains("`dead_auth`"), "{f:#?}");
}

/// A third-party role grant (the admin installs a minter) is not a
/// wrong-address write: the authorizer's own role does not change.
#[test]
fn test_002_role_grant_is_not_flagged() {
    let f = findings_002("soroban-002-role-grant");
    assert!(f.is_empty(), "{f:#?}");
}

/// Replacing the owner slot itself, keyed through a `const`, is flagged.
#[test]
fn test_002_self_replacement_flags() {
    assert_one_002("soroban-002-self-replacement", FactConfidence::Asserted);
}

/// A key the IR cannot read (an inline macro) makes the slot unknown:
/// INCONCLUSIVE, not a guess either way.
#[test]
fn test_002_unreadable_key_is_inconclusive() {
    assert_one_002("soroban-002-unreadable-key", FactConfidence::Inconclusive);
}

/// gov / governor / authority slots are admin slots too, matched the same
/// case-insensitive way as admin/owner, through each key form.
#[test]
fn test_002_gov_key_flags() {
    assert_one_002("soroban-002-gov-key", FactConfidence::Asserted);
}

#[test]
fn test_002_governor_key_flags() {
    assert_one_002("soroban-002-governor-key", FactConfidence::Asserted);
}

#[test]
fn test_002_authority_key_flags() {
    assert_one_002("soroban-002-authority-key", FactConfidence::Asserted);
}

/// A role word scoped by a sub-role in front of it (`MintAuthority`) is
/// not the contract's admin slot, even when its holder replaces itself.
#[test]
fn test_002_mint_authority_is_not_admin_slot() {
    let f = findings_002("soroban-002-mint-authority-key");
    assert!(f.is_empty(), "{f:#?}");
}

/// A neutral qualifier in front (`CONTRACT_OWNER`) still names the admin
/// slot.
#[test]
fn test_002_contract_owner_flags() {
    assert_one_002("soroban-002-contract-owner-key", FactConfidence::Asserted);
}

#[test]
fn test_trait_impl_fn_is_an_entrypoint() {
    // A `#[contractimpl] impl Trait for Contract` method is an exported
    // entrypoint even without `pub`. Before the trait-impl fix this body
    // was never analyzed and produced no finding.
    let f = findings("soroban-trait-impl-entrypoint");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert_eq!(f[0].confidence, FactConfidence::Asserted);
}

#[test]
fn test_self_assoc_require_admin_guard_is_clean() {
    // `set_fee` is guarded by `Self::require_admin`, which calls
    // `require_auth`. Before rule 001 consulted the associated-fn index,
    // the `Self::` guard was invisible and the write was a false positive.
    assert!(findings("soroban-001-self-require-admin").is_empty());
}

#[test]
fn test_module_tree_skips_test_and_orphan_files() {
    // Only `admin::rotate` (a real, non-test submodule) should be analyzed.
    // The `#[cfg(test)] mod test`, the `tests/` dir, and the unparseable
    // orphan must be invisible, and the orphan must not mark the run
    // INCOMPLETE.
    let report = epic_soroban::audit(&fixture_path("soroban-module-tree"));
    assert!(
        !report.is_partial(),
        "orphan/test files must not make the run partial: {:?}",
        report.parse_failures
    );
    let f: Vec<_> = report
        .findings
        .iter()
        .filter(|d| d.rule_id == "EPIC-SOROBAN-001")
        .collect();
    assert_eq!(f.len(), 1, "{f:#?}");
    assert!(f[0].message.contains("rotate"), "{}", f[0].message);
}

#[test]
fn test_only_owner_and_sig_verify_guards_are_clean() {
    // `#[only_owner]` injects an owner auth check; `ed25519_verify` traps on
    // a bad signature. Both guard their write, but v0.5 saw neither.
    assert!(findings("soroban-macro-and-sig-guards").is_empty());
}

#[test]
fn test_001_deep_guard() {
    // FP-DEEP: a guard one call below a one-hop helper is followed, a
    // same-crate `Type::f` guard resolves, and an auth-named call EPIC
    // cannot see makes the finding INCONCLUSIVE instead of Asserted.
    let f = findings("soroban-001-deep-guard");
    let by_fn = |name: &str| -> Vec<_> {
        f.iter()
            .filter(|d| d.message.contains(&format!("in `{name}`")))
            .collect()
    };
    assert!(by_fn("set_fee").is_empty(), "{f:#?}");
    assert!(by_fn("set_rate").is_empty(), "{f:#?}");
    let cap = by_fn("set_cap");
    assert_eq!(cap.len(), 1, "{f:#?}");
    assert_eq!(cap[0].confidence, FactConfidence::Inconclusive);
    let open = by_fn("set_open");
    assert_eq!(open.len(), 1, "{f:#?}");
    assert_eq!(open[0].confidence, FactConfidence::Asserted);
}

#[test]
fn test_002_nft_holder_slot_is_not_admin() {
    // FP-002-HOLDER: a token transfer or mint stores a recipient who never
    // signs, by design. Only the admin-handoff shape still fires.
    let f = findings_002("soroban-002-nft-holder");
    assert_eq!(f.len(), 1, "{f:#?}");
    assert!(f[0].message.contains("in `transfer_ownership`"), "{f:#?}");
}

#[test]
fn test_001_merkle_verify_guards_bound_writes() {
    // FP-PROOF: a Merkle verifier authorizes exactly the writes bound to
    // the verified leaf, at entrypoint level and inside a helper.
    let f = findings("soroban-001-merkle-verify");
    let by_fn = |name: &str| -> Vec<_> {
        f.iter()
            .filter(|d| d.message.contains(&format!("in `{name}`")))
            .collect()
    };
    assert!(by_fn("claim").is_empty(), "{f:#?}");
    assert!(by_fn("vote").is_empty(), "{f:#?}");
    assert!(by_fn("import").is_empty(), "{f:#?}");
    for unbound in ["claim_to", "import_other"] {
        let d = by_fn(unbound);
        assert_eq!(d.len(), 1, "{unbound}: {f:#?}");
        assert_eq!(d[0].confidence, FactConfidence::Asserted, "{unbound}");
    }
}

#[test]
fn test_001_non_default_feature_entrypoint_is_info() {
    // FP-FEATURE: an entrypoint compiled only with a non-default feature is
    // not in a default deployed build: INFO, like a constructor write.
    use epic_core::findings::RuleSeverity;
    let f = findings("soroban-001-feature-gated");
    let sev = |name: &str| -> Vec<RuleSeverity> {
        f.iter()
            .filter(|d| d.message.contains(&format!("in `{name}`")))
            .map(|d| d.severity)
            .collect()
    };
    assert_eq!(sev("seed"), vec![RuleSeverity::Info], "{f:#?}");
    assert_eq!(sev("set_oracle"), vec![RuleSeverity::Critical], "{f:#?}");
    assert_eq!(sev("open"), vec![RuleSeverity::Critical], "{f:#?}");
}

#[test]
fn test_parse_error_names_the_unclosed_fn() {
    // D: an unclosed delimiter is reported like rustc does: the outer
    // opener that never closes, and the inner one whose closer has
    // different indentation -- the actual culprit -- not just "cannot
    // parse string into token stream".
    let report = epic_soroban::audit(&fixture_path("soroban-parse-unclosed-fn"));
    assert_eq!(report.parse_failures.len(), 1);
    let e = &report.parse_failures[0].error;
    assert!(e.contains("line 16:11"), "{e}");
    assert!(e.contains("line 18:12"), "{e}");
    assert!(e.contains("line 24"), "{e}");
}

#[test]
fn test_001_non_deployable_code_is_info() {
    // (a) Code that is never part of a deployed contract -- native-only
    // modules and fns, mock, example and bench crates -- is INFO, like a
    // constructor. The deployed, unguarded `open` stays Critical.
    use epic_core::findings::RuleSeverity::{Critical, Info};
    let sev = |root: &str, path_part: &str| -> Vec<_> {
        epic_soroban::audit(&fixture_path(root))
            .findings
            .into_iter()
            .filter(|d| d.location.file.contains(path_part))
            .map(|d| d.severity)
            .collect()
    };
    let ws = "soroban-001-non-deployable";
    assert_eq!(sev(ws, "contracts/mock-oracle/"), vec![Info]);
    assert_eq!(sev(ws, "examples/hello/"), vec![Info]);
    assert_eq!(sev(ws, "benches/src/main.rs"), vec![Info]);
    // Audited on its own, as the corpus harnesses do: still an example.
    assert_eq!(
        sev("soroban-001-non-deployable/examples/hello", "hello/"),
        vec![Info]
    );

    // The crate alone, through its module tree: the gate on `mod native;`
    // reaches native.rs, and a fn-level target cfg is honoured.
    let vault = "soroban-001-non-deployable/contracts/vault";
    let all = epic_soroban::audit(&fixture_path(vault)).findings;
    let by = |name: &str| -> Vec<_> {
        all.iter()
            .filter(|d| d.message.contains(&format!("`{name}`")))
            .map(|d| d.severity)
            .collect()
    };
    assert_eq!(by("open"), vec![Critical]);
    assert_eq!(by("native_only"), vec![Info]);
    assert_eq!(by("debug_set"), vec![Info]);
    assert!(all
        .iter()
        .filter(|d| d.severity == Info)
        .all(|d| d.message.contains("not a bypass")));

    // A crate whose every entrypoint needs a non-default feature is deployed
    // with that feature on: its writes stay Critical.
    let req = epic_soroban::audit(&fixture_path("soroban-001-feature-required")).findings;
    assert_eq!(
        req.iter().map(|d| d.severity).collect::<Vec<_>>(),
        vec![Critical]
    );
}

#[test]
fn test_002_two_step_handover_is_not_wrong_address() {
    // (b) Writing a pending-admin slot authorized by the current admin is
    // step 1 of a two-step handover, when the crate also has step 2: an
    // entrypoint where the pending address authorizes itself.
    let names = |name: &str| -> Vec<String> {
        rule_findings(name, "EPIC-SOROBAN-002")
            .iter()
            .map(|d| d.message.split('`').nth(1).unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(names("soroban-002-two-step"), vec!["set_admin"]);
    // The accepting address may be a parameter checked against the nominee.
    assert!(names("soroban-002-two-step-compare").is_empty());
    // Without an accept step the nomination is reported as before.
    assert_eq!(names("soroban-002-nominate-only"), vec!["nominate_admin"]);
}

#[test]
fn test_001_return_auth_and_loop_bodies() {
    // (c) `return a.require_auth();` authorizes, and loop bodies are
    // compiled: a write in one is seen, and an auth in one only covers
    // what follows when the body always runs.
    let mut eps: Vec<String> = findings("soroban-001-return-loop")
        .iter()
        .map(|d| d.message.split('`').nth(1).unwrap_or("").to_string())
        .collect();
    eps.sort();
    eps.dedup();
    assert_eq!(eps, vec!["auth_in_loop", "set_loop"]);
}

#[test]
fn test_001_external_storage_wrapper_is_unknown() {
    // (d) A write-like call into another crate that is handed `env` may
    // write storage: unknown, not "no writes".
    let f = findings("soroban-001-external-storage");
    let by = |name: &str| -> Vec<_> {
        f.iter()
            .filter(|d| d.message.contains(&format!("`{name}`")))
            .map(|d| d.confidence)
            .collect()
    };
    assert_eq!(by("initialize"), vec![FactConfidence::Inconclusive]);
    assert!(f
        .iter()
        .any(|d| d.message.contains("`storage::set`") && d.message.contains("another crate")));
    assert!(by("set_guarded").is_empty());
    assert!(by("read_only").is_empty());
    assert!(by("set_fee").is_empty());
    assert_eq!(by("local"), vec![FactConfidence::Asserted]);
}
