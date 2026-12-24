# Changelog

All notable changes to the EPIC project will be documented in this file. This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.6.3] - 2026-12-24

### Fixed
*   **Soroban: auditing a workspace root reported test code as Critical.**
    `epic soroban-audit .` at the top of a workspace found no crate root
    there and fell back to reading every `.rs` file, including each
    member's `tests/` directory and test-harness crates. A workspace is
    now audited member by member, each through its own module tree, and
    the result is the same as pointing EPIC at each member in turn. On
    one field repository this takes a root run from 138 Critical findings
    to none. A helper in one member no longer answers for a call in
    another.
*   Crates that sit directly inside a `tests/` directory, and crates named
    `test-harness`, are reported at INFO like mock crates.
*   `scripts/soroban-field.sh` no longer lists a finding twice when one
    audited crate contains another.
*   **A long chain with no brackets killed the process.** Source such
    as `a = a = a = ..`, `x.f().f().f()..`, `Vec<Vec<Vec<..` or thousands
    of `else if` arms nests as deeply as brackets do without using any,
    so it passed the 256-level check added in 0.6.1 and overflowed the
    stack (even the 256 MB one) with no report. A file with one
    expression or type longer than 4,096 tokens without a `;` or `,` is
    now refused and listed as skipped, like a deeply bracketed one.
*   **A source path that is not a file could hang the run or take all
    the memory.** A symlink named `x.rs` pointing at `/dev/zero`, a named
    pipe, or a sparse multi-gigabyte file was read as source. Only
    regular files up to 64 MiB are read now; anything else is reported
    as unreadable.
*   **Soroban: very large functions took minutes or ran out of memory.**
    The path search rescanned every edge at every step, dominators were
    kept as one set per block, an `else if` chain was copied once per
    arm, and the helper-name set was copied once per function. A
    function with 2,000 unguarded writes went from over a minute to
    about a second, 20,000 early returns from 13 s to 1 s, 20,000
    entrypoints from a timeout to 1.5 s. Results are unchanged: the new
    dominator computation is checked against the old one on 4,000 random
    graphs, and no finding on the pinned corpora moved.
*   **Soroban: a finding's route is capped at 64 steps on each side of
    the write.** A longer one keeps both ends and says how many steps
    were left out. The longest route on 63 real crates was 7 steps;
    uncapped, a generated function produced gigabytes of report.

### Added
*   **A fuzzing harness** (`fuzz/`, not part of the workspace or of any
    published crate): three coverage-guided targets that mutate real
    contract source token by token and check that an audit never
    crashes, hangs or reports an internal error, that it is
    deterministic, and that its findings are well formed. See
    `fuzz/README.md`.
*   `docs/cli-reference.md` rewritten against the 0.6 binary. It
    described `epic check <old> <new>`, `epic analyze` and `epic rules`,
    none of which exist, and nothing of `soroban-audit`.

## [0.6.2] - 2026-12-23

### Fixed
*   **Soroban: a test-only crate was audited as contract code.** When a
    file starts with `#![cfg(test)]` (a workspace's integration-test
    crate, or a `test.rs` with its own child modules), the modules it
    declares were still followed and their harness contracts reported as
    Critical. They are now skipped with the file. On 15 repositories
    EPIC had not seen before, this one cause was 40 of 60 false
    positives. It also stops test-only helpers from making a production
    helper's name ambiguous, which turns some INCONCLUSIVE findings into
    asserted ones.
*   `scripts/soroban-field.sh` skipped a contract crate at the
    repository root.

### Added
*   **Soroban: four more token calls are sinks for EPIC-SOROBAN-001.**
    `transfer_from`, `burn`, `burn_from` and `approve` are reported when
    the address the token will ask to sign is this contract
    (`env.current_contract_address()` or a local bound to it), and
    `mint(&to, &amount)` always. With a user address in that position the
    token enforces the signature itself and nothing is reported. On the
    field corpus (14 repos) and the earlier holdout set (18 repos) this
    adds no finding in deployable code and three INFO findings in mock
    crates.

## [0.6.1] - 2026-12-23

Robustness and recall. No finding on the Solana sweep (248) or the
Soroban field corpus changed; see `docs/soroban-eval.md` for the three
digests that moved and why.

### Fixed
*   **Soroban: writes nested inside another statement were not seen.** A
    storage write or transfer in a `let` initializer's `if`/`match`, in
    the block of a `let .. else`, in a closure (`.for_each(|v| ..set(..))`),
    in an `if` condition or `match` scrutinee, or in an `if` inside a bare
    `{ }` block produced no finding at all. Control flow is now compiled
    wherever it appears.
*   **Soroban: `break` and `continue`.** An authorization placed after an
    early `break` (also out of a labeled block) read as covering the path
    that skipped it.
*   **Soroban: `storage.update(..)` and `try_update(..)`** are storage
    writes, like `set` and `remove`.
*   **A file nested thousands of brackets deep killed the process** with
    a stack overflow and no report. Such a file is now refused (limit 256
    levels) and reported as skipped, and the analysis runs on a 256 MB
    stack.
*   **Unreadable source files were skipped in silence** (not UTF-8, no
    permission), so their handlers vanished from a run that still read as
    complete. They are listed and the run is partial (exit 2).
*   **`epic check` on a missing path printed "Syntax OK"** and exited 0;
    `coverage` printed an all-zero report. Every command now exits 3. One
    unparseable file no longer aborts `check` or `diff`: it is listed.
*   **`epic audit` audited `target/`.** A `cargo package` copy of the
    program under `target/` was analysed as a second program, doubling
    every finding. `target/` next to a `Cargo.toml`, `node_modules/` and
    `.git/` are skipped.
*   **Solana findings came out in directory order**, which differs
    between filesystems, so the sweep digest could not be reproduced on
    Linux. Findings are sorted by file, line, column and rule.
*   A panic while analysing one entrypoint or handler no longer ends the
    run: that function is listed as not analysed and the run is partial.
    The release profile no longer sets `panic = "abort"`, which would have
    defeated this in the release binaries.
*   `scripts/sweep.sh` and `scripts/soroban-eval.sh` run on Linux
    (`/usr/bin/time -l` and an awk escape were macOS-only).

### Changed
*   **CLI colours are EPIC's gold** (`#E8B04A`, from the logo) in place of
    the cyan, blue and magenta: banner, headers, rule ids, file paths and
    `--help`. 24-bit where the terminal supports it, 256-colour otherwise,
    plain when piped or under `NO_COLOR`.
*   The human report states what was measured ("Entrypoints: 12
    analyzed") in place of the fixed "Files Analyzed: 100% complete" and
    "IR Nodes: Constructed" lines, and the seven progress steps that were
    timed sleeps are gone, which also makes `epic audit` about a second
    faster.
*   A run with no findings ends in **NO FINDINGS**, not SECURE: no finding
    from these rules is not a proof that a program is safe.
*   The bypassing path is printed as source lines (`entry -> line 16 ->
    line 18 -> return`), not CFG node ids. JSON and SARIF are unchanged.
*   Soroban: an authorization inside a callback whose execution EPIC
    cannot follow makes the finding INCONCLUSIVE. Inside a closure that is
    called on the spot it counts, which clears the last 002 finding on
    scout's remediated `missing-new-admin-auth` cases.
*   `epic explain` covers all 14 rules (006, 007, ARITH, PDA and TOKEN
    were missing), accepts any letter case, and exits 3 on an unknown id.
*   `epic doctor` reports the version, platform and rule count in place
    of three fixed "is ready" lines.
*   Commands other than the two audits exit 3 on an error (was 1).

## [0.6.0] - 2026-12-21

Soroban precision and recall release, measured on two public corpora:
14 field repos (`bench/soroban-corpus.toml`, role `field`) and an
18-repo holdout (role `holdout`).

**Field corpus:** 357 non-INFO findings at v0.5.1 (29 true, 328 false)
become 46 after the tuning commits (42 true, 4 false), and 42 at 0.6.0
(38 true, 4 false). Per-finding verdicts are in
`bench/results/soroban/field/classification-0.6.tsv`. Five sinks there
are withheld pending disclosure.

**Holdout:** 78.6% on 18 unseen repos, measured on the pre-0.6 build
(418 of 532 findings true). This is not a 0.6.0 precision figure. The
four last fixes below were designed from those same holdout findings, so
that repo set is no longer unseen. A re-run on 0.6.0 left 74 new
findings unclassified, and this release makes no 0.6.0 precision claim.
The re-run is recorded in `docs/soroban-field-corpus.md` only as a
check that the fixes did what they were meant to do.

### Added
*   Soroban entrypoints in `#[contractimpl] impl Trait for Contract`
    blocks are analysed. Soroban exports them, and about 960 of them were
    skipped on the field corpus.
*   Discovery walks the module tree from `lib.rs` (`mod x;`, `#[path]`),
    not every `.rs` file in the folder.
*   Recognised guards: `Self::f()` helpers, `#[only_owner]`-style
    attribute macros, signature-verify calls, guards one call deeper, and
    `Type::f` resolved exactly. A Merkle-proof check that both gates and
    binds a transfer counts as a guard.
*   Code that is never deployed is reported as `INFO` and kept out of the
    count: entrypoints behind a non-default cargo feature, native-only code
    (`cfg(not(target_family = "wasm"))`, also on a `mod x;` declaration),
    and mock, test-utils, bench, example, fuzz and spike crates. A crate
    whose entrypoints all need a feature is deployed with that feature, so
    its findings stay Critical.
*   EPIC-SOROBAN-002 recognises a two-step admin handover: writing a
    pending-admin slot is not reported when the crate has an accept step
    in which the nominee authorizes.
*   A write-like call into another crate that is handed `env`
    (`soroban_kit::storage::set(&env, ..)`) is a possible write, reported
    `INCONCLUSIVE` when unguarded. Before, such contracts read as having
    no writes at all.
*   Loop bodies are compiled. A write inside `for`/`while`/`loop` is seen,
    and an auth inside a `for` body does not cover a write after it (the
    loop may run zero times).

### Fixed
*   `return a.require_auth();` counts as authorization.
*   EPIC-SOROBAN-002 skips token transfers and mints.
*   Parse errors name the unclosed delimiter and where it opened, like
    rustc.
*   An INCOMPLETE run never says SECURE; parse failures say why.
*   Benchmark scripts sort under `LC_ALL=C`, so gate digests no longer
    depend on the machine's locale.

### Changed
*   `soroban-001` gate digest: `de9e5098…` (see `docs/soroban-eval.md`).
    Three INFO constructor writes in loops are now visible; Critical and
    Medium counts are unchanged. The other three gates are unchanged.

## [0.5.1] - 2026-12-18

Distribution release: EPIC is published on crates.io, and `epic audit`
can gate CI.

### Changed
*   **`epic audit` exit codes (behaviour change).** It used to exit 0 in
    every case, including Critical findings and a path that does not
    exist (which also printed "Files Analyzed: 100% complete"). It now
    uses `soroban-audit`'s scheme and takes the same `--fail-on` flag
    (default `high`): 0 clean, 1 findings at or above `--fail-on`, 2
    incomplete (a file failed to parse, or 0 instruction handlers found),
    3 tool error. A missing path exits 3 and prints nothing on stdout.
    `--format json` is still a bare array of findings; incompleteness
    shows in the exit code and on stderr. CI that relied on exit 0 should
    pass `--fail-on never`. `scripts/sweep.sh` does.
*   **crates.io package names.** The core crate is published as `epic-ir`
    (library name `epic_core`, so no `use` changes): crates.io treats
    `epic-core` and `epic_core` as one name, and `epic_core` belongs to an
    unrelated project. The CLI package is `epic` (was `epic-cli`), so
    `cargo install epic` gets Solana and Soroban instead of 0.4.0. The
    directories under `crates/` keep their names.
*   Workspace metadata: `rust-version = "1.85"` (clap 4.6's floor; checked
    with `cargo +1.85 check`), `keywords`, `categories`. `epic doctor`
    printed "Rust compiler (v) is active"; it now prints "Built for Rust
    1.85 or newer".
*   The GitHub Action installs `epic` from crates.io with `--locked`
    (the fallback pointed at `crates/epic`, which no longer exists), takes
    `command: audit | soroban-audit` and `fail-on`, passes inputs through
    the environment instead of interpolating them into the script, and
    uploads SARIF before failing the job on the audit's exit code.

### Added
*   `epic explain EPIC-SOROBAN-001` and `EPIC-SOROBAN-002`.
*   `epic_solana::audit_report`, which returns the findings together with
    the handler count and parse failures (`run_audit` is unchanged).

### Removed
*   `epic_solana::report` (dead since the crate split, never referenced).
*   The npm-era scripts (`publish.sh`, `package-local.mjs`,
    `test-local-install.mjs`, `prepare-beta2.py`, `migrate-scope.py`) and
    `tsconfig.base.json`, which all targeted a `packages/` tree that no
    longer exists. The `@solana-epic/*` npm packages are superseded.

### Fixed
*   Stale docs: README and installation guide now install from crates.io;
    CONTRIBUTING describes the Cargo workspace instead of npm workspaces;
    the migration guide names the real old commands and the new exit
    codes; SECURITY.md lists 0.5.x as supported and replaces the dead
    `solana-epic.org` address with GitHub private vulnerability reporting.
*   `pin-project-lite` 0.2.17 (yanked) updated to 0.2.19 in `Cargo.lock`.
*   **Soroban witnesses name the check that was found.** A `require_auth`
    that exists but does not guard the write on every path is now
    recorded as the finding's `witness.check`, as the Witness type
    documents. 001 records the nearest one; 002 records the one on the
    other address. Before, `check` was always `null`, so the human report
    said "no signer check found in this function" even when one existed.
    The report now prints, for example, "require_auth at line 14 does not
    guard this write on every path". JSON consumers see the new non-null
    `check`.
*   The human report's footer was the old "Know your upgrade before
    mainnet." tagline. It now reads `EPIC v<version> ·
    github.com/epic-sec/epic`. "No signer check found" became "no
    authorization check found".

## [0.5.0] - 2026-12-15

Soroban release: EPIC-SOROBAN-001 hardened to 0 false positives on the
pinned `soroban-examples` corpus (from a corrected v0 baseline of 34), and
a second rule, EPIC-SOROBAN-002. The full comparison is in
`docs/soroban-eval.md` and the notes are in `docs/release-notes-v0.5.md`.

### Added
*   **`EPIC-SOROBAN-002`: authorization on the wrong address.** Flags an
    admin slot (a key-name token that is exactly admin, owner, gov,
    governor, governance or authority, with no sub-role such as `Mint` in
    front) replaced by a caller-supplied `Address` while only a
    different address authorized, e.g. `set_admin` authorizing the
    outgoing admin but never `new_admin`. A third-party role grant (the
    admin installing a minter) is not reported. Follows `let` aliases and
    one-hop helpers (free fns and `Self::f`). It is INCONCLUSIVE when the
    authorization or the written key cannot be read. Severity Medium, so
    it does not trip the default `--fail-on high`; use `--fail-on medium`
    for stricter CI. Both Soroban rules are now in the SARIF rule catalog.
    See `docs/rules/EPIC-SOROBAN-001.md` and `-002.md`.
*   **`scripts/eval-digests.sh`**: path-independent sha256 digests of the
    sweep and Soroban eval outputs, so a reproduction can be checked
    byte-for-byte on any machine.
*   **`epic soroban-audit` exit codes and `--fail-on`.** The command now
    reports its verdict through its exit status: `0` analysed with nothing
    at or above the threshold, `1` findings at or above `--fail-on`, `2`
    the run was incomplete (a file failed to parse, or zero entrypoints
    were found), `3` tool error. `--fail-on <critical|high|medium|low|never>`
    sets the threshold and defaults to `high`; `low` is an alias for the
    `Warning` level, the bottom of the severity ladder. Deploy-time `INFO`
    findings never trigger a non-zero exit. Incompleteness outranks
    findings — a run that did not fully execute must not report a clean
    pass/fail verdict. **Scoped to `soroban-audit`**; `epic audit` keeps
    its existing always-zero exit behaviour.
*   **Deploy-time severity.** `RuleSeverity::Info` (SARIF level `note`),
    used for `__constructor` writes, which the host runs once at
    deployment and which are never callable afterward. Shown in their own
    "Deploy-time (informational)" section and excluded from the
    vulnerability count and the exit code.
*   **Proof-based authorization.** `EPIC-SOROBAN-001` recognises a
    cryptographic proof check as a guard when it both gates the write (its
    failing branch aborts) and binds the recipient (the sink's recipient
    fed the attested leaf). Both are required; gating alone would let any
    valid proof authorise a transfer to an arbitrary address. Anything
    unfollowable reports `INCONCLUSIVE`.

### Changed (build)
*   **`[profile.release]` now applies.** It sat in
    `crates/epic-cli/Cargo.toml`, where cargo ignores it, so LTO,
    `codegen-units = 1`, `panic = "abort"` and `strip` never took effect.
    It has moved to the workspace root. The release binary drops from
    6.4 MB to 3.0 MB, with byte-identical analysis output.
*   The CLI banner reads its version from `CARGO_PKG_VERSION` instead of a
    hardcoded string.

### Fixed (Soroban, Deliverable 1 review)
*   Storage alias pass matched reads: `let m = env.storage()..get(..)`
    made the in-memory `m.set(..)` a reported write. Only a storage handle
    is an alias or sink receiver now.
*   Four proof-binding holes, each a false negative: a gate that aborts
    on a *match*; attestation drawn from every hashed value, not the gated
    one; enum-variant and callee names counted as bound data; a recipient
    shadowed after the check (now INCONCLUSIVE).
*   An auth helper on the right of `||`, in a closure or a nested `if` no
    longer confirms auth for the whole statement.
*   `cfg(any(test, feature = "x"))` code is analysed (only `test` and
    `feature = "testutils"` are test-only), and only cargo's own `target/`
    is pruned, not a `src/target/` module.
*   A partial `soroban-audit` run no longer prints "No vulnerabilities
    found" / "100% complete" on stdout.

### Changed
*   **Breaking, `epic soroban-audit --format json` only.** The output was
    a bare array of findings, which could not express whether the run was
    complete — a crate that failed to parse produced `[]`, identical to a
    clean one. It is now an envelope:

    ```json
    { "schema_version": 1, "status": "ok", "entrypoints": 12,
      "parse_failures": [], "findings": [ ... ] }
    ```

    `status` is `ok`, `partial` (parse failure or zero entrypoints) or
    `error` (path unreadable). Findings moved under `.findings`. **`epic
    audit --format json` is unchanged** and still prints a bare array; the
    5-protocol sweep remains 248 with byte-identical per-protocol output.
*   `soroban-audit --format sarif` marks an incomplete run with
    `invocations[].executionSuccessful: false` and lists unparsed files as
    `toolExecutionNotifications` at level `error`.
*   Each Soroban sink now reports its own source line. Previously every
    sink in a straight-line handler reported the handler's first statement
    line, which also made the "nearest `require_auth`" hint arbitrary.

### Added
*   **`EPIC-SEC-006` (Duplicate Mutable Accounts)**: new rule. Flags two `Accounts` struct fields of the same program-defined `#[account]` type with no constraint proving they can't alias to the same pubkey — the sealevel-attacks `duplicate-mutable-accounts` class. Cleared by a struct-level `constraint = a.key() != b.key()` *or* an equivalent early-return guard in the handler body (`if a.key() == b.key() { return Err(..) }`); PDA fields are skipped on the assumption that distinct seeds already make same-type PDAs structurally distinct (seed collision itself is `EPIC-SEC-004`'s job).
*   **`EPIC-SEC-007` (Unsafe Manual Account Close)**: new rule. Flags an account manually drained of lamports with neither Anchor's `close = <dest>` constraint nor a manual `CLOSED_ACCOUNT_DISCRIMINATOR` write/read — the sealevel-attacks `closing-accounts` class. Zeroing lamports (even zeroing all data bytes too) doesn't stop revival within the same transaction; only the discriminator sentinel reliably marks an account closed.
*   Both rules close 2 of the 7 previously-`NOT COVERED` classes in `benchmarks/sealevel/RESULTS.md` (now 5 uncovered, not 7). `cfg::guards::parse_anchor_attribute_string`/`ParsedAttributeMeta` made `pub(crate)` so both rules reuse the existing precise attribute parser instead of re-deriving text heuristics.
*   **`EPIC-SEC-ARITH` (Unchecked Arithmetic on Untrusted Input)**: new rule, the M1 grant deliverable. Flags raw `+`/`-`/`*` on a value tracing back to an instruction parameter or account data with no bound dominating every path reaching it. Unlike every rule shipped so far, Anchor has no declarative shortcut for arithmetic safety, so a real, sometimes-conditional imperative guard is the norm — the first rule where dominance (a guard that exists but doesn't cover every path) has real payoff on production code, not just synthetic fixtures. Distinguishes `Bypassed` (a bound exists but doesn't dominate — witness-backed, same shape as `EPIC-SEC-002`) from `NotFound` (no bound anywhere), reusing `DominanceChecker`/`find_bypassing_path`/`Witness` directly. A bound is a `checked_*`/`saturating_*`/`wrapping_*` call, or a `require!`/`assert!`/hand-written `if` early-return mentioning the value — both desugar to the same CFG shape (`is_early_return` edges), checked identically rather than by matching source syntax. `checked_*`/etc. never enter the candidate set to begin with (they're method calls, not operators), so the naive "flag every operator unless wrapped" firehose this rule was explicitly built to avoid doesn't arise from a special case — it's structurally absent. Bound-matching requires the comparison to resolve to the *exact same field/method path* as the operand, not just the same root account — a comparison on `x.owner` is never credited as a bound on `x.balance` (see Measured section below for why this isn't optional).
*   Needed a new piece of plumbing no prior rule required: instruction parameters (e.g. `amount: u64`) previously had no `SymbolId` at all — only account fields and `let`-locals were tracked. `InstructionAnalysisContext` gained `param_ids`, populated in `audit.rs` alongside the existing `account_field_ids`.

### Measured, reported honestly
*   Both rules are proven correct against sealevel-attacks' own insecure/secure/recommended fixtures (regression-tested in `crates/epic/tests/epic_sec_006_007_fixtures_test.rs`) but produce **zero** findings across the 5-protocol production sweep (mango-v4, marginfi, marinade, orca-whirlpools, squads-mpl) — sweep total unchanged at 224. Same honest result already on record for the interprocedural guard-dominance work: correct, kept, but hasn't yet found a true positive in real audited code.
*   `EPIC-SEC-006`'s first implementation (struct-attribute check only) produced a real false positive on orca-whirlpools' `two_hop_swap.rs`, caught by running the sweep before shipping: `whirlpool_one`/`whirlpool_two` share no struct-level constraint, but the handler opens with `if whirlpool_one.key() == whirlpool_two.key() { return Err(DuplicateTwoHopPool) }` — correct, just imperative instead of declarative. Fixed by also checking CFG edges tagged `is_early_return` for an `==` comparison naming both fields.
*   `EPIC-SEC-007`'s first implementation produced a false positive on sealevel-attacks' own `9-closing-accounts/secure` fixture: its `force_defund` instruction reads `CLOSED_ACCOUNT_DISCRIMINATOR` as a precondition gate (`if discriminator != CLOSED_ACCOUNT_DISCRIMINATOR { return Err(..) }`) rather than writing it, and that condition lives on a CFG edge, not in any statement node — a plain statement-body scan never saw it. Fixed by also scanning edge conditions.
*   `EPIC-SEC-007` has a documented false negative on class 9's `insecure-still-still` variant: it correctly writes the discriminator (same as `secure`) but lacks a second, permissionless `force_defund`-style recovery instruction that `secure` provides — a whole-program property no current EPIC rule reasons about, since this rule (like all others) analyzes one instruction handler at a time. See `benchmarks/sealevel/RESULTS.md` for the detailed note.
*   `EPIC-SEC-ARITH`'s first implementation matched bounds by root account only, and the 5-protocol sweep immediately surfaced the predicted failure mode: its one witness-bearing finding, mango-v4's `token_withdraw.rs:153` (`native_position_after - native_position`, both `I80F48`), was credited with a bound from a delegate-ownership `Pubkey` comparison (`account.fixed.owner`) on the same account — unrelated to the balance fields actually being subtracted. Fixed by requiring bound-matching to resolve to the exact same field/method path as the operand (`resolve_full_path` now keeps the full chain, e.g. `"account.token_position_mut_by_raw_index.native"`, not just the root `"account"`); confirmed the `token_withdraw.rs:153` finding reclassifies from `Bypassed` to `NotFound` as expected.
*   That fix also exposed a second issue in the same pass: deduping "already reported" by root account was suppressing genuinely distinct unguarded fields of the same account (e.g. three independent unguarded operands multiplying together on one line in `perp_force_close_position.rs` were previously collapsing into a single finding). Switched dedup to per-exact-path too, for consistency with the matching fix. Net effect on the 5-protocol sweep: `EPIC-SEC-ARITH` findings 13 → **24** (sweep total 224 → **248**) — more findings, not fewer, because the fix removes both a false "protected" classification and an under-counting from overly-aggressive dedup, not because the rule got noisier.
*   Of the 24, **exactly one still carries a witness (`Bypassed`)** — but it's a different one now, and a real match: mango-v4's `flash_loan.rs:456` (`native + change_amount`). Both the arithmetic operand and a later comparison (`require!(native_after_change < 1 || native_after_change <= native, ...)` at line 458) resolve to the identical path. Correctly `Bypassed`, not `Dominates`: the `require!` runs *after* the addition (validating the result, not gating it) and only inside a conditional, which the CFG dominance computation determines structurally, independent of any text matching. This is the first finding, under any rule, where dominance has changed a verdict on real production code — see `KNOWN_LIMITATIONS.md` for the full writeup and the contrast with the interprocedural signer-dominance work, which never found one. The sealevel-attacks scorecard is unaffected either way (no overflow/arithmetic class exists in that benchmark; re-ran it and every verdict is byte-identical to before this rule).

### Fixed
*   **Run-to-run nondeterminism in `EPIC-SEC-ARITH` and `EPIC-SEC-007`.** Both walked `cfg.nodes.values()` directly while keeping only the first match found for a given dedup key (`EPIC-SEC-ARITH`'s "report once per resolved path"; `EPIC-SEC-007`'s "report once per drained account"). `cfg.nodes` is a `HashMap`, and Rust's default hasher is randomly seeded per process — so "first" varied from run to run on the exact same unmodified source, surfaced on the 5-protocol sweep as mango-v4's finding count varying 54-57 across repeated `audit` invocations (confirmed not a race: the *union* of distinct finding locations across runs was stable at 48; only which one of two sibling-branch sites got attributed the finding changed). Fixed by adding `ControlFlowGraph::nodes_sorted()` (node-id order, not `HashMap` order) and pointing both rules' node walks at it. Regression-tested in `determinism_tests.rs`: a minimal fixture with the same value used in two sibling if/else branches (reproduced the bug directly — 15 process runs split 18/12 between the two candidate lines pre-fix, 30/0 post-fix), plus a sweep of the existing fixture suite run twice each.
*   **248 is now deterministic — it wasn't before.** With the fix, mango-v4 settles at 57 findings on every run, the top of the 54-57 range it floated between pre-fix (25-run sample of the old binary: 3×54, 8×55, 9×56, 5×57). The published 248 figure was already on record in the README before this fix landed, but the old binary only produced 248 when mango-v4 happened to draw 57 — roughly 1 run in 5; every other draw gave 245-247. Said plainly: the number was real, but reaching it depended on luck. It's now reproducible end to end via `bench/corpus.toml` + `scripts/sweep.sh` — confirmed byte-for-byte identical across two full sweep runs and a from-scratch reclone of all 5 repos.
*   **marginfi's own `check!`/`check_eq!` guard macros now produce CFG branch edges.** `guard_macro_condition_node` (`cfg/builder.rs`) recognized `require!`/`assert!`-family names only; a project's own equivalently-shaped macro (marginfi's `check!(cond, err)` / `check_eq!(left, right, err)`, both expanding to the identical `if !cond { return Err(..) }` shape) was invisible to dominance analysis — six `check!`/`check_eq!` calls validating `bank.integration_acc_1`'s write in `lending_pool_backfill_staked_bank_validator_vote_account` never became branch edges at all. Recognized names are now a flat list (`GUARD_MACRO_NAMES`) instead of match arms, so the next project's own macro name is a one-line addition. Measured on the 5-protocol sweep: **no change to reported findings** on any of the 5 repos (same `rule_id`/`file`/`line`/`message` throughout) — the gap this closed wasn't yet feeding any rule's verdict on this corpus, only the account-field-access index measurement (`crates/epic/examples/field_access_index.rs`) that first surfaced it. Not literally byte-identical, though: recognizing `check!` adds new CFG branch nodes in the functions that use it, which shifts the internal `node_id` field of unrelated findings reported later in the same function (marginfi only). Cosmetic — an implementation-detail field moving, not a reported-content change.

*   **`FunctionId` collisions across sibling `impl` blocks in the same file** (found while building typed method resolution, stage 1 of interprocedural writes-through-`&mut self`): `callgraph.rs` keyed a function by `file_path::name` only, so squads-mpl's `state.rs` — `impl Ms { fn init }`, `impl MsTransaction { fn init }`, `impl MsInstruction { fn init }` — silently kept only the last of the three `init` definitions visited, discarding the other two before any resolution step saw them. Harmless for the existing bare-name resolver (`"init"` was already refused as ambiguous — other files define their own `init` too), which is exactly why it went unmeasured until a resolution path that's supposed to tell the three apart by type needed the definitions to still exist. Fixed by folding the enclosing `impl` type into the key (`function_id` now takes `impl_type: Option<&str>`); `audit.rs`'s separately-built caller id now calls the same shared function instead of duplicating the format string. Zero change to shipped findings (confirmed byte-identical, all 5 repos) — instruction handlers are always free functions, never inside an `impl` block, so this collision could never reach anything a rule consumes today.

*   **`let x = if cond { .. } else { .. };` (if-as-value) bodies were entirely invisible to the CFG** — found while reporting stage 2 of interprocedural writes-through-`&mut self` "in isolation," on real source: marinade's `ChangeAuthority::process` writes `self.state.admin_authority = admin;` exclusively inside a branch shaped exactly like this, and it came back as 0 writes found. `convert_expr` had no arm for `syn::Expr::If` at all, so the whole initializer collapsed to `Unresolved`, discarding both branches' statements completely — not just their values. Fixed in `CFGBuilder::try_split_if_value_binding`: splits into the same branch/merge-node shape the top-level `if`-statement form already uses, reusing the exact same primitives (no new CFG machinery, no new `ExpressionKind` variant) — the let-bound name is still declared as `Unresolved` (which branch produced the value still isn't tracked; only visibility into the branches' *bodies* changes). Re-verified `ChangeAuthority::process`: all 5 writes now visible, matching source exactly.
    *   **Measured on the 5-protocol sweep:** squads-mpl/marinade byte-identical. marginfi: same findings reported, but not literally byte-identical — same `node_id` drift as the `check!` fix above (new branch nodes shift internal IDs; no rule/file/line/message change). mango-v4 and orca-whirlpools: same total finding counts (57 and 89), but real content changes, both strictly improvements — `EPIC-SEC-003` (post-CPI staleness) on orca now reports the *earlier*, more precise stale-read site for `token_mint_a`/`token_mint_b`/`token_mint_output` (previously invisible reads inside `if a_to_b { .. } else { .. }` branches pushed the reported line later than the account's actual first post-CPI read), and one `EPIC-SEC-ARITH` witness path on mango-v4 gained the intermediate branch nodes it was always supposed to show. Confirmed by diffing full output, not just totals — every changed line checked against source before trusting it. Determinism re-verified after this change (5× mango-v4, 3× orca-whirlpools, single md5 each).

*   **Multi-hop guard resolution for interprocedural writes (`write_summary.rs`).** Measured false positive on real source: marinade's `Claim::process` writes `self.state.circulating_ticket_balance -= lamports;` unconditionally in its own body, but the actual validation (`self.ticket_account.state_address == self.state.key()`) lives one hop deeper, in `self.check_ticket_account()?`. Added `SelfGuardComputer`, reusing `guard_summary.rs`'s own `MAX_DEPTH`/`in_progress` cycle-detection pattern verbatim, generalized from "which params are proven signer-checked" to "which `self.<root>` names does some dominating condition mention" — a signer check is just one shape of that, not a special case. First implementation had a real bug (compared `is_terminating_branch` in both directions, which is always a tie for a non-looping branch, so it matched nothing); fixed by reading the CFG's own `is_early_return` tag directly instead of re-deriving it.

*   **Corrected a sweep-corpus naming error: "squads-v4" was never Squads V4.** The pinned repo (`Squads-Protocol/squads-mpl`, program name `squads_mpl` per its own `Cargo.toml`) is a different, older Squads program. Renamed to `squads-mpl` throughout this file, the README, and `KNOWN_LIMITATIONS.md`; the 5-protocol sweep total (248) is unaffected — it was always measuring this repo, just under the wrong label. The real Squads V4 (`Squads-Protocol/v4`) is now tracked separately in `bench/corpus.toml` (`role = "supplementary"`): audited and reported, but not folded into the sweep total, since it has no historical baseline to reconcile against. Its result — 0 findings — is **not** a clean pass; see `KNOWN_LIMITATIONS.md` for the `Context<Self>` resolution gap this exposed (confirmed by direct test: patching it locally raises the count from 0 to 3) and the further, separate bug in `EPIC-SEC-005`'s own struct-name heuristic that makes even those 3 look like false positives. Neither gap is fixed in this release.

### Measured, not shipped
*   Two more reclassification fixes **in the measurement tool only** (`field_access_index.rs`, not any rule or CLI output): (1) `has_one` credited to both the declaring account and the account it names as target — resolved the index's one "no write guarded at all" false alarm (`LiquidationRecord.liquidation_receiver`, real guard living on `marginfi_account`'s `has_one = liquidation_record`, not on `liquidation_record` itself); (2) a write's value traced back to its source account's own guard (e.g. `group.fee_state_cache.x = fee_state.x`, where `fee_state` is a seeds-constrained singleton PDA) — resolved `MarginfiGroup.fee_state_cache` down to its one remaining real gap and fully explained `MarginfiAccount.liquidation_record`. Combined with the `check!`/`check_eq!` fix above: the index's asymmetric-field count on the 5-protocol corpus dropped from 10 to 7, all three drops independently verified against source, none of them changing what any shipped rule reports.

## [0.4.0] - 2026-09-29

This release changes finding output for `EPIC-SEC-002` and SARIF output in
general. If anything downstream parses SARIF `results[]` and doesn't expect
an optional `codeFlows` key, or inspects `EPIC-SEC-002` diagnostics and
doesn't expect the new `witness` field, check compatibility before upgrading
an automated pipeline.

### Added
*   **Witness paths for `EPIC-SEC-002` dominance findings.** A finding used to be an unproven assertion — "privileged write lacks signer verification." It now carries the concrete proof: the check that was found (if any) and a control-flow path from function entry to the flagged write that bypasses it. `RuleDiagnostic` gained a `witness: Option<Witness>` field (`None` for every other rule; this release does not extend witnesses beyond SEC-002).
*   Three distinct cases, no longer collapsed into one boolean: **Dominates** (nothing to report), **Bypassed** (a signer check exists somewhere in the function but does not dominate the flagged write — witness attached, showing the check's location and the bypassing path), **NotFound** (no signer check anywhere in the function — reported as `witness.check: None`, no fabricated path).
*   **SARIF `codeFlows`/`threadFlows`** on any finding that carries a witness path — a real structured flow entry, not text appended to the message.
*   `CFGEdge` gained a `line: Option<usize>` field (source line of the branch/early-return statement), the one piece of CFG provenance the witness feature needed that didn't already exist. Populated at every real branch site (`if`, `?`-propagation, `require!`/`assert!`-family desugar) and left `None` on structural merge edges.

### Measured, reported honestly
*   Across the 5-protocol sweep corpus, all 65 `EPIC-SEC-002` findings are `NotFound` cases — zero currently carry a witness. Independently corroborated: zero `require!`/`assert!(...is_signer...)` calls exist anywhere in the corpus. The witness machinery is verified correct against the synthetic `dominance-bypass`/`dominance-safe` fixture pair (purpose-built to exercise the `Bypassed` case) and against SARIF's `codeFlows` schema, but production code hasn't yet produced a first real `Bypassed` finding to point to. Also checked the 35-variant sealevel-attacks benchmark corpus: `EPIC-SEC-002` doesn't fire there at all (a pre-existing, documented gap — the benchmark's signer-authorization fixture never writes anything, only logs), so it offers no witness example either.
*   Sweep total unchanged at 224; benchmark scorecard byte-identical to 0.3.0 — this release is additive to SEC-002's output shape, not a detection change.

### Fixed
*   `crates/epic/src/sarif.rs`'s `semanticVersion` field was hardcoded to `"0.2.0"` and had silently gone stale through the 0.3.0 release. Now derived from `env!("CARGO_PKG_VERSION")` at compile time so this can't recur.
*   Updated the `solana-epic` → `epic-sec` GitHub org rename across `git remote`, the workspace `Cargo.toml` `repository` field, README/CONTRIBUTING/install docs, GitHub Actions `uses:` references, and the SARIF `informationUri`. Deliberately left the `@solana-epic` npm scope and `security@solana-epic.org` contact email untouched — different namespaces a GitHub org rename doesn't move on its own, and the former lives only in dead scripts from the abandoned npm release pipeline.

---

## [0.3.0] - 2026-09-11

This release changes finding output. If you have anything depending on exact
finding counts or severities (CI gates, dashboards, snapshot tests), expect
your numbers to move on upgrade — read "Changed" below before upgrading in
an automated pipeline.

The previously published version (0.2.0) predates `EPIC-SEC-PDA` entirely —
that rule did not exist yet. Everything below that touches `EPIC-SEC-PDA` is
new to anyone upgrading from 0.2.0, not just a fix to prior behavior.

### Added
*   **`EPIC-SEC-PDA`** (PDA Derivation and Bump Canonicality): new since 0.2.0. Detects accounts used as a PDA (via `find_program_address`/`create_program_address`, or in a signer-seeds array for `invoke_signed`/`CpiContext::new_with_signer`) that lack a `seeds = [...], bump` derivation constraint, and separately flags caller-supplied (non-canonical) bump values.
*   CFG desugaring for `require!`/`require_eq!`/`require_neq!`/`require_keys_eq!`/`require_keys_neq!`/`require_gt!`/`require_gte!`/`assert!`/`assert_eq!`/`assert_ne!`: these now produce real conditional branches in the control-flow graph, the same shape a hand-written `if !cond { return Err(..) }` would. Previously only a literal `if` was visible to dominance analysis; a `require!`-guarded check was invisible to `EPIC-SEC-002`'s dominance query regardless of where it appeared relative to the write it was meant to guard.
*   `benchmarks/sealevel/`: a vendored, re-runnable benchmark harness against `coral-xyz/sealevel-attacks` (pinned commit `24555d044802db4022112a94d6d70e74291a4b6d`), with a checked-in, classified results table for all 11 vulnerability classes (`benchmarks/sealevel/RESULTS.md`) — including every known false negative and not-covered class.

### Fixed
*   **`EPIC-SEC-PDA` false positive on canonical stored bumps**: `bump = <account>.bump` and marinade's `_bump_seed` naming convention no longer flag as caller-supplied. Also fixed a location-attribution bug (findings previously reported at `lib.rs:0:0` for macro-declared facts now report the real field span) and a message leak (`<var:1>.property` internal debug tokens no longer appear in finding text).
*   **`EPIC-SEC-PDA` sub-check 1 firing identically on secure and insecure code**: it previously flagged CRITICAL on any account used as a PDA without a macro-level `seeds/bump` declaration, with no awareness of manual validation in the function body. It's now aware of *which* derivation call backs a manual check: `find_program_address` is unconditionally canonical, so a `.key()` comparison against its result is downgraded to a WARNING-level hardening note instead of CRITICAL; `create_program_address` blindly trusts its bump argument and stays CRITICAL, since a comparison against its result provides no real protection.
*   **`EPIC-SEC-005` (Arbitrary CPI Target) fired on almost nothing**, including its own namesake benchmark class. Root-caused to three compounding gaps: (1) dataflow into a raw `invoke(instruction, accounts)` call only ever inspected the accounts-slice argument, never the instruction-building argument where the target program id actually lives (e.g. `spl_token::instruction::transfer(token_program, ...)`); (2) the resolver couldn't match a raw `AccountInfo` field access (`token_program.key`, not `.key()`) back to its account symbol; (3) a local `expr_to_string` helper silently dropped call arguments, hiding validation performed via a helper function call rather than an inline comparison. All three fixed; verified against `sealevel-attacks/5-arbitrary-cpi`.
*   **`ir_expr_to_string` (guards.rs)** did not unwrap `Reference`/`Dereference`/`Try`, so an owner comparison written as `account.owner != &spl_token::ID` (a `Reference` around the RHS) stringified to `"unknown"` and could never match `is_valid_expected_owner`'s whitelist regardless of its contents — a real false positive on the (very common) `&Program::ID` owner-check idiom, independent of any other change in this release.
*   `is_valid_expected_owner`'s whitelist now accepts `::ID`/`::id`-suffixed qualified paths (e.g. `spl_token::ID`), not just the bare literals it previously matched.
*   Dead npm-based CI (`test.yml` ran `npm ci && npm run build && npm test` against a `package.json` whose `packages/*` workspaces didn't exist) replaced with real `cargo build`/`test`/`clippy --all-targets`/`fmt --check` steps. `--all-targets` was added to the clippy step specifically so test-file clippy errors (previously invisible to CI) are caught going forward.

### Changed
*   **Sweep corpus dropped from 6 to 5 real-world protocols.** `metaplex-foundation/mpl-token-metadata` was removed: it's a Shank-based native Solana program, not Anchor (zero `anchor-lang`, zero `#[program]`, zero `#[derive(Accounts)]`), and its results were dominated by a naming collision (see Known Issues) rather than representative signal about EPIC's accuracy on Anchor code. Current corpus: mango-v4, marginfi, marinade, orca-whirlpools, squads-v4.
*   Real-world finding counts will be lower for two independent reasons on top of the corpus change: (a) the SEC-PDA severity discrimination above moves some prior CRITICALs to WARNING rather than removing them outright — check severity distributions, not just totals, before assuming a clean diff; (b) the SEC-005 fix removed two false-CRITICAL findings on metaplex-mpl (now dropped from the corpus anyway) while adding a net +1 elsewhere.

### Investigated and Reverted (documented, not shipped)
*   **SEC-001/SEC-002 "mutation gate" widening.** Both rules only trigger on a privileged *write*; widening the anchor to any privileged *use* (reads, call-argument passes, logged references) was implemented and measured against all 6 protocols in the corpus at the time. It fixed two real false-negative classes (an unchecked signer/owner whose only use is `msg!()`), but produced 100+ new findings dominated by program IDs, PDAs, and accounts explicitly annotated `/// CHECK: safe, arbitrary` by their own authors. Reverted in full — see `benchmarks/sealevel/RESULTS.md` for the measured detail. Two independent bug fixes discovered during that investigation (the `ir_expr_to_string` and `is_valid_expected_owner` fixes above) were kept.
*   **`EPIC-SEC-TOKEN` `has_authority` keyword-list fix.** The rule's authority-constraint check scans for the substrings `"authority"`/`"key"`/`"vault"` in a `constraint = ...` attribute but not `"owner"`, missing a genuine constraint on mango-v4 (`token_force_withdraw.rs:51`). Adding `"owner"` was implemented and measured, then reverted: the check is a bare substring match over the whole attribute text, and Anchor constraints reference their own field by name — orca-whirlpools names several fields `token_owner_account_a`, `reward_owner_account`, etc., so `"owner"` matched the field's own name inside an unrelated mint-only constraint, silently suppressing 18 legitimate findings (5-repo sweep total 224 → 206, entirely from this one repo). Not fixed; a correct fix requires parsing the constraint expression rather than substring matching.

### Known Issues (newly documented this release, see `KNOWN_LIMITATIONS.md`)
*   **`EPIC-SEC-001`/`EPIC-SEC-002` authority-like-symbol scan can match a struct-literal field label instead of the account it's populated from** — e.g. `SomeStruct { authority: ctx.accounts.authority_info.key, .. }` is misread as a reference to a nonexistent account named `authority`, rather than the real, checked account `authority_info`. General to any Anchor program with this shape, not specific to non-Anchor code. Documented with a concrete example; not fixed.
*   **`EPIC-SEC-TOKEN` never analyzes the instruction handler body** — it reads only the `#[account(...)]` attribute text, `has_one` in the same struct, and existing PDA facts, unlike `EPIC-SEC-001`/`EPIC-SEC-002` which at least attempt CFG dominance over a manual check. It also does not distinguish a token account's role: a credit-only account (a deposit source, a mint destination) needs no authority constraint, but the rule demands both uniformly. Sampled 10 findings across 4 protocols: 0 true positives, 6 backed by a real but imperative check, 4 requiring no constraint at all. Its message overstates what it detects — read it as "does not use Anchor's declarative constraint idiom," not "is exploitable."

---

## [0.1.0-beta.2] - 2026-06-25

This release transforms the EPIC CLI from a static analyzer into a premium, interactive, and educational security workflow.

### Added
*   **Intelligent CLI Workflow**: `epic audit` now groups findings intelligently, displays occurrence metrics, and dynamically generates actionable Next Steps based on audit priority.
*   **Rule Knowledge Engine**: Embeds rich historical context, actionable fixes, and conceptual explanations into findings directly inside the terminal.
*   **Diagnostics Mode**: Added `epic doctor` to automatically verify system environment dependencies (Rust, Cargo, Node.js, Configuration, Workspace structure).
*   **Explanation Mode**: Added `epic explain <rule_id>` for on-demand deep-dive rule education containing severity mapping, threat models, safe/unsafe examples, and historical vulnerabilities.
*   **Smart Security Score**: The audit summary now calculates a dynamic `Security Score` spanning confidence bands (`Production Ready`, `Minor Issues`, `Needs Review`, `High Risk`, `Unsafe For Deployment`).

### Changed
*   **Terminal Aesthetics**: Replaced the large ASCII banner with a highly polished typography-driven header. Extensively utilized `bold`, `dim`, `cyan`, and precise alignments for a Cargo/Rust analyzer-like premium feel.
*   **Repository Filtering**: Improved parsing logic to automatically ignore test suites, `.git`, `node_modules`, `vendor`, and `fixtures` by default to ensure only production logic affects security scores. Added overrides (`--include-tests`, `--all`).
*   **Publish Pipeline**: Overhauled `scripts/publish.sh` to enforce real `npm publish`, integrate interactive 2FA prompt support, verify real-time registry deployments, and implement a `--from` resume flag.

### Developer Experience
*   **Execution Metrics**: Added detailed elapsed timing visualizations dividing processing across AST Build, Call Graph extraction, Rule Execution, and Rendering.
*   **Repository Overview**: Generates a fast breakdown of parsed code blocks (Rust Files, Instructions, Accounts, CPIs, PDAs, Programs) prior to rule execution.
*   **Contextual Hints**: Introduced dynamically rolling tips at the end of execution to improve command discovery (e.g., using `--markdown`).
*   **Output Modes**: Expanded `--format` support providing clean JSON output for programmatic ingestion and Markdown rendering for PR comments.

### Fixed
*   **Release Pipeline Simulator Flaw**: Replaced the mock npm publisher (`mock-npm.sh`) with strict production npm registry calls.
*   **Finding Noise**: Resolved issues where dummy test cases would artificially deflate the overall security score of the project.

---

## [0.1.0-beta.1] - 2026-06-18

This is the initial public beta release of the Engineering Platform for Intelligent Contracts (EPIC), providing deterministic state layout verification and ABI compatibility audits for Solana program upgrades.

### Added
*   **Rust AST Parsing Engine (`parser-v2`)**: Compiles and parses Anchor/Rust program structures, state accounts, enums, and type aliases without compile-time cargo steps.
*   **Workspace Packages**:
    *   `@epic/cli`: Command-line executable (`epic`) featuring a multi-layered native binary loader.
    *   `@epic/parser`: Configuration parser for `epic.toml` integrating Zod-schema constraints, wildcard block lists, and security gates.
    *   `@epic/diff-engine`: Comparison engine matching account layouts, analyzing offset drift, type width reductions, and realloc constraints.
    *   `@epic/github-action`: CI pull-request reporter displaying status banners, summary findings tables, and active configuration overrides.
*   **Native Binary Loader**: Automatically detects target platforms and architectures (`darwin-arm64`, `darwin-x64`, `linux-x64`, `win32-x64`) and resolves the host wrapper.
*   **Configuration Mutes (`epic.toml`)**: Custom mutes and override rules to silence specific layout drift warnings, gated by strict security validation rules (blocking wildcard overrides, note lengths, and critical layout overrides).
*   **Validation Suite**: 42 unit and integration tests executing configuration loads, layout drift compares, action HTML/markdown report formatting, and loader checks.
*   **Packaging and Install Runners**:
    *   `package-local.mjs` for workspace packing.
    *   `test-local-install.mjs` to verify isolated npm tarball installation.

### Fixed
*   **TS Tarball Packing**: Added explicit `"files": ["dist"]` filters to TypeScript packages to prevent compiled folders from being ignored by gitignore constraints during packaging.
*   **Inline TOML Parsing**: Resolved AST parsing bugs on inline configurations inside the parser.
