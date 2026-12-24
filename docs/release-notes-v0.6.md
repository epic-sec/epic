# EPIC v0.6: Soroban precision and recall

## v0.6.3

A noise and hardening release. No new rules.

* **Auditing a workspace root no longer reports test code.**
  `epic soroban-audit .` at the top of a workspace used to read every
  `.rs` file, including each member's `tests/` directory and
  test-harness crates, and report them as Critical. A workspace is now
  audited member by member, with the same result as auditing each
  contract crate in turn. On one field repository a root run went from
  138 Critical findings to none.
* **Hostile or very large input is handled.** Files that are not
  regular files, files over 64 MiB, and expressions longer than 4,096
  tokens are refused and listed as skipped instead of hanging or
  crashing the run. Very large functions that took minutes or ran out
  of memory now finish in about a second, with unchanged results.
* The CLI reference is rewritten for the current commands, and a
  coverage-guided fuzzing harness is included.

No finding changed on the pinned corpora. See `CHANGELOG.md` for the
full list.

## v0.6.2

`cargo install epic --locked` installs this release.

- **Soroban: a test-only crate is no longer audited as contract code.**
  When a file starts with `#![cfg(test)]`, the modules it declares are
  skipped with it.
- **Soroban: more token calls are sinks for EPIC-SOROBAN-001.**
  `transfer_from`, `burn`, `burn_from` and `approve` are reported when they
  spend the contract's own authority, and `mint` always.

The Solana side is unchanged.

## v0.6.1

- **Soroban: more writes are seen.** A storage write or transfer nested in
  a `let` initializer, `let .. else`, closure, condition or bare block is
  now analysed, `break`/`continue` leave the loop, and `storage.update(..)`
  counts as a write.
- **Hostile and unreadable input no longer ends a run.** Very deeply nested
  files, non-UTF-8 files and a panic in one function are listed and the run
  is reported as partial (exit 2). A missing path exits 3 everywhere.
- **`epic audit` skips `target/`, `node_modules/` and `.git/`**, and
  findings come out in the same order on every machine.
- **Gold CLI output**, no simulated progress steps, and a clean run ends in
  NO FINDINGS instead of SECURE. Scripts that match the old text need
  updating; JSON and SARIF formats are unchanged.
- `epic explain` covers all 14 rules.

The Solana sweep stays at 248 findings and the Soroban field corpus is
unchanged. No new precision figure is claimed.

## v0.6.0

- **More of each contract is analysed.** Functions in
  `#[contractimpl] impl Trait for Contract` blocks are entrypoints now
  (Soroban exports them; about 960 were skipped on the field corpus),
  discovery follows the module tree from `lib.rs`, and loop bodies are
  compiled, so a write inside `for`/`while`/`loop` is seen.
- **More guards are recognised:** `Self::f()` helpers, `#[only_owner]`
  style macros, signature-verify calls, guards one call deeper, Merkle-proof
  checks that gate and bind a transfer, and `return a.require_auth();`.
- **Never-deployed code is `INFO`:** non-default-feature entrypoints,
  native-only code (`cfg(not(target_family = "wasm"))`), and mock,
  test-utils, bench, example, fuzz and spike crates.
- **EPIC-SOROBAN-002 recognises a two-step admin handover** (nominate, then
  the nominee accepts with its own signature) and skips token transfers and
  mints.
- **A storage wrapper from another crate is unknown, not "no writes":** an
  unguarded `soroban_kit::storage::set(&env, ..)` is reported
  `INCONCLUSIVE`.
- Parse errors name the unclosed delimiter, and an incomplete run never
  says SECURE.

## Results

- **Field corpus (14 public repos, the ones EPIC was tuned on):** 357
  non-INFO findings at v0.5.1 (29 true) -> 42 at v0.6.0 (38 true, 4 false),
  each classified by hand in
  `bench/results/soroban/field/classification-0.6.tsv`. Five are withheld
  pending disclosure.
- **Holdout:** 78.6% on 18 unseen repos, measured on the pre-0.6 build.
  The 0.6.0 fixes were designed from those findings, so this is not a
  0.6.0 precision figure, and none is claimed until a fresh holdout is
  classified.
- **Gates:** the Solana sweep (248), soroban-002 and scout recall are
  unchanged. soroban-001 changes only by three INFO constructor writes in
  loops; Critical and Medium counts are unchanged. See
  `docs/soroban-eval.md`.

See `CHANGELOG.md` for the full list.
