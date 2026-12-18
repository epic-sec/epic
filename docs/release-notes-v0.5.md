# EPIC v0.5: Soroban

## v0.5.1

- **On crates.io.** `cargo install epic --locked` installs this release,
  Solana and Soroban in one binary. The core library is published as
  `epic-ir` (the name `epic-core` belongs to an unrelated project), next to
  `epic-solana` and `epic-soroban`.
- **`epic audit` exit codes.** It now exits like `soroban-audit`: 1 when a
  finding reaches `--fail-on` (default `high`), 2 for an incomplete run
  (a file failed to parse, or no instruction handlers found), 3 for a tool
  error such as a missing path. It used to exit 0 in every case. Use
  `--fail-on never` to keep the old behaviour for findings.
- **Soroban witnesses name the check that was found** but does not guard
  the write; `explain` knows `EPIC-SOROBAN-001` and `-002`.
- The GitHub Action installs from crates.io, takes `command: soroban-audit`
  and `fail-on`, and still uploads SARIF when the audit fails.

The sweep stays at 248 with a byte-identical digest. See `CHANGELOG.md`.

## v0.5.0

v0.5 is the Soroban release. `epic soroban-audit` now ships two rules,
measured against pinned public corpora with reproducible digests:

- **EPIC-SOROBAN-001** (Critical): a state write or token transfer
  reachable without `require_auth`. On `stellar/soroban-examples` it goes
  from 34 false positives to **0**, keeping all **11** true positives.
- **EPIC-SOROBAN-002** (Medium, new): an admin slot (admin, owner,
  governance, authority) replaced by an
  address that never authorized, such as `set_admin` signing with the
  outgoing admin but never `new_admin`. It finds **2** true positives on
  `soroban-examples`. On CoinFabrik scout-audit's `missing-new-admin-auth`
  cases it turns "no signal" into **6/6 vulnerable flagged, 0/4
  remediated**.

## Results

Pinned corpora: `stellar/soroban-examples@03d42aa`, `CoinFabrik/scout-audit@7d92dc8`.

| | v0 | v0.5 |
|---|---|---|
| 001 false positives | 34 | **0** |
| 001 true positives | 11 | **11** |
| 002 true positives / false positives | — | **2 / 0** |
| Deploy-time INFO (`__constructor`) | — | 28 |
| INCONCLUSIVE | 0 | 0 (1 on scout, by design) |
| scout `missing-new-admin-auth` | no signal | **6/6 vs 0/4** |
| Solana sweep (regression guard) | 248 | **248**, byte-identical |

**About the baseline.** The statement of work cited 17 false positives.
The honest v0 figure is 34: the original tally miscounted constructor
findings (17 → 21), and v0 also merged distinct writes in one block onto
a single line (21 → 34 once each write reports its own line). The full
accounting, with every one of the 34 traced by location, is in
[`docs/soroban-eval.md`](soroban-eval.md).

## What's new

### EPIC-SOROBAN-002: authorization on the wrong address
Flags an admin slot (`DataKey::Admin`, `const OWNER`, `DataKey::Gov`,
`Symbol::new(&env, "admin")`, ..) replaced by a caller-supplied `Address`
that never authorized, when only a different address did. It follows
`let` aliases and one-hop helpers (free fns and `Self::f`), and respects
paths: `if confirm { new_admin.require_auth() }` is not enough. A
third-party role grant, the admin installing a minter, is not reported.
When the authorization sits somewhere the analysis cannot place (a
closure, a loop body, an unfollowable call) or the slot's key cannot be
read, the finding is INCONCLUSIVE rather than a guess.
[Rule doc](rules/EPIC-SOROBAN-002.md).

002 is Medium, below the default `--fail-on high`. To block CI on it:

```bash
epic soroban-audit ./contract --fail-on medium
```

### EPIC-SOROBAN-001, hardened
- `__constructor` writes are reported as deploy-time INFO. The host runs
  `__constructor` once at deployment and it can't be called afterward
  (verified against soroban-sdk 29). INFO never fails a run.
- Proof-based authorization is recognized. A Merkle-proof claim counts as
  a guard when the proof both **gates** the write (its mismatch branch
  aborts) and **binds** it (funds move only to the address the proof
  attests).
- Test-only code is skipped: `#[cfg(test)]` items and files, and
  `cfg(all(test, ..))`. `cfg(any(test, feature = "x"))` is analysed,
  because it ships whenever `x` is on. The exception is
  `feature = "testutils"`, which can't build for wasm.
- Each write reports its own line, and duplicates are removed.
- [Rule doc](rules/EPIC-SOROBAN-001.md).

### Never a silent clean
A crate that fails to parse, or where no entrypoints are found, is an
**incomplete** run, not a clean one:
- the exit code is `2`;
- the JSON `status` is `partial`;
- SARIF sets `executionSuccessful: false`;
- the human output says INCOMPLETE instead of "No vulnerabilities found".

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2`
incomplete, `3` tool error.

### Output
- SARIF now lists `EPIC-SOROBAN-001` and `-002` in its rule catalog, so
  GitHub code scanning can name them. Asserted findings carry a witness
  path as a `codeFlow`.
- JSON is an envelope with `schema_version`, `status`, `entrypoints`,
  `parse_failures` and `findings`.

### Build
- The release profile (LTO, `strip`, `panic = "abort"`) now actually
  applies. It was in a crate manifest, where cargo ignores it. Binaries
  are about half the size, with byte-identical analysis output.

## Fixed
Nine bugs were found by reviewing the Soroban work itself, seven of them
missed vulnerabilities, the kind a precision eval cannot show:
- four ways a proof check could wrongly authorize a write: a check that
  aborts on a *match*, attestation taken from any hashed value, enum
  names counted as data, and a recipient shadowed after the check;
- an auth helper right of `||`, in a closure or in a nested `if` counted
  as authorization;
- `cfg(any(test, feature = "x"))` code skipped as test-only;
- a `src/target/` module skipped as a build directory;
- an in-memory `.set()` on a value read from storage reported as a write.

Every fix has a regression fixture that failed first.

## Known limitations
- 001 does not follow `Self::f` helpers (002 does).
- A `#[cfg(test)] pub fn` inside a production `#[contractimpl]` block is
  still treated as an entrypoint.
- A storage handle bound with a type annotation
  (`let s: Persistent = env.storage().persistent();`) is not tracked.
- 002 recognizes the admin slot by key-name tokens (`admin`, `owner`,
  `gov`, `governor`, `governance`, `authority`, with no sub-role such as
  `Mint` in front), so a role slot named otherwise (`Manager`,
  `Administrator`) is missed.
- Loops and closures are opaque to the control-flow graph.

## Install

Binaries for Linux x86_64, macOS arm64 and x86_64, and Windows x86_64 are
attached with `SHA256SUMS`. From source:

```bash
cargo install epic --locked
```

## Reproduce the numbers

```bash
cargo test --workspace     # 173 passed, 1 ignored
scripts/sweep.sh           # Solana: Total 248
scripts/soroban-eval.sh    # clones and pins both Soroban corpora
scripts/eval-digests.sh    # compare against docs/soroban-eval.md
```
