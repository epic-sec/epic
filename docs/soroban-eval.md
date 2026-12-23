# Soroban evaluation: v0 vs v0.5

**v0 → v0.5 on the pinned corpus: false positives 34 → 0, true positives
11 → 11 (EPIC-SOROBAN-001), plus 2 new true positives from
EPIC-SOROBAN-002. scout-audit `missing-new-admin-auth` goes from NO
SIGNAL to SIGNAL (6/6 vulnerable, 0/4 remediated).** The SOW's "17 FP /
9 TP" was a miscount. The corrected v0 baseline is 34 FP / 11 TP; see
the Correction note.

This top section is the Deliverable 3 report. Everything below "Measurement
log" is the phase-by-phase record it summarizes, kept as the audit trail.

## Deliverable 3: evaluation report

### What was compared

| | v0 | v0.5 |
|---|---|---|
| EPIC commit | `59d35e1` | `soroban-v0`, release `0.5.0` |
| `soroban-examples` | `03d42aa6b973dcf3a453a99d0c6a6e8d25a196e2` | same |
| `scout-audit` | `7d92dc8e58417d2231d1cfb69ddf485029c9cfa8` | same |
| Rules | EPIC-SOROBAN-001 | EPIC-SOROBAN-001, EPIC-SOROBAN-002 |

Both versions were built from source in this session and run over the
**same** 41 contract crates (`bench/results/soroban/raw/soroban-examples.crates.txt`)
and the same 22 scout cases. The v0 numbers below are re-measured, not
copied forward. A third build, `0e1b6ca` (v0 plus only the line-number
fix), separates the counting correction from the analysis work.

### Correction note

The SOW states **17 FP / 9 TP**. That figure was wrong twice over:

1. **17 → 21.** The Round 2 write-up tallied `__constructor` findings as
   14 while its own itemized list names 19. With the same 30 unique
   findings and the same 9 TP, the honest FP count at v0 was **21**. This
   was an arithmetic slip in the report, not an analyzer change.
2. **21 → 34, and 9 → 11.** v0 reported every sink in a CFG node at the
   node's *first* line, and its dedupe on `(file, line, message)` then
   merged distinct sinks into one. `ttl/setup` writes three storage tiers
   on three lines and counted once, and `privacy-pools` had seven
   constructor writes counted once. With per-sink lines (`0e1b6ca`) the
   same analysis reports **45 distinct sinks: 34 FP, 11 TP.**

34 FP / 11 TP is therefore the baseline v0.5 is measured against. All 34
are cleared and all 11 kept.

### Precision: `stellar/soroban-examples` @ `03d42aa`

| | v0 `59d35e1` | v0 + line fix `0e1b6ca` | v0.5 |
|---|---|---|---|
| Raw findings | 45 | 45 | 41 |
| Unique `(file, line, message)` | 30 | 45 | 41 |
| **001: true positives** (Critical) | 11 sinks, shown as 9 | **11** | **11** |
| **001: false positives** | 34 sinks, shown as 21 | **34** | **0** |
| 001: deploy-time INFO | — | — | 28 |
| **002: true positives** (Medium) | — | — | **2** |
| 002: false positives | — | — | **0** |
| INCONCLUSIVE (either rule) | 0 | 0 | 0 |
| Parse failures / partial runs | 0 | 0 | 0 |

Per rule at v0.5:

| Rule | Critical | Medium | Info | INCONCLUSIVE | TP | FP |
|---|---|---|---|---|---|---|
| EPIC-SOROBAN-001 | 11 | — | 28 | 0 | 11 | 0 |
| EPIC-SOROBAN-002 | — | 2 | — | 0 | 2 | 0 |

**Where the 34 went.** This was checked by location, not by count: every
one of the 34 v0 FP locations is either reported at v0.5 as deploy-time
INFO or no longer reported.

| Disposition | Count | Locations |
|---|---|---|
| `__constructor` write, now INFO | 28 | 28 sinks in 13 constructors, one per crate |
| Merkle-proof claim, now authorized | 2 | `merkle_distribution/src/lib.rs:124`, `:131` |
| `#![cfg(test)]` mock contract, now skipped | 4 | `privacy-pools/contract/src/test.rs:22`, `:25`, `:28`, `:29` |

**The 11 001 TPs**, unchanged from v0, are public fns writing shared
storage with no auth: `custom_types:21`, `errors:32`, `events:22`,
`increment:14`, `increment_with_fuzz:14`, `increment_with_pause:39`,
`other_custom_types:115`, `pause:16`, `ttl:19`, `:20`, `:21`. These are
teaching demos, so the findings are correct but have little real
exploitability.

**The 2 002 TPs**, both `set_admin` replacing the admin slot while only
the outgoing admin authorizes:

| Location | Why |
|---|---|
| `mint-lock/src/lib.rs:59` | `Self::admin(env).require_auth()`, then `set(&StorageKey::Admin, &new_admin)`. `new_admin` never signs. |
| `token/src/contract.rs:73` | `admin.require_auth()`, then `write_administrator(&e, &new_admin)`, which writes `DataKey::Admin` through a one-hop helper. |

### Recall: `CoinFabrik/scout-audit` @ `7d92dc8`

| Detector | Cases | v0 | v0.5 |
|---|---|---|---|
| `set-contract-storage` | 4 vuln / 4 rem | DISCRIMINATED (4/4 fire, 4/4 clean) | DISCRIMINATED (unchanged) |
| `unprotected-mapping-operation` | 2 vuln / 2 rem | DISCRIMINATED (2/2 fire, 2/2 clean) | DISCRIMINATED (unchanged) |
| `missing-new-admin-auth` | 6 vuln / 4 rem | **NO SIGNAL**: `initialize` in all 10 | **SIGNAL**: 002 Asserted in 6/6 vulnerable, 0/4 remediated |

At v0.5 the remediated `missing-new-admin-auth` cases still show 001 on
`initialize`, which really is unguarded; the line is unchanged from v0.
`remediated-3`, which authorizes `new_admin` inside an
immediately-invoked closure, gets an INCONCLUSIVE 002. The CFG does not
model closure bodies, so the rule declines to judge. This is the only
INCONCLUSIVE in either corpus.

### INFO and INCONCLUSIVE

| | soroban-examples | scout-audit |
|---|---|---|
| Deploy-time INFO (001 `__constructor`) | 28 | 0 |
| INCONCLUSIVE, 001 | 0 | 0 |
| INCONCLUSIVE, 002 | 0 | 1 (`missing-new-admin-auth/remediated-3`) |

INFO findings never count toward `--fail-on`. INCONCLUSIVE findings
carry their reason in the message and no witness. The INCONCLUSIVE paths
are mainly exercised by fixtures: 3 for 001 (second-hop helper,
unfollowable proof binding, shadowed recipient) and 2 for 002
(closure-held auth, unreadable key).

### Beyond the SOW

Found and fixed along the way, none of them scoped in the SOW:

| Item | What | Where recorded |
|---|---|---|
| Review #1 | helper calls in `let`/`return` position were invisible (FP one way, missed sink the other) | `47f738b`, "Soroban v0 review findings" |
| Review #5 | a crate that failed to parse read as clean. Now exit 2, `status: partial`, SARIF `executionSuccessful: false` | `9b4dfd8` |
| Bug #4 | a storage *read* bound to a local made its in-memory `.set` a reported write | `b1f0f92` |
| D1 code review, 9 bugs | 4 proof-binding holes, conditional helper calls as auth, `cfg(any(test, ..))` skipped, `src/target/` pruned, clean banner on a partial run, eval scoring a partial run CLEAN | `08cccd7` to `3c4f581`, "Deliverable 1 code review" |
| SARIF catalog | `EPIC-SOROBAN-001` was missing from `tool.driver.rules` | `0c92a13` |

Every row has a fixture or test that failed before its fix. Seven of the
nine review bugs were false negatives, the direction a precision-only
eval cannot see.

### Reproducing v0.5

Requirements: Rust (measured with `rustc 1.96.1`), `jq` (1.7.1), `git`,
network access for the first clone. Measured on Darwin arm64.

```bash
git clone git@github.com:epic-sec/epic.git && cd epic
git checkout v0.5.0               # the digests below are the v0.5.0 tag's
cargo test --workspace            # 173 passed, 1 ignored
scripts/sweep.sh                  # Solana regression guard: Total 248
scripts/soroban-eval.sh           # clones + pins both Soroban corpora
scripts/eval-digests.sh
```

Expected digests. Absolute paths are stripped, so they hold on any
checkout location:

```
solana-sweep      9b8b7700ae211bb967f2fcf8ce4a1f9841c9d8c775176cc376673bfff8e1a694
soroban-001       baf189b209e3bdf060db8f72eacc253a43548db80d043dddb665ba8c8a464f77
soroban-002       d363f49c44be5481229c93aba576efede7bc4715f163cde1e054a6ceb8f5ecd5
scout-recall      c5fd659a63d31ca6efd1e136e5ddb8c6daa915a47106e0ce78c76976f1a3fbe1
```

**After v0.5.0, on `soroban-v0` (for v0.5.1):** `soroban-002` becomes
`083fbaddbbd45a4e5e9ed112e3b56f0ffae490e80ef0d31c0370f1ad32f43bd6`. The
only change is that each finding's `witness.check` now names the
`require_auth` that was found but does not guard the write: here, the
one on the outgoing admin. Same 2 findings at the same lines with the
same messages. The other three digests are unchanged, because none of
the 11 001 TPs has a `require_auth` anywhere in its function.

**Locale (for v0.6.0):** `soroban-001` becomes
`66e02435377b7ad7c223aa66ce97e75bdb83b1ace36c90636e3375283770b9c7`. The
scripts now `export LC_ALL=C`. The value above was produced under
`en_US.UTF-8`, which sorts `increment_with_fuzz/` before `increment/`, so
the crate list -- and with it the order of the findings -- depended on the
machine's locale. Same findings, as a set; only their order changed. The
other three digests do not depend on that order.

**Loop bodies (for v0.6.0):** `soroban-001` then becomes
`de9e50989257437f8f6d58388e721f4d6b17e27263ffd0da37bda3eb4d314c69`.
Loop bodies are now compiled, so three `__constructor` writes inside
`for` loops (the `account` example and two others) appear as INFO: 41 ->
44 raw findings, 28 -> 31 INFO. Critical (11) and Medium (2) are
unchanged, and so are the other three digests.

**v0.6.1:** three digests change, and the current
values are

```
solana-sweep      a5d66531ba60d168dbf7c4cc81767954b6cab0e5517f0503cbcc7954bcfcbaa0
soroban-001       7fa1ffa09422bdf1e4f9790ef0323ef5f305d05c1fed6f956a8c6e1b923e2868
soroban-002       083fbaddbbd45a4e5e9ed112e3b56f0ffae490e80ef0d31c0370f1ad32f43bd6
scout-recall      e037797b3a9bb242acafc18870eca214907da1e1c7d4aa96263655733b6da28a
```

- `solana-sweep`: findings are now sorted by file, line, column and rule
  before they are printed. They used to come out in the order the
  operating system listed the directory, which differs between APFS and
  ext4, so the v0.5.0 value above could only be reproduced on the machine
  that produced it. The same 248 findings, as a set, on every protocol.
- `soroban-001`: the same 44 findings at the same lines with the same
  messages, severities and confidence. Only `node_id` and the witness
  steps differ, because control flow nested inside a statement (a `let`
  initializer, a closure, a `let .. else`) now gets CFG nodes of its own.
- `scout-recall`: `missing-new-admin-auth/remediated-3` authorizes the
  new admin inside a closure that is called on the spot. That was an
  INCONCLUSIVE 002 finding and is now clean, so 002 is silent on all four
  remediated cases instead of three.

`soroban-001` (before the locale note above) is identical to its value at the end of Deliverable 1: the
D1 review fixes, 002 and the grant exclusion changed no 001 output on the
corpus. Each script rewrites `bench/results/`; `git diff bench/results`
showing only wall-time and RSS lines means the run reproduced.

To re-measure v0 itself, check out `59d35e1` (its CLI package is named
`epic`, and its JSON is a bare array rather than the v0.5 envelope), then
run `epic soroban-audit <crate> --format json` over each line of
`soroban-examples.crates.txt`. Expect 45 raw findings and 30 unique, all
Critical and Asserted.

---

# Measurement log (Phases 0–2)

## Correction

The SOW and the Round 2 report state **17** false positives. The correct
figure is **21**. The cause is a tally error in the v0 report, not a
change in the analyzer: it counted `__constructor` findings as **14**
when its own itemized list names **19**.

Same 30 unique findings, same 9 true positives, same analyzer output
(reproduces bit-for-bit). Only the FP subtotal was wrong.

The agreed exit criterion for Deliverable 1 is therefore:
**0 of the 21 FPs remain, all 9 TPs remain.**

## What was measured against what

| | |
|---|---|
| EPIC commit | `59d35e1` (branch `soroban-v0`) |
| EPIC binary | `epic 0.4.0`, release profile, **clean rebuild** |
| Eval corpus | `stellar/soroban-examples` @ `03d42aa6b973dcf3a453a99d0c6a6e8d25a196e2` |
| Solana corpus | `bench/corpus.toml` pins (unchanged) |
| Date measured | 2026-12-13 |

The release binary was `cargo clean`ed and rebuilt before measuring: the
previously built artifact's mtime was ~1 minute *older* than the last
code commit (`8264ab1`), which is too tight a margin to trust for a
number every later phase is compared against.

### Why that corpus pin

The Round 2 run cloned `soroban-examples` to `/tmp` and deleted it
without recording a commit, so the pin was not stated anywhere. It is
recoverable with certainty regardless: `03d42aa` is the **single**
commit covering 2026-10-05 through 2026-12-08, so it is necessarily
what any run in mid-November saw. `soroban-examples` HEAD has since
moved on (`53536cf`, 2026-12-08) and has gained crates, so a fresh
clone at HEAD does **not** reproduce these numbers. Pin, don't track
HEAD.

## Phase 0 baseline

### Test suite

```
cargo test --workspace
```

**121 passed, 0 failed, 1 ignored.** The ignored test is
`validation_harness::test_historical_upgrades_harness`, which needs
local clones under `~/epic-test-repos/*` that are neither vendored nor
available in CI.

### Solana sweep (regression guard — must not move)

```
scripts/sweep.sh
```

**Total: 248** ✓

| Protocol | Findings |
|---|---|
| marginfi | 70 |
| mango-v4 | 57 |
| orca-whirlpools | 89 |
| squads-mpl | 14 |
| marinade | 18 |
| **Total (5-protocol sweep)** | **248** |
| squads-v4 (supplementary, not summed) | 1 |

Per rule: EPIC-SEC-002 65, EPIC-SEC-003 41, EPIC-SEC-004 2,
EPIC-SEC-ARITH 24, EPIC-SEC-PDA 16, EPIC-SEC-TOKEN 100.
Per severity: Critical 139, High 56, Medium 46, Warning 7.

Re-running the sweep rewrites only the wall-time / peak-RSS rows in
`bench/results/`; every finding count is byte-identical. That churn is
noise and was reverted, not committed.

### Soroban eval (`soroban-examples`)

41 contract crates, where a contract crate is a directory whose
`Cargo.toml` depends on `soroban-sdk` **and** whose own `src/` contains
a `#[contractimpl]`.

| Metric | Value |
|---|---|
| Contract crates audited | 41 |
| Crates with ≥1 finding | 18 |
| Crates clean | 23 |
| `.rs` parse failures | 0 |
| **Raw findings** | **45** |
| **Unique findings** (`file:line:message`) | **30** |
| Confidence | all 30 `Asserted` (no `INCONCLUSIVE` on this corpus) |

Canonical digest (sorted, path-relativized, for byte-identity checks in
later phases):

```
sha256  0bfbdc19a4c531b38bd6e09a29c2dd6ccf9a24a3c9a7ec3cd99abc2b592f0fbc
```

#### The 30 unique findings, by enclosing function

| Enclosing fn | Count | Class |
|---|---|---|
| `__constructor` | 19 | FP — deploy-time only |
| `increment` | 6 | TP |
| `claim` | 2 | FP — Merkle-proof auth |
| `setup` | 1 | TP |
| `set` | 1 | TP |
| `inc` | 1 | TP |

#### Classification

| Class | Count | Verdict | Cause |
|---|---|---|---|
| `__constructor` writes/transfers | 19 | **FP** | Host invokes it once, atomically with deploy; never callable afterward. Leak #15. |
| Merkle-proof claim (`merkle_distribution:119`, write + transfer) | 2 | **FP** | Proof-based auth not modeled. Leak #12. |
| Permissionless counter/flag writes | 9 | **TP** | Genuinely public fn, writes shared storage, zero auth. |

**9 TP / 21 FP out of 30 unique.**

The 9 TPs, each a public fn writing shared storage with no auth of any
kind: `custom_types:21`, `errors:32`, `events:22`, `increment:14`,
`increment_with_fuzz:14`, `increment_with_pause:39`,
`other_custom_types:115`, `pause:16`, `ttl:19`.

Severity judgment, stated separately from the classification: these are
`soroban-examples`' own minimal teaching demos for the storage/TTL/error
APIs. None claims to be a secured reference implementation, and the
state written (a visitor counter, a pause bool, a TTL demo key) has no
value to an attacker. Correct findings; near-zero real exploitability
*for these specific examples as shipped*.

One finding is double-caused and counted once, inside the 19:
`privacy-pools/contract/src/test.rs:22` is a `__constructor` **and**
sits in a file-level `#![cfg(test)]` mock token contract (leak #11).
Verified in source: the file's first line is `#![cfg(test)]`.

#### Duplicate findings (leak #13)

45 raw → 30 unique. Seven locations emit the identical diagnostic more
than once:

| Count | Location |
|---|---|
| 7× | `privacy-pools/contract/src/lib.rs:70` |
| 4× | `privacy-pools/contract/src/test.rs:22` |
| 3× | `bls_signature/src/lib.rs:50` |
| 3× | `merkle_distribution/src/lib.rs:60` |
| 3× | `ttl/src/lib.rs:19` |
| 2× | `merkle_distribution/src/lib.rs:119` |
| 2× | `upgradeable_contract/new_contract/src/lib.rs:22` |

## Reconciliation with the Round 2 report

`.claude/soroban-v0-report.md` states **9 TP / 17 FP out of 30 unique**.
The 30 unique and the 9 TP reproduce exactly. The FP count does not, and
the report is internally inconsistent on it:

- Its summary table claims `__constructor` = **14**, but its own
  itemized list in the same section names **19** instances (`account`,
  `bls_signature`, `deployer/contract`, `deployer/deployer`,
  `increment_with_pause`, `liquidity_pool` ×5, `merkle_distribution`
  ×2, `mint-lock`, `privacy-pools`, `simple_account`, `token`,
  `upgradeable_contract/new_contract` ×2,
  `upgradeable_contract/old_contract`).
- Its table sums to 14 + 1 + 9 + 2 = **26**, not the 30 unique it
  reports in the same section.

Re-measured, the enclosing-function bucketing gives `__constructor` =
19 directly, and 19 + 9 + 2 = 30 closes exactly. The Round 2 "17 FP" is
an arithmetic slip in the write-up, **not** a behaviour change in the
analyzer — the analyzer's output is unchanged and reproduces
bit-for-bit.

**Consequence for Deliverable 1's exit criterion:** the target is
eliminating **21** false positives, not 17. The work needed is
unchanged, because the extra 4 all fall inside the `__constructor`
class that Deliverable 1(a) addresses anyway:

| Deliverable 1 item | FPs it should clear |
|---|---|
| (a) `__constructor` as deploy-time | 19 |
| (b) skip test-only files | (subsumed: the 1 `#![cfg(test)]` case is one of the 19) |
| (c) proof-based auth | 2 |
| (d) dedupe | 0 FPs, but 45 raw → 30 |
| | **21 of 21** |

## Phase 0 exit state

| Check | Expected | Measured | |
|---|---|---|---|
| `cargo test --workspace` | pass | 121 passed / 0 failed / 1 ignored | ✓ |
| Solana sweep total | 248 | 248 | ✓ |
| Soroban unique findings | 30 | 30 | ✓ |
| Soroban TPs | 9 | 9 | ✓ |
| Soroban FPs | 17 | **21** | ✗ see Reconciliation |
| Soroban raw (dupes present) | >30 | 45 | ✓ |

## Deferred / TODO

Real issues found while establishing this baseline, deliberately **not**
folded into the Phase 1 refactor (which must be behaviour-neutral) or into
Deliverable 1's FP work. Recorded here so they don't get lost.

### 1. SARIF output omits `EPIC-SOROBAN-001` from its rule catalog

`sarif.rs`'s `generate_sarif` emits a hardcoded `rules` array of 7
`EPIC-SEC-*` entries. `EPIC-SOROBAN-001` is not among them, but
`epic soroban-audit --format sarif` calls the same function
(`main.rs:398`) — so a Soroban SARIF report advertises a Solana-only rule
catalog and describes none of the results it actually contains.

Consumers that resolve `result.ruleId` against `tool.driver.rules`
(GitHub code scanning does) will not find the rule. The `rules` array is
also stale with respect to the Anchor side: it lists 7 entries while
`register_standard_rules` registers 10.

Belongs with Deliverable 1's output work, not the refactor.

**Resolved for Soroban in Deliverable 2:** `EPIC-SOROBAN-001` and
`EPIC-SOROBAN-002` are now in the catalog, with a test
(`catalog_lists_the_soroban_rules`). The Anchor-side staleness (7 listed vs
10 registered) is still open.

### 2. `[profile.release]` has never been applied

The block lives in `crates/epic-cli/Cargo.toml` (`crates/epic/Cargo.toml`
before the crate split), and cargo ignores profiles
declared on a non-root workspace package — it prints
`warning: profiles for the non root package will be ignored` on every
build, which is easy to scroll past.

So `lto = true`, `codegen-units = 1`, `opt-level = 3`,
`panic = "abort"` and `strip = true` have been inert for the project's
entire history — **including for the 248 baseline and every timing/peak-RSS
number in `bench/results/`**. Those figures describe a non-LTO,
non-stripped binary.

Moving the block to the workspace root turns LTO and `panic = "abort"` on
for the first time and produces a materially different binary, so it needs
its own commit with the sweep re-run as the check — not a quiet ride-along
in a file-move commit.

**Resolved for v0.5.** The block now lives in the workspace-root
`Cargo.toml`. The release binary went from 6.4 MB to 3.0 MB (macOS
arm64). All four `scripts/eval-digests.sh` digests are identical before
and after, so the sweep is still 248 and the Soroban output is unchanged.
Timings moved within noise and were re-recorded for the LTO binary. No
code uses `catch_unwind`, so `panic = "abort"` changes no behaviour.
(From v0.6.1 the audits do use `catch_unwind`, so `panic = "abort"` is
removed from the profile: it ended the process at the first panic.)

### 3. `report.rs` is dead code

73 lines; nothing in `src/`, `tests/` or `examples/` references
`report::`. It is declared `pub mod report;` in `lib.rs` and never used.
Deletion candidate for `/simplify` after Phase 2.

**Resolved in 0.5.1:** deleted before the crates.io publish, so it never
became public API.

## Soroban v0 review findings

Eight issues raised by a `/code-review high` pass over the Soroban v0
commits (`3e80108`..`59d35e1`), run against the post-crate-split tree.
All eight are **pre-existing in Soroban v0** — none was introduced by the
crate split, which the same review cleared.

Status column is honest about what was actually tested: `verified` means
reproduced here with a scratch contract and the real release binary,
`unverified` means a code-reading claim that was not independently
reproduced, `not reproduced` means tested and did **not** occur.

| # | Issue | Location | Status | Phase 2 |
|---|---|---|---|---|
| 1 | Helper calls in `let` initializers are never scanned | `cfg_builder.rs:154` | **verified** | in scope |
| 2 | `compile_if` returns an unreachable merge node as live continuation | `cfg_builder.rs:195` | unverified | fixture first |
| 3 | `stmt_line` reports the node's first statement line for every sink | `analysis.rs:407` | **verified** | in scope |
| 4 | Storage-alias pass also matches reads | `analysis.rs:376` | **not reproduced** | dropped |
| 5 | `parse_failures` discarded — parse failure looks clean | `lib.rs:183` | unverified | in scope |
| 6 | Unfiltered `WalkDir` makes duplicated helper names ambiguous | `lib.rs:150` | unverified | fixture first |
| 7 | N exposed sinks in one helper emit N identical diagnostics | `analysis.rs:119` | unverified | in scope, item (d) |
| 8 | `is_cfg_test` misses `cfg(all(test,..))` / `cfg(any(test,..))` | `lib.rs:120` | unverified | in scope, item (b) |

### 1. Helper calls in `let` initializers (verified)

`scan_helper_calls` is reached only under
`if let syn::Stmt::Expr(e, _) = stmt`. A `let` is `syn::Stmt::Local`, so
nothing is scanned, and `ExpressionKind` has no `Call` variant for the
converted IR to recover it from.

Reproduced with two contracts differing only in how the auth helper is
called:

```rust
// FALSE POSITIVE: 1 Asserted Critical
let balance = read_and_auth(&env, &user);     // helper calls user.require_auth()
env.storage().instance().set(&key, &(balance - amount));

// same contract, bare-statement call: 0 findings
just_auth(&env, &user);
env.storage().instance().set(&key, &amount);
```

The mirror case (`let _ = utils::write_it(..)`, sink inside the helper)
is silently missed, since `exposed_sinks` are only harvested from
`helper_call_sites`. Also applies to helper calls in `return`/tail
position and inside loop statements.

**This is a false-positive class that the 21 do not cover** — it does not
occur on `soroban-examples`, so the Deliverable 1 exit criterion is blind
to it, but ordinary `let x = helper(..)` code hits it immediately.

### 3. Sink line numbers (verified)

`flatten_blocks` collects `&StatementKind` and discards
`StatementNode.line_number`, so `stmt_line` falls back to the CFG node's
first statement. A straight-line entrypoint is one node, so every finding
in it reports the same line.

Observed twice while testing #1: a `.set` on line 8 reported as line 7,
and a `.set` on line 10 reported as line 7. It also degrades the
`nearest_auth` message, which picks by `a.line.abs_diff(sink.line)` —
with all lines collapsed, "nearest `require_auth`" is effectively
arbitrary. The in-repo fixtures are too small to expose this.

### 4. Storage-alias pass (not reproduced)

The claim was that `chain_contains_method(initializer, "storage", ..)`
matches a *read*, so

```rust
let mut balances: Map<Address, i128> =
    env.storage().instance().get(&key).unwrap_or(Map::new(&env));
balances.set(to, amount);          // purely in-memory
env.storage().instance().set(&key, &balances);
```

would report the in-memory `balances.set` as a second storage write.
Tested in exactly that shape, with and without a dominating
`require_auth`: **one** finding, not two. Either the alias pass does not
match a `.get(..)`-terminated chain or same-node dedup suppresses it;
distinguishing those needs a code read. Dropped from Phase 2, not
refuted — if a future change touches the alias pass, re-test this shape.

### 5. Parse failures are silently clean (highest beta risk)

`run_soroban_audit` does
`let (entrypoints, helper_index, _parse_failures) = discover(root_path);`
and drops the list; `main.rs` never calls `count_entrypoints`. A crate
whose `lib.rs` fails `syn::parse_file` returns an empty diagnostic vector,
and the human, JSON and SARIF output are all indistinguishable from
"audited, nothing found". `count_entrypoints`' own doc comment states the
invariant this breaks: *"A 0 here means a blind spot … not a
verified-clean crate."*

For a tool about to go to external testers this is the costliest silent
failure in the frontend. Phase 2 must surface it in all three output
formats and via a non-zero exit code.

### 7. Duplicate diagnostics — root cause for leak #13

`docs/soroban-core-leaks.md` leak #13 records the duplicates (worst:
`privacy-pools/contract/src/lib.rs:70`, 7×) as *"root cause not yet
investigated — candidates include the one-hop helper's sink-exposure
path."* The review names it: `report.exposed_sinks` is a
`Vec<SinkKind>`, and each element is pushed as its own `Sink` at the same
`(node, line)`, so a helper with N unguarded sinks yields N byte-identical
diagnostics. Leak #13 can be closed by item (d) rather than reopened as
an investigation.

### 8. `is_cfg_test` is too narrow — folds into item (b)

`a.parse_args::<syn::Ident>()` succeeds only for a single-ident argument,
so `#[cfg(all(test, feature = "x"))]`, `#[cfg(any(test, ..))]` and
`#[cfg(feature = "testutils")]` are not recognized. Those modules are
walked and their functions enter `HelperIndex`, where a test fn sharing a
name with a production helper marks the real one ambiguous and downgrades
its findings to Inconclusive — exactly the `set-contract-storage-4`
failure the function was added to fix (leak #5).

Deliverable 1 item (b) therefore fixes existing code as well as adding
file-level `#![cfg(test)]` awareness.

## Deliverable 1 scope, as agreed

| Item | Covers | FPs cleared |
|---|---|---|
| (a) `__constructor` reported separately as deploy-time | leak #15 | 19 |
| (b) skip test-only files + `cfg(test)` mod blocks, incl. `all`/`any` | leaks #11, #5; review #8 | (subsumed in 19) |
| (c) proof-based auth as a guard, binding the recipient | leak #12 | 2 |
| (d) dedupe findings by rule + function + location | leak #13; review #7 | 0 (45 raw → 30) |
| review #1 | `let`-bound helper calls | not in the 21 |
| review #3 | correct per-sink line numbers | not in the 21 |
| review #5 | parse failures must never read as clean | not in the 21 |
| review #2, #6 | failing fixture first; fix only if it reproduces | — |
| review #4 | dropped (not reproduced) | — |

Every fix gets a regression fixture, positive and negative.

**Exit criteria:** 0 of the 21 false positives remain, all 9 true
positives remain, Solana sweep still 248, all fixtures pass.

## `__constructor` semantics, verified

Deliverable 1 item (a) rests on `__constructor` being a one-shot
deploy-time form. Leak #15 recorded that as read from SDK documentation
and explicitly *not* re-verified. It is now verified the same way leak #14
was: a throwaway crate outside this workspace against real
`soroban-sdk = "29.0.1"`, run natively via `testutils`.

| Test | Result |
|---|---|
| constructor runs once at deployment | pass — `env.register(C, (7u32,))`, client reads back `7` |
| `__constructor` invocable after deployment | **no** — `try_invoke_contract` on `Symbol::new(&env, "__constructor")` returns `Err`, state still `7` |

Not vendored: adding `soroban-sdk` to this workspace for one test would
pull the wasm toolchain into every build.

This settles the caveat the baseline carried. The highest-stakes
constructor on the corpus, `merkle_distribution/src/lib.rs:60` — which
transfers funds from a caller-supplied `funding_source` with no auth on
that address — is genuinely unreachable by an attacker. It is still
surfaced at INFO rather than suppressed, exactly because it would be a
real fund-drain bug if that semantics ever changed.

## Review finding #4, re-opened: verified, fixed after Deliverable 1

#4 (the storage-alias pass also matching reads) was recorded as **not
reproduced** and dropped from Phase 2. While pinning the shape with a
fixture during item (d), it did reproduce — the first test simply used the
wrong half of the idiom.

**It is real, for an untyped `let`:**

```rust
pub fn credit(env: Env, to: Address, amount: i128) {
    let mut balances = env.storage().instance().get(&Symbol::new(&env, "b")).unwrap();
    balances.set(to, amount);                                  // line 8  -- in memory only
    env.storage().instance().set(&Symbol::new(&env, "b"), &balances);  // line 9 -- real write
}
```

Measured: **two** Critical findings, at lines 8 and 9. Line 8 is the
purely in-memory `Map::set` on a local, reported as an unauthenticated
storage write. A genuine false positive, and
read-into-local-then-write-back is a standard Soroban idiom.

**Why the first probe missed it:** that one annotated the binding
(`let mut balances: Map<Address, i128> = ..`). An annotated `let` is
`syn::Pat::Type` wrapping `Pat::Ident`, and `epic_core`'s `convert_stmt`
reads only `Pat::Ident` — so it names the binding `"destructured"`, the
alias registers under that wrong name, and `balances.set(..)` is never
matched. One bug masks the other. (The same `Pat::Type` omission was
fixed inside `proof.rs` for item (c); `convert_stmt` itself is untouched,
since it is shared with the Anchor pipeline.)

Fixture `soroban-storage-read-into-local` pins the annotated case as it
behaves today — 1 finding, the real write-back — so a future change to
either the alias pass or `convert_stmt` cannot move it silently. The
untyped variant is deliberately **not** fixed: #4 was dropped from this
phase's scope.

**Fixed after Deliverable 1** (fixture
`soroban-storage-read-into-local-untyped`, 1 finding on the write-back).
Candidate 1 below was taken: a `let` registers as a storage alias, and a
`.set`/`.remove` counts as a sink, only when the receiver *is* a storage
handle (`env.storage()`, `.instance()`/`.persistent()`/`.temporary()` on
one, or an alias of one). Sweep 248 byte-identical; Soroban eval findings
byte-identical (0 FP, 11 TP). `convert_stmt`'s `Pat::Type` gap (candidate 2)
remains open.

The two candidates as originally recorded:

1. require the alias chain to be a storage *handle*
   (`.storage().instance()` with no terminal `.get(..)`), not any chain
   mentioning `.storage()`
2. teach `convert_stmt` to unwrap `Pat::Type` — shared with the Anchor
   pipeline, so it needs the sweep as its check

## Deliverable 1: before / after

Both corpora are pinned in `bench/soroban-corpus.toml` and reproduced by
`scripts/soroban-eval.sh`.

### Precision — `stellar/soroban-examples` @ `03d42aa`

41 contract crates, unchanged between the two columns.

| | Before (`59d35e1`) | After (`Deliverable 1`) |
|---|---|---|
| Raw findings | 45 | 39 |
| Unique findings | 30 | 39 |
| Reported as vulnerabilities | 30 | **11** |
| Deploy-time INFO | — | 28 |
| **False positives** | **34** | **0** |
| **True positives** | **11** | **11** |
| INCONCLUSIVE | 0 | 0 |

The before column's "unique 30 / FP 34" needs its own explanation, and it
is the single most important correction in this phase. The 30 was an
undercount: distinct sinks were being collapsed onto one line by the
`stmt_line` bug, and deduping by `(file, line, message)` then merged them
into one. `ttl/setup` writes persistent, instance and temporary storage on
three consecutive lines and was counted once. `privacy-pools` had seven
constructor writes counted once. Fixing the line numbers (commit
`0e1b6ca`) raised the honest total to 45 distinct sinks — 34 false
positives and 11 true positives, where the SOW said 17 and 9.

### How the false positives were cleared

| Commit | Change | FPs cleared |
|---|---|---|
| `0e1b6ca` | per-sink line numbers (#3) | — (revealed 34) |
| `47f738b` | helper calls in `let`/`return` (#1) | 0 on corpus, 1 class off it |
| `879db96` | unreachable if-merge (#2), duplicated trees (#6) | 0 on corpus |
| `46daeeb` | `cfg(test)` incl. `all`/`any`, file-level `#![cfg(test)]` | 4 |
| `e3d3ae8` | `__constructor` as deploy-time INFO | 28 |
| `a6d9742` | proof-based authorization | 2 |
| `7bda7b6` | dedupe by rule + function + location | 0 on corpus |
| **total** | | **34 of 34** |

The 11 true positives are unchanged throughout and still Critical:
`custom_types:21`, `errors:32`, `events:22`, `increment:14`,
`increment_with_fuzz:14`, `increment_with_pause:39`,
`other_custom_types:115`, `pause:16`, and `ttl:19`, `:20`, `:21`.

### Recall — `CoinFabrik/scout-audit` @ `7d92dc8`

22 detector test cases. Judged per detector by whether the verdict
*discriminates* between a vulnerable case and its remediated twin —
firing on an unrelated unguarded function in the same crate is not
detection, so the harness records which function was flagged.

| Detector | Cases | Verdict |
|---|---|---|
| `set-contract-storage` | 4 vuln / 4 rem | **DISCRIMINATED** — 4/4 fire, 4/4 clean |
| `unprotected-mapping-operation` | 2 vuln / 2 rem | **DISCRIMINATED** — 2/2 fire, 2/2 clean |
| `missing-new-admin-auth` | 6 vuln / 4 rem | **NO SIGNAL** |

`missing-new-admin-auth` deserves to be stated plainly rather than scored.
EPIC flags `initialize` in **all ten** cases, vulnerable and remediated
alike. `initialize` genuinely writes the admin key with no `require_auth`,
so each of those findings is correct — but it is not the bug the detector
is about, and the verdict is identical on both sides, so EPIC has zero
discriminating power on this class.

A naive pass/fail harness would have scored this 6 of 6 vulnerable cases
"caught" and 4 remediated cases as "false positives". Both readings would
be wrong: the 6 pass for the wrong reason and the 4 are true positives on
a different function.

The cause is leak #10: v0 records *which* address a `require_auth` call
authorized (`GuardTarget`) but never checks it against the sink's own
target, so `set_admin` authenticating the *old* admin while writing a
*new* one reads as guarded. Closing this is what `EPIC-SOROBAN-002` is
for, and it is deliberately out of scope here.

### INCONCLUSIVE

**None on either corpus** — all 39 precision findings and every recall
finding are `Asserted`. The INCONCLUSIVE path is exercised only by
fixtures, deliberately:

| Fixture | Why |
|---|---|
| `soroban-second-hop-inconclusive` | auth would be two hops deep; only one hop is followed |
| `soroban-helper-conditional-auth` | helper authenticates on only some paths |
| `soroban-proof-unfollowable-binding` | a proof gates the write but what it attests to cannot be traced to the recipient |

## Deliverable 1 code review

`/code-review` (high) over `0e1b6ca^..HEAD` raised 9 findings. Every one
was confirmed with a fixture that failed first, then fixed. The Soroban
eval stayed byte-identical after each fix: none of the 9 touched a
corpus finding.

| # | Finding | Direction | Fixture / test | Commit |
|---|---|---|---|---|
| 1 | proof gate accepted when the *match* branch aborts | FN | `soroban-proof-inverted-gate` | `08cccd7` |
| 2 | every hashed value counted as attested, not just the gated one | FN | `soroban-proof-unrelated-hash` | `08cccd7` |
| 3 | callee and enum-variant names counted as bound data | FN | `soroban-proof-variant-name-binding` | `08cccd7` |
| 4 | shadowed recipient kept the attested name | FN | `soroban-proof-shadowed-recipient` (now INCONCLUSIVE) | `08cccd7` |
| 5 | `cfg(any(test, feature = "x"))` skipped as test-only | FN | `soroban-cfg-any-test-feature` | `2c35d54` |
| 6 | auth helper right of `\|\|`, in a closure or nested `if` confirmed auth | FN | `soroban-conditional-helper-call` | `042e233` |
| 7 | partial run printed "No vulnerabilities found" on stdout | UX | `epic-cli/tests/soroban_cli.rs` | `dc51ede` |
| 8 | recall eval read a partial run as CLEAN, counted INFO | eval | recall table unchanged | `3c4f581` |
| 9 | `src/target/` module pruned silently (nit) | FN | runtime probe in `soroban_tests.rs` | `2c35d54` |

`any(test, feature = "testutils")`, used 5 times on the corpus, still
counts as test-only: soroban-sdk's `testutils` does not build for wasm.

`/simplify` was run report-only. Its findings were listed, not applied.

## Deliverable 2: EPIC-SOROBAN-002 (authorization on the wrong address)

Rule doc: [rules/EPIC-SOROBAN-002.md](rules/EPIC-SOROBAN-002.md). It flags
a caller-supplied `Address` parameter stored as a storage value while the
only authorization on the path is of a different address. It is reported
only when 001 is silent, so no write is reported twice. Severity Medium.

### Recall — `scout-audit` @ `7d92dc8`, `missing-new-admin-auth`

| | Before (D1) | After (D2) |
|---|---|---|
| Verdict | **NO SIGNAL** (`initialize` in all 10) | **SIGNAL via 002** |
| 002 Asserted, vulnerable | — | 6 / 6 |
| 002 Asserted, remediated | — | 0 / 4 |

Per case: the six vulnerable shapes are plain, helper (`set_admin_internal`),
different key (`set_owner` writing `NewOwner`), alias
(`let candidate_admin = new_admin.clone()`), `if false { .. }` and
`if b { .. }`. Each gets an Asserted 002 finding. Among the remediated
cases, `Self::foo(&new_admin)` (an associated fn, resolved one hop) and
`if true { .. }` are clean. The immediately-invoked closure
(`remediated-3`) is **INCONCLUSIVE**: the CFG does not model closure
bodies, so the rule declines to judge. The remediated cases still show
001 on `initialize`, which is correct and unchanged.

The recall table now tags each flagged function with its rule and marks an
INCONCLUSIVE finding with `?` (`002:set_admin?`). A detector shows a
*signal* when one rule is Asserted in every vulnerable case and in no
remediated one.

### Precision — `soroban-examples` @ `03d42aa`

The 001 findings are byte-identical (11 Critical TP, 28 deploy-time INFO,
0 FP). 002 adds 2:

| Location | Function | Verdict | Why |
|---|---|---|---|
| `mint-lock/src/lib.rs:59` | `set_admin` | **TP** | `Self::admin(env).require_auth()` authorizes the outgoing admin; `new_admin` is stored without ever signing. This is the exact `missing-new-admin-auth` shape. |
| `token/src/contract.rs:73` | `set_admin` | **TP** | `admin.require_auth()`, then `write_administrator(&e, &new_admin)` stores it through a one-hop helper. `new_admin` never signs. Same shape, reached through the helper. |

Both are deliberate single-step admin rotations in reference examples.
They are not exploitable without the current admin's signature, which is
why the rule is Medium. They are still true positives on the rule's own
claim: a mistyped `new_admin` would lock admin control permanently.

No other `Address` parameter in the corpus is stored under another
address's authorization. 002 is never INCONCLUSIVE on either corpus; that
path is exercised by `soroban-002-closure-auth-inconclusive` and
scout's `remediated-3`.

### Fixtures

| Fixture | Kind | Expected |
|---|---|---|
| `soroban-002-old-admin-only` | vulnerable | 1 Asserted |
| `soroban-002-conditional-new-auth` | vulnerable | 1 Asserted |
| `soroban-002-alias-written` | vulnerable, tricky (typed `let` alias) | 1 Asserted |
| `soroban-002-helper-writes-param` | vulnerable, tricky (one-hop helper) | 1 Asserted, at the call site |
| `soroban-002-both-authorized` | safe (incl. two auths in one node) | clean |
| `soroban-002-alias-authorized` | safe, tricky (auth through an alias) | clean |
| `soroban-002-assoc-helper-authorizes` | safe, tricky (`Self::check`) | clean |
| `soroban-002-stores-authorizer` | safe, plus 001 overlap | only 001, on the unguarded fn |
| `soroban-002-constant-branch` | `if true` / `if false` | 1, on `dead_auth` only |
| `soroban-002-closure-auth-inconclusive` | closure-held auth | 1 INCONCLUSIVE |
| `soroban-002-role-grant` | safe: third-party grant (admin installs a minter) | no 002 |
| `soroban-002-self-replacement` | vulnerable: owner slot replaced, `const OWNER` key | 1 Asserted |
| `soroban-002-unreadable-key` | inline `symbol_short!` key | 1 INCONCLUSIVE |
| `soroban-002-gov-key`, `-governor-key`, `-authority-key` | vulnerable: gov / governor / authority slot replaced | 1 Asserted each |
| `soroban-002-mint-authority-key` | safe: a sub-role slot (`MintAuthority`) replaced by its own holder | no 002 |
| `soroban-002-contract-owner-key` | vulnerable: `CONTRACT_OWNER` replaced | 1 Asserted |

**Decision after D2:** third-party role grants are excluded. 002 reports
a write only when its key names the admin slot, by token: admin, owner,
gov, governor, governance or authority, not scoped by a sub-role
(`MintAuthority` is not one); see the rule doc.
The corpus numbers are unchanged by it: both TPs write `Admin`.

### Shared changes 001 now also runs on

These changes are shared with 001; its corpus output is byte-identical
after them:

- `AuthCall.target` (a `GuardTarget`, `#[allow(dead_code)]` "for a v1")
  became `subject`, the resolved local name. The symbol-table code that
  only fed it is deleted.
- `HelperIndex` stores parameter names next to bodies, and a second index
  holds associated fns for `Self::f` resolution. 001 still resolves only
  free fns.
- The CFG builder records every function-shaped call with its argument
  roots, and gives a literal `if true`/`if false` no edge into the dead
  branch.

