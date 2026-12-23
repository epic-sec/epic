# Soroban field corpus: EPIC v0.5 on 14 public repos

## Update: v0.6.0

| Run | Non-INFO findings | True | False |
|---|---|---|---|
| v0.5.1 (below) | 357 | 29 | 328 |
| after the tuning commits (`35b233a`..`23420c6`) | 46 | 42 | 4 |
| v0.6.0 | 42 | 38 | 4 |

Every v0.6.0 finding was classified by hand, in
`bench/results/soroban/field/classification-0.6.tsv`. Five sinks there
are withheld pending disclosure (see Reproducing). From 46 to 42: five
OZ example-contract writes already labelled harmless are now INFO
(they are in an `examples/` crate), and one by-design transfer became
visible in phoenix `withdraw_rewards` once loop bodies were compiled.
The four false positives are three FP-DEEP (an auth helper in another
crate) and one FP-XCONTRACT.

These 14 repos are the ones EPIC was tuned on, so 42/38/4 is not an
independent precision figure. The independent figure is below.

### Holdout (role `holdout`, 18 repos)

Pinned in `bench/soroban-corpus.toml`. Run with
`SOROBAN_FIELD_ROLE=holdout scripts/soroban-field.sh`, after the
tuning commits and **before** any rule was changed for it: **532 non-INFO
findings, 418 true, 114 false: 78.6% on 18 unseen repos, measured on
the pre-0.6 build.** Quote it that way, never as the 0.6.0 number.

The four v0.6.0 fixes (`e8227b2`, `210eeb1`, `71a08f4`, `f3dece5`) were
designed from those 114 false positives, so re-running the holdout no
longer measures them independently. As a check only, after the fixes:
114 known false positives became 30, and all 418 known true positives are
still reported. 74 findings are new (writes in loop bodies, and possible
writes through another crate's storage wrapper) and are not classified.
Per-finding holdout verdicts are not published, because some findings
are under disclosure. Pick a fresh holdout before quoting a precision
figure for v0.6.0.

**357 non-INFO findings, 29 true and 328 false. Of the 29 true ones, five
are front-runnable initializers, two findings are withheld pending
disclosure, and the rest are true by the rule's letter but low-impact,
benign or permissionless by design.** 234 of the 328 false positives are in code that is never
deployed (test modules, `tests/` dirs, mock crates). The other 94 come
from five fixable analysis gaps. One gap accounts for 54 of them: rule 001
ignores `Self::f()` guards. (One label was corrected after publication;
see Label correction.)

The bigger result is a recall gap. **EPIC only treats `pub fn`s in a
`#[contractimpl]` block as entrypoints, so every function in a
`#[contractimpl] impl Trait for Contract` block is skipped.** Soroban
exports those functions. On this corpus that is roughly 960 entrypoints
never analysed. Eight candidate repos could not be analysed at all for
this reason. Making those functions visible in a scratch copy surfaced 68
more findings in deployable code; one finding withheld pending disclosure
(see Missed-bug candidates).

Pinned in `bench/soroban-corpus.toml` (role `field`), run with
`scripts/soroban-field.sh`, per-finding verdicts in
`bench/results/soroban/field/classification.tsv`. The `field` role is
kept out of `scripts/soroban-eval.sh`, so the v0.5 gates (Solana 248
sweep, soroban-examples 0 FP / 11 TP, scout recall) are unaffected. All
four of their digests were re-checked and match `docs/soroban-eval.md`.

## How the corpus was built

**Discovery.** `gh` is not logged in on this machine, and GitHub code
search needs auth, so `gh search code "#[contractimpl]"` was not
available. I used the unauthenticated REST repo search instead:
`topic:soroban`, `topic:soroban-contract`, `topic:stellar soroban`, and
keyword queries for soroban plus defi, lending, vesting, escrow,
governance, dao, multisig, oracle, vault, smart wallet, AMM and aquarius,
all filtered to `fork:false archived:false`. That returned about 300
repos. Most are hackathon or bounty-programme repos with inflated star
counts. From those plus known protocols I shortlisted 28 (below). Code
search would have found repos that don't tag themselves. This list is
biased towards repos that describe themselves as Soroban.

**Excluded up front:** soroban-examples and scout-audit (already pinned),
forks, archived repos (kalepail/passkey-kit and paltalabs/defindex are
archived; the live passkey-kit, `stellar/passkey-kit`, was a candidate),
SDKs and tooling (rs-soroban-sdk, solang, testing kits), and tutorials.

**Triage.** Each candidate was shallow-cloned outside the repo. Contract
crates were found with soroban-eval's rule (a `Cargo.toml` naming
soroban-sdk whose `src/` contains `contractimpl`), and EPIC ran on every
crate. A repo was kept if EPIC reached real entrypoints in its contract
crates. 14 were kept. The other 14 are listed with the reason.

### Kept (pinned, role = "field")

| Repo | Stars | Last commit | License | soroban-sdk | Crates (partial) | Entrypoints | Hidden trait-impl fns¹ | INFO | Non-INFO | TP | FP (of which test/mock) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| OpenZeppelin/stellar-contracts | 99 | 2026-12-20 | MIT | 26.1.0, 30.0.0 | 68 (3) | 249 | +526 | 42 | 47 | 5 | 42 (38) |
| blend-capital/blend-contracts-v2 | 20 | 2026-10-26 | MIT | 22.0.5, 22.0.7 | 6 (0) | 8 | +47 | 8 | 2 | 0 | 2 (2) |
| Trustless-Work/trustlesswork-smart-contract-stellar | 26 | 2026-11-18 | none | 29.0.1 | 1 (0) | 15 | +0 | 0 | 0 | 0 | 0 |
| axelarnetwork/axelar-amplifier-stellar | 11 | 2026-10-06 | Apache-2.0 | 25.3.1 | 1 (0) | 34 | +8 | 0 | 0 | 0 | 0 |
| NethermindEth/stellar-private-payments | 60 | 2026-12-17 | Apache-2.0 | 29.0.1 | 8 (2) | 93 | +0 | 38 | 3 | 0 | 3 (3) |
| Phoenix-Protocol-Group/phoenix-contracts | 12 | 2026-07-04 | GPL-3.0 | 22.0.7 (+0.9.2, rc) | 9 (0) | 36 | +136 | 40 | 9 | 9 | 0 |
| reflector-network/reflector-contract | 12 | 2026-10-14 | MIT | 28.0.0 | 2 (0) | 46 | +0 | 0 | 0 | 0 | 0 |
| CometDEX/comet-contracts-v1 | 10 | 2026-09-11 | AGPL-3.0 | 25.3.2 | 2 (0) | 22 | +10 | 0 | 1 | 1 | 0 |
| Soneso/stellar-agent-wallet | 9 | 2026-12-13 | Apache-2.0 | 26.1.0–29.0.0 | 3 (1) | 10 | +0 | 1 | 2 | 0 | 2 (2) |
| allbridge-io/allbridge-core-soroban-contracts | 0 | 2025-11-13 | none | 20.4.0 | 4 (0) | 92 | +0 | 0 | 4 | 0 | 4 (0) |
| defindex-io/defindex-strategies | 0 | 2026-12-08 | none | 25.3.1 | 3 (0) | 77 | +12 | 2 | 23 | 0 | 23 (23) |
| Neziahtech/streampay | 22 | 2026-12-20 | Apache-2.0 | 30.0.0 | 7 (0) | 248 | +1 | 6 | 44 | 12 | 32 (0) |
| mux-labs/mux-contracts | 5 | 2026-12-19 | MIT | 21.7.7 | 10 (1) | 100 | +0 | 0 | 42 | 2 | 40 (0) |
| XOXNO/rs-lending-xlm | 2 | 2026-12-07 | NOASSERTION | 28.0.0 | 18 (0) | 413 | +222 | 30 | 180 | 0 | 180 (166) |
| **Total** | | | | | **146 (7)** | **1443** | **+962** | **167** | **357** | **29** | **328 (234)** |

¹ Extra entrypoints EPIC reports when the functions in `#[contractimpl]
impl Trait for X` blocks are textually made `pub` in a scratch copy.
This is approximate: it includes trait impls in test files, and the
rewrite is a regex. It is a size estimate, not a count.

Categories: tokens/governance/access/accounts library (OZ), lending (blend,
xoxno), escrow (trustless-work), bridges (axelar, allbridge), privacy pool
(nethermind), DEX/staking/vesting (phoenix, comet), oracle (reflector),
vaults (defindex), streaming payments (streampay), and account
abstraction or smart wallets (mux, soneso).

**Partial runs in kept repos (7 crates).** In 2 crates the problem is
EPIC's: the OZ `ed25519-verifier` and `webauthn-verifier` examples
contain only a trait impl, so EPIC finds 0 entrypoints. In 4 crates the
problem is the harness's: OZ `contract-utils`, nethermind `pool-core` and
`soroban-utils`, and soneso `stellar-agent-smart-account` are libraries
where `contractimpl` appears only in doc comments or test modules, so
EPIC is right to call them blind. The last one is upstream: mux
`mux-delegation/src/lib.rs` has an unclosed delimiter at line 377 and
does not compile.

INFO findings (167) are 001's deploy-time `__constructor` notes. They
are informational by design and not classified, the same treatment as
in `soroban-eval.md`.

### Not kept

| Repo | Pin seen | soroban-sdk | Why not kept |
|---|---|---|---|
| soroswap/core | 2adfed2 | 20.0–22.0.3 | 3 of 5 crates (factory, router, library) are trait-impl only: 0 entrypoints. **EPIC blind spot** |
| script3/soroban-governor | a2ac6de | 20.5.0 | governor and votes are trait-impl only. **Blind spot** |
| kalepail/KALE-sc | 96a0241 | 23.0.0-rc.2.1 | single crate, trait-impl only. **Blind spot** |
| eq-lab/slender | 2b4aa3c | 23.0.2 | 5 of 6 crates (pool, s-token, debt-token, mocks) trait-impl only. **Blind spot** |
| xycloo/xycloans | d9a7ae1 | 22.0.1 | factory trait-impl only, 4 entrypoints elsewhere. **Blind spot** |
| stellar/passkey-kit | 03f6d7f | 23.0.2, 27.0.0 | smart-wallet and sample-policy trait-impl only. **Blind spot** |
| bp-ventures/lightecho-stellar-oracle | 08a6e45 | no lockfile | both contract crates trait-impl only. **Blind spot** |
| rahimklaber/soroban_token_dao | 91d341d | 0.6.0 | 2023, pre-1.0 SDK, trait-impl only. **Blind spot** |
| QuickLendX/quicklendx-protocol | 9ea6ca0 | 25.3.x | 11 files fail to parse, including `lib.rs` and `contract.rs` (`types.rs:571` unclosed delimiter). **Upstream does not compile**; EPIC is right to refuse |
| Predictify-org/predictify-contracts | 879da15 | 25.3.1 | analysable (208 entrypoints) but PARTIAL: 11 failing files are orphans (`// mod integration_test;` is commented out in `lib.rs`). **EPIC issue**, see parse failures |
| FredericRezeau/soroban-kit | 4026917 | 20.3.2 | macro/library kit; only crate with contractimpl is a library |
| TENK-DAO/smartdeploy | 64ff439 | 0.7.0, 20.1.0 | analysable (17/19 crates ok); dropped to keep the corpus at 14. Candidate for the next round |
| kalepail/soroban-passkey | 99144b3 | 21.0.1-preview.1 | 2024 demo on a preview SDK |
| Creit-Tech/Stellar-Router-Contract | 04975c4 | 22.0.7 | 2 entrypoints, too small to tell us anything |

Eight of 28 candidates (29%) are unanalysable or nearly so because of the
trait-impl blind spot alone.

## Results

| | Count |
|---|---|
| Non-INFO findings | 357 |
| True positives | 29 (25 Asserted, 4 Inconclusive) |
| False positives | 328 (300 Asserted, 28 Inconclusive) |
| Unclear | 0 |
| …FP in non-deployable code | 234 |
| …FP in deployable code | 94 |
| Precision, all findings | 8.1% |
| Precision, deployable code only | 23.6% (29 / 123) |
| Front-runnable initializers among the TPs | 5 sinks in 2 contracts |
| Withheld | two findings withheld pending disclosure (3 sinks) |

**How "TP" was decided.** A finding is TP only if I traced the path by
hand and the rule's claim holds: no `require_auth` (or equivalent) on
any path reaches the write. For rule 002, the stored admin never
authorizes itself. Impact is recorded separately, because the rule's
claim and the security impact are different questions. Collapsing them
would either call a migration marker a vulnerability or hide that EPIC
was right.

| TP impact | Sinks | What |
|---|---|---|
| Withheld | 3 | two findings withheld pending disclosure |
| Front-runnable initializer | 5 | comet `factory/src/lib.rs:41` `init`; streampay `stream-nft/src/lib.rs:161–168` `initialize`. Both are guarded only by a `has()` check and deployed separately from their initializer |
| Rule 002, low | 3 | phoenix token `set_admin:62`, mux `approve_admin:583`, streampay `set_admin_contract:2868`: a new admin is stored without its own signature. Same class D2 counted as TP in soroban-examples |
| Low | 1 | phoenix vesting `migrate_config:523`: anyone overwrites `Config.is_with_minter`. Only `query_config` reads it back |
| By design | 5 | permissionless cleanup or execution: streampay `sweep_stream`, `reclaim_expired`, `expire_sender_transfer`, `policy_execute_asset` (timelocked), multisig `execute` (after threshold) |
| None | 12 | phoenix `add_new_key_to_storage` ×7 (writes a constant `true` migration marker), OZ example contracts ×5 (public demo counter, demo leaderboard, lazy migration) |

All 29 are reported at Critical (001) or Medium (002). Severity does not
reflect impact: a constant migration marker gets the same Critical as a
fund-moving bypass.

### Label correction

The first version of this report counted 28 TP / 329 FP. One finding was
labelled FP-ASSOC by mistake: its reason was copied from the row above, and
the function calls no guard at all. Traced again and confirmed with a PoC,
it is a true positive and is now withheld pending disclosure. The counts
above are corrected to 29 TP / 328 FP (FP-ASSOC 55 → 54, deployable-code
FPs 95 → 94).

## False-positive root causes (fix candidates)

Ordered by count. Each line in `classification.tsv` carries its cause
code.

### In code that is never deployed: 234

| Cause | FPs | Repos | Where in EPIC |
|---|---|---|---|
| **FP-MOCKCRATE**: mock, test-harness or fuzz crate | 88 | xoxno 82, defindex 4, blend 2 | Harness, not EPIC: the crate rule picks any crate with `contractimpl` in `src/`. EPIC was pointed at these. A user running EPIC on a workspace root would hit the same thing |
| **FP-TESTDIR**: integration tests under a crate's `tests/` | 84 | xoxno | `discover()` walks every `.rs` under the root (`lib.rs:324`), so `tests/` is analysed as contract code |
| **FP-TESTCFG**: file reached via `#[cfg(test)] mod x;` in its parent or grandparent | 62 | OZ 38, defindex 19, nethermind 3, soneso 2 | `discover()` skips only a file-level `#![cfg(test)]` (`lib.rs:343`) and inline `#[cfg(test)] mod {}`. The Soroban convention `#[cfg(test)] mod test;` puts the cfg on the declaration in the parent, so `test.rs` and its mock contracts are analysed |

Fix: build the module tree from `src/lib.rs` and follow `mod` declarations,
dropping `#[cfg(test)]` ones, instead of walking the directory. That one
change clears FP-TESTDIR and FP-TESTCFG (146) and the orphan-file partial
runs (predictify). FP-MOCKCRATE is better fixed in the harness: skip
`publish = false` crates and `mock*`/`test*`/`fuzz` crates, and record
them as skipped.

### In deployable code: 94

| Cause | FPs | Confidence EPIC gave | Example | Where in EPIC |
|---|---|---|---|---|
| **FP-ASSOC**: guard is a `Self::f()` associated fn | 54 | 54 Asserted | mux `Self::require_owner(&env)?` → `owner.require_auth()` (×40); streampay `Self::require_governor` (×14) | Rule 001's `analyze_entrypoint` gets only the free-fn `helper_index` (`lib.rs:401`). The `assoc_index` already built for rule 002 (`wrong_auth.rs:422`) is never consulted, and `Self::`/`Type::` calls are dropped (`cfg_builder.rs:341`, `:451`). The call is not even marked uncertain, so a fully guarded function comes out Critical/Asserted. Reproduced with a 15-line fixture |
| **FP-MACRO**: `#[only_owner]` attribute macro | 13 | 13 Asserted | xoxno oracle admin setters ×12, OZ `ownable` example | Attributes are not read. OZ's `stellar_macros` access-control attributes are a common Soroban idiom |
| **FP-PROOF**: authorization by signature or proof EPIC can't bind | 11 | 3 Asserted, 8 Inconclusive | streampay multisig `ed25519_verify` (×4), passkey-signer WebAuthn P-256 (×3), OZ airdrop/merkle-voting via library `Distributor::verify_and_set_claimed` (×3, Asserted), migration Merkle import (×1) | `proof.rs` recognizes same-crate Merkle leaves. `ed25519_verify` over a payload and cross-crate proof helpers are not bound |
| **FP-DEEP**: guard two hops down, or in another crate | 9 | 4 Asserted, 5 Inconclusive | allbridge helper → `Admin::require_exist_auth()` (other crate) / `Bridge::require_exist_auth()` (×4, Asserted); streampay `policy::*` → `require_admin()` (×5, Inconclusive) | The Inconclusive ones behave as documented. The 4 Asserted ones are a confidence bug: `analyze_helper` (`analysis.rs:393`) marks a helper's sink as exposed unless the helper's *own* confirmed auth dominates it. An unresolved or second-hop call that does dominate is ignored, and the sink lands on the call node as Asserted. The module doc says "anything deeper is INCONCLUSIVE, never a guess" |
| **FP-002-HOLDER**: 002 matched an NFT holder slot | 4 | 4 Asserted | streampay stream-nft `NftDataKey::Owner` in `mint`, `mint_linked`, `transfer`, `transfer_from` | The 002 admin-slot match is token-based (`owner` qualifies). Here `Owner` means who holds the NFT, not a contract admin |
| **FP-FEATURE**: entrypoints behind a non-default `testing` feature | 2 | 2 Inconclusive | xoxno price-aggregator `seed_oracle`, `remove_oracle` under `#[cfg(any(test, feature = "testing"))]` | Deliberate (`lib.rs:200`), since a feature can be on in production. Could become INFO when the feature isn't in `default` |
| **FP-XCONTRACT**: auth enforced by the callee contract | 1 | 1 Asserted | streampay `accept_governor`: the core's `apply_accept_governor` calls `actor.require_auth()` before the admin writes | Cross-contract sub-invocation auth is not modelled |

**Fix value.** FP-ASSOC alone is 54 of 94 (57%) and the fix is mostly
wiring: the index exists. FP-ASSOC + FP-MACRO + the FP-DEEP confidence
bug would leave 23 deployable-code FPs, all Inconclusive or
proof-related. Each fix needs a fixture before it lands. The mux and
streampay snippets above are good seeds.

## Missed-bug candidates

**1. The trait-impl blind spot (recall).** `EntrypointVisitor`
(`lib.rs:133`) requires `Visibility::Public`. Functions in a trait impl
have inherited visibility, yet `#[contractimpl]` exports every one of
them. In a scratch copy I made those functions `pub` (regex rewrite,
nothing committed) and re-ran EPIC on the 14 kept repos plus the 6
blind-spot repos. That produced 68 new findings in deployable code. I
read all 45 Asserted ones by hand; the 23 Inconclusive ones were not traced.

- One finding withheld pending disclosure.
- Front-runnable initializers: soroban-governor `governor` and `votes`,
  xycloans `factory` and `pool`, slender `s-token`, soroswap `router` and
  `token`. soroswap `pair::initialize` is deployed and initialized
  atomically by its factory, so it can't be front-run.
- Rule 002, low: soroswap token `set_admin` (admin signs, new admin
  doesn't).
- Benign or by design: passkey-kit `sample-policy::uninstall`
  (documented as permissionless), phoenix `migrate_admin_key` ×7 (copies
  the old admin key into the new slot), phoenix `stake::withdraw_rewards`
  (anyone can trigger it, but rewards go to the staker), governor `close`
  and `execute` (after vote end or eta), xycloans `examples/simple::init`
  (an example receiver that can be re-initialized).
- More FPs a fix would bring in: xoxno swap-aggregator whitelist
  (`#[only_owner]`), slender `transfer_underlying_to`
  (`pool.require_auth()` inside `verify_caller_is_pool`, in the separate
  `common-token` crate).

**2. soroban-examples, the v0.5 baseline.** The same rewrite on
soroban-examples@03d42aa adds 15 entrypoints: `token`'s `impl
TokenInterface for Token` (transfer, approve, burn…) and every
`__check_auth` account contract. It adds **0** findings, so the
published 0 FP / 11 TP still holds. But those 15 functions had never
been analysed, and the D3 report doesn't say so.

**3. Not looked for.** I did not hunt for bugs outside rule 001/002's
model (arithmetic, oracle manipulation, reentrancy, logic). No finding
here measures recall against real bugs. There is no ground truth.

## Parse failures and incomplete runs (findings about EPIC)

| Kind | Where | EPIC's behaviour | Verdict |
|---|---|---|---|
| Upstream syntax error | mux `mux-delegation/src/lib.rs` (unclosed `mod tests {` at 377); quicklendx 11 files incl. `lib.rs`, `contract.rs`, `types.rs:571` | PARTIAL, file listed | Correct: these don't compile |
| Orphan files | predictify: 11 test files not in the module tree (`// mod balance_tests;` commented out in `lib.rs:176`); some contain `\1` regex debris | PARTIAL for the whole crate, although all 208 real entrypoints were analysed | **EPIC issue.** Walking the directory instead of the module tree. Same fix as FP-TESTCFG |
| Trait-impl-only crates | 22 crates across 10 repos | "0 entrypoints, blind spot", PARTIAL | Honest refusal, but caused by the recall gap above |
| Library crates the harness picked | 4 crates | "0 entrypoints", PARTIAL | Correct. Harness over-selection |

Two UX defects showed up on every partial run:

- The human report prints **"Final Verdict: SECURE"** directly under
  "No findings, but this run is INCOMPLETE -- not a clean result". The
  JSON `status: partial` is right; the human verdict contradicts it.
- A parse failure gives the file but not the syn error. Every reason in
  the table above came from running `rustfmt --check` by hand.

## What these numbers do and don't prove

**They do show:**
- On code nobody tuned EPIC for, the deployable-code FP rate is high
  (94 of 123), and 57% of it is one wiring bug.
- The v0.5 FP work generalizes poorly to real codebases. soroban-examples
  puts guards inline, while real repos use `Self::require_admin()`,
  `#[only_owner]` and cross-crate helpers.
- The trait-impl blind spot is the largest gap EPIC has on Soroban:
  about 960 hidden entrypoints and 8 of 28 candidates unanalysable.
- When EPIC says Inconclusive on deployable code, it was a false
  positive 26 times in 30 (the other 4 were by-design TPs). Inconclusive
  is not a useful signal of danger here.

**They don't show:**
- **Recall.** There is no ground truth. The missed-bug section is what I
  found by looking, not a measurement.
- **Precision in general.** 14 repos picked by repo search, not
  sampled. xoxno alone produces half the findings (180 of 357), and
  xoxno, mux and streampay together produce 75%. The 234 non-deployable
  FPs, 166 of them from xoxno, are what move the headline from 24% to 8%.
- **Inter-rater agreement.** One person classified everything. The 234
  non-deployable FPs were classified by location (path, `#[cfg(test)]`
  declaration, crate purpose) with spot checks, not read one by one. The
  123 deployable findings were each traced by hand.
- **Stability.** These pins are HEADs as of 2026-12-20. Several repos
  are under active development. Re-pin deliberately and treat a new pin
  as a new measurement.

## Reproducing

```
scripts/soroban-field.sh      # SOROBAN_FIELD_DIR=… to clone elsewhere
scripts/eval-digests.sh
```

The field script fetches each pin at depth 1, writes
`bench/results/soroban/field/<repo>.{crates.txt,runs.json,findings.json}`
with repo-relative paths, and leaves the soroban-eval gates alone. The
output was reproduced from an empty clone directory with identical
digests. Expected values at `soroban-v0` (epic 0.5.1):

```
field allbridge-core         f76c8d35852da7072802dee0bae3fc1ff04c908b473d38fabc10c94f5b671447
field axelar-stellar         37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field blend-v2               fe3c80d17e26b9e90bc3988ee855d9a0288d5e45e14513cf78291eb848641827
field comet                  0bb60a8a624bfefd405d58fce73b34116e98036402315bdd95e1eac0f6425e75
field defindex-strategies    05772891e2fe1353718f19a75621bb14895546bc4723d8538779041b645c7591
field mux                    ef15f8839cbf3b8c6af5e1fc995d4aec016852836a91ae57d44a47401b1b255e
field nethermind-private-payments 73d51041c94f4ee683de3f4dd17f9eacd400d101ab0c51ca61fd9acc6d9c426e
field oz-stellar-contracts   f460ddfc9ad366af9b8f264145f298e171ab312c6746994a255418c8fdacbbe3
field phoenix                bd3ad104f674fe80afa111ac95dde8ffa40f0a44e0d2c7b376198d617c4236a8
field reflector              37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field soneso-agent-wallet    9fe6b9368a53b1b58273f9b192d0678e891cc1a42a521b8f489c632b3d1412a4
field streampay              ca2fe53f6774f41a77d78498139cfb422364eb5e2214d6ffdc050710a08b0439
field trustless-work         37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field xoxno-lending          6bd34d41be3c8dbfb3dbaef8b0d1d89ad59ca58940701054e585faa63a8a787c
```

(axelar, reflector and trustless-work share a digest because each
produces `[]`.)

Expected values at v0.6.0 (the committed, redacted files):

```
field allbridge-core         ebb6b8debd5e5491bc7923be5b5cdbcff998a0e52cb037e931ac7aeb26ce4e15
field axelar-stellar         37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field blend-v2               1c36c11abe11e48887c004b79b8f674b7fe1596514f137055b6484c4d8e383b6
field comet                  0bb60a8a624bfefd405d58fce73b34116e98036402315bdd95e1eac0f6425e75
field defindex-strategies    cf44a758b8c12095e5fb05e1eb3068a66f0a0acfb49f4bf5ea887cf072d66a66
field mux                    3080fa2fb373f26aabb5fbc9b8dcc7f5edc925fe1d23893f92dfd82df62d8123
field nethermind-private-payments 35afadfdc03be95193363c84b98fe88bc26a98d9d6cb36d2d3bdb3b9bd17a937
field oz-stellar-contracts   bb5e483eaed2fa6a6582bb37f7d56aca246241bfef7ff1db6a36afeaf2395f6f
field phoenix                2daf7051bb4242e44bad4f012e41f911a513099c5880e76dd749c8993aec62de
field reflector              37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field soneso-agent-wallet    6860a1a061fb854e043bf8491a6b2e1a2bc099223beab655355e48b131082d6f
field streampay              3d5583b6d7a6e259c87076e16b61ef613432ee736b0db0cb6c5e428879a6f67f
field trustless-work         45af79f14a61347c7db7d88e386f73730d7baf05adb786403df9c5af7fef2e44
field xoxno-lending          1c5428bf27c66a6ac87be2a7b2b5e8d6a63c142faa7a4b7498ea812c90cc1479
```

(axelar and reflector still produce `[]`.)

Expected values after v0.6.0 (unreleased; the committed, redacted files):

```
field allbridge-core         ebb6b8debd5e5491bc7923be5b5cdbcff998a0e52cb037e931ac7aeb26ce4e15
field axelar-stellar         37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field blend-v2               4eb13db5c16918bdc3bcc72f692b6e82c82e5c40d047c6896f75484068c897a9
field comet                  0bb60a8a624bfefd405d58fce73b34116e98036402315bdd95e1eac0f6425e75
field defindex-strategies    cf44a758b8c12095e5fb05e1eb3068a66f0a0acfb49f4bf5ea887cf072d66a66
field mux                    d7df477d8676928e30fabadb75958f43af2c2c71a3e01a646c42a1bb619e7005
field nethermind-private-payments 24c97b272cc77284ce0a386b609f35b1553d038808198964a4d0d5d971dda462
field oz-stellar-contracts   712041450fab2ca06c455c3d24931b4d98b6b465990eb86b2c416b7021cf31c1
field phoenix                e078cd712b624e5e6817ab2f03b1d7ef63525916879543fb3da236f7bbe05cc5
field reflector              37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570
field soneso-agent-wallet    6860a1a061fb854e043bf8491a6b2e1a2bc099223beab655355e48b131082d6f
field streampay              0bcf531692603fc46011aa3ab662479630ec40a913f03c9f7d20a9a9b37ad04e
field trustless-work         45af79f14a61347c7db7d88e386f73730d7baf05adb786403df9c5af7fef2e44
field xoxno-lending          fad05cd897805836a121f9db335b704b896dfd91629b429f3866ec12aa62147e
```

The findings are the same as at v0.6.0: every finding keeps its file,
line, rule, severity, confidence and message, and the withheld rows are
the same rows. Seven digests moved because `node_id` and the witness
steps changed for functions that nest control flow inside a statement,
which now gets CFG nodes of its own.

The committed `streampay.findings.json` has one finding withheld pending
disclosure: its two sinks keep their rule, severity and confidence, but
their location, symbol, message and witness are replaced. A fresh run of
`scripts/soroban-field.sh` regenerates the unredacted file, whose digest
will not match the streampay line above until the redaction is lifted.
`mux.findings.json` has one more finding withheld the same way, moved to
the end of the file; the mux line above is the redacted file's digest.
From v0.6.0 the same applies to two sinks in `phoenix.findings.json`
(newly visible once `impl Trait for Contract` entrypoints were
analysed), and every withheld sink sits at the end of its repo's file.
The v0.6.0 verdicts are in `classification-0.6.tsv`, where withheld rows
keep only their rule, severity, confidence and verdict;
`classification.tsv` is the v0.5 run, kept as published.
