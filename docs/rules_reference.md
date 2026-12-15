# EPIC Rules Reference

The rules below are the ones actually wired up in `register_standard_rules`
(`crates/epic-solana/src/rules/mod.rs`) — this list is sourced from that function
directly, not from the set of rule source files on disk (see note at the
bottom).

## EPIC-SEC-001: Missing Program Owner Verification
**Severity**: Critical
**Description**: Mutable state or operations rely on account data without checking the owning program. This allows attackers to pass in forged accounts owned by malicious programs.
**Mitigation**: Add `#[account(owner = ...)]` constraint, use an explicit `require_keys_eq!(account.owner, ...)`, or use an Anchor-validated `Account<'info, T>` type.

## EPIC-SEC-002: Missing Signer Verification
**Severity**: Critical
**Description**: Privileged instructions mutating state must ensure the authority-like account signed the transaction. Findings from this rule carry a witness: the control-flow path from function entry to the flagged write, and, if a check exists, where it sits relative to that path.
**Mitigation**: Add `#[account(signer)]` or use `Signer<'info>`.

## EPIC-SEC-003: Stale State After CPI
**Severity**: Critical
**Description**: Accounts passed to a CPI might be mutated by the callee. Reading from them directly afterwards without reloading can lead to using stale data.
**Mitigation**: Call `account.reload()?` before reading state post-CPI.

## EPIC-SEC-004: PDA Seed Collision
**Severity**: Critical
**Description**: PDA derivations with ambiguous or colliding variable seeds (e.g., dynamically sized variables placed sequentially without delimiters).
**Mitigation**: Ensure safe literal delimiters or fixed-length byte slices between variable PDA seeds.

## EPIC-SEC-005: Arbitrary CPI Target Validation
**Severity**: Critical
**Description**: CPI calls must validate the target program statically or imperatively to prevent calls to arbitrary malicious programs.
**Mitigation**: Use `Program<'info, T>` for static checking or enforce `require_keys_eq` on the target program's key.

## EPIC-SEC-006: Duplicate Mutable Accounts
**Severity**: High
**Description**: Two `Accounts` struct fields of the same program-defined `#[account]` type with no constraint proving they can't be the same pubkey. A caller passing the same account for both can corrupt program state or bypass logic that assumes two distinct accounts. Cleared by either a struct-level `constraint = a.key() != b.key()` or an equivalent early-return guard in the handler body (`if a.key() == b.key() { return Err(..) }`) — a presence check, not a dominance proof. PDA fields are skipped (seeds already make same-type PDAs structurally distinct in the common case; seed collision itself is `EPIC-SEC-004`'s job).
**Mitigation**: Add `constraint = account_a.key() != account_b.key()` to one of the fields, or an equivalent check in the handler.

## EPIC-SEC-007: Unsafe Manual Account Close
**Severity**: Critical
**Description**: An account manually drained of lamports (`**account.lamports.borrow_mut() = 0`) with neither Anchor's `close = <dest>` constraint nor a manual `CLOSED_ACCOUNT_DISCRIMINATOR` write (as a write, or as a read gating the drain on "already closed"). Zeroing lamports — even zeroing all data bytes too — doesn't stop the account from being revived later in the same transaction by refunding its rent before the runtime purges it; only the discriminator sentinel reliably marks it closed. Reasons per-instruction only: a correctly-closed account with no *other* instruction providing a permissionless recovery path if revived is a known false-negative, not covered by this rule (see `benchmarks/sealevel/RESULTS.md`, class 9 note).
**Mitigation**: Prefer `#[account(mut, close = destination)]` over a manual close.

## EPIC-SEC-ARITH: Unchecked Arithmetic on Untrusted Input
**Severity**: Critical
**Description**: Raw `+`/`-`/`*` on a value tracing back to an instruction parameter or account data, with no bound dominating every path reaching it. A bound is a `checked_*`/`saturating_*`/`wrapping_*` call, or a `require!`/`assert!`/hand-written `if` early-return mentioning the value, on every path — and the comparison must resolve to the *exact same field/method path* as the operand to count; a comparison on `x.owner` is never credited as a bound on `x.balance` (see `KNOWN_LIMITATIONS.md` for the measured reason this is required, not optional). Distinguishes `Bypassed` (a bound exists but doesn't dominate — carries a witness path, like `EPIC-SEC-002`) from `NotFound` (no bound anywhere). Loop counters, index computations, `.len()` results, and constants are never candidates — provenance tracing follows a shallow `let`-alias chain (notably `let x = &mut ctx.accounts.y;`) back through its full resolved path, and anything it can't classify this way is left untraced rather than guessed at, which also means it's never credited as a bound for anything else.
**Mitigation**: Use `checked_add`/`checked_sub`/`checked_mul` (or `saturating_*`/`wrapping_*` if that's the intended semantics) instead of a raw operator, or add an unconditional `require!`/`assert!` bound on the value before every use.

## EPIC-SEC-PDA: PDA Derivation and Bump Canonicality
**Severity**: Critical (Warning for a downgraded sub-case)
**Description**: Flags accounts used as a PDA (via `find_program_address`/`create_program_address`, or in a signer-seeds array for `invoke_signed`/`CpiContext::new_with_signer`) that lack a `seeds = [...], bump` derivation constraint, and separately flags caller-supplied (non-canonical) bump values. A manual `.key()` comparison against a `find_program_address` result is downgraded to Warning rather than Critical, since that derivation is unconditionally canonical; a comparison against `create_program_address` stays Critical, since it blindly trusts its bump argument.
**Mitigation**: Use `seeds = [...], bump` in the account constraint, or derive with `find_program_address` and validate against the canonical bump.

## EPIC-SEC-TOKEN: Missing Token Account Constraints
**Severity**: High (mint/authority), Medium (combined)
**Description**: Token accounts missing a declarative `mint` and/or `authority` constraint. This rule reads only the `#[account(...)]` attribute text, `has_one` relationships in the same struct, and existing PDA guard facts — it does not analyze the instruction handler body, so a real but imperative check in the handler is invisible to it. See `KNOWN_LIMITATIONS.md` for a measured false-positive-rate discussion (0 of 10 sampled findings were true positives on their own claim).
**Mitigation**: Add `#[account(token::mint = ...)]` / `#[account(token::authority = ...)]`, or ensure another account exerts a `has_one` constraint over it.


---

## Soroban (`epic soroban-audit`)

These run on Soroban contracts only, from `crates/epic-soroban`.

## EPIC-SOROBAN-001: State Write or Transfer Without Authorization
**Severity**: Critical (`__constructor` writes: Info, deploy-time only)
**Description**: A storage `.set`/`.remove` or token `.transfer` is reachable on a completing path that never calls `require_auth`/`require_auth_for_args` and is not both gated and bound by a proof check. Findings carry a witness path; unfollowable routes are INCONCLUSIVE.
**Mitigation**: Call `require_auth` on the address whose authority the write depends on, on every path to it. See [rules/EPIC-SOROBAN-001.md](rules/EPIC-SOROBAN-001.md).

## EPIC-SOROBAN-002: Authorization on the Wrong Address
**Severity**: Medium
**Description**: The contract's admin slot (a key name token exactly admin, owner, gov, governor, governance or authority, not scoped by a sub-role such as `MintAuthority`) is replaced with a caller-supplied `Address` while the only authorization on the path is of a different address, e.g. `set_admin` authorizing the outgoing admin but never `new_admin`. Third-party role grants (the admin installing a minter) are not reported. Followed through `let` aliases and one-hop helpers. See [rules/EPIC-SOROBAN-002.md](rules/EPIC-SOROBAN-002.md); use `--fail-on medium` to make it fail CI.
**Mitigation**: Call `require_auth` on the stored address too (two-step ownership transfer).

---

## Dead rule files, not registered

`EPIC-SEC-009` (`TokenMintRule`, `crates/epic-solana/src/rules/epic_sec_009.rs`) and
`EPIC-SEC-010` (`VaultAuthorityRule`, `crates/epic-solana/src/rules/epic_sec_010.rs`)
still exist as source files but are commented out in
`register_standard_rules` — superseded by `EPIC-SEC-TOKEN`, which covers the
same mint/authority-constraint ground in one rule. They do not run and do not
produce findings. Left in place pending a decision on whether to delete them.
