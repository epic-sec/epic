# EPIC-SOROBAN-001: State Write or Transfer Without Authorization

**Command:** `epic soroban-audit` · **Severity:** Critical (`__constructor`: Info) · **SARIF level:** error

## Description
Flags a storage write (`env.storage().{instance,persistent,temporary}()
.set/.remove/.update/.try_update`) or token `.transfer(..)` in a
`#[contractimpl]` entrypoint
that is reachable, on some completing path, without passing a
`require_auth`/`require_auth_for_args` call.

Four more token calls are sinks when they spend **this contract's**
authority:

| Call | Reported when |
|---|---|
| `transfer_from(&spender, &from, &to, &amount)` | `spender` is the contract: it spends an allowance a user granted it |
| `burn(&from, &amount)`, `burn_from(&spender, &from, &amount)` | the first address is the contract |
| `approve(&from, &spender, &amount, &expiry)` | `from` is the contract: it opens its own balance to a spender |
| `mint(&to, &amount)` | always: the token admin signs, which is this contract wherever it issues the token |

"The contract" means `env.current_contract_address()` or a local bound
to it. With any other address in that position the token contract itself
runs `require_auth` on it, so the call cannot happen without that
signature and nothing is reported.

## Threat Model
Every `pub fn` in a `#[contractimpl]` block is callable by anyone. If a
write is reachable on a path with no authorization, anyone can make it:
overwrite the admin, mint balances, move funds.

## Vulnerable Example
```rust
pub fn set_admin(env: Env, new_admin: Address) {
    env.storage().instance().set(&DataKey::Admin, &new_admin); // nobody authorized
}
```

## Safe Example
```rust
pub fn set_admin(env: Env, new_admin: Address) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
    admin.require_auth();
    env.storage().instance().set(&DataKey::Admin, &new_admin);
}
```
(Whether `new_admin` should also authorize is `EPIC-SOROBAN-002`.)

## What counts as authorization
- `require_auth` on every completing path to the write, including one
  *after* it in the same invocation: a failed auth reverts every earlier
  write. A `return Err(..)` or a panic is an abort, not a completing path.
- A one-hop same-crate free helper that authorizes on every completing
  path. Deeper chains are INCONCLUSIVE.
- A cryptographic proof check that both **gates** the write (its mismatch
  branch aborts) and **binds** it (the recipient fed the attested leaf).
  This is the Merkle-airdrop pattern, which has no caller to authenticate.

`__constructor` writes are reported at Info as deploy-time only: the host
runs it once at deployment and it is never callable afterward.

## Output
Asserted findings carry a witness, the CFG route that never passes an
authorization (a SARIF `codeFlow`). A route through something that could
not be followed is INCONCLUSIVE, never a guess.

## Known limitations
These apply to the Soroban frontend as a whole (both rules unless noted).

- **Guards are followed two calls deep, and only within the crate.**
  An entrypoint's helper (free fn, `Self::f`, or `Type::f` resolved
  exactly as `Type::f`) is analysed, and so are the calls it makes, for
  their guard status. Anything deeper is INCONCLUSIVE. A call to a
  function outside the crate is not seen; if it is named like an auth
  check (contains `auth`, e.g. `Admin::require_exist_auth`), the write is
  INCONCLUSIVE instead of Asserted. Otherwise it is assumed not to guard.
- **Authorization enforced by another contract is not modelled.** When an
  entrypoint passes `caller` to a cross-contract call and the *callee*
  runs `caller.require_auth()` (streampay's `accept_governor`, via the
  core contract's `admin_apply`), the write after the call is reported.
  Soroban reverts the whole invocation if that inner check fails, so the
  write is guarded, but EPIC cannot see the other contract. Treating every
  cross-contract call that receives an address as a possible guard would
  silence real findings (`token.transfer(&from, ..)` has the same shape),
  so this stays a known false positive.
- **A `#[cfg(test)] pub fn` inside a `#[contractimpl]` block still counts
  as an entrypoint.** Test-only `impl` blocks, `mod`s and files are
  skipped, but a test-only fn in a production block is not.
- **Typed storage aliases are missed.** `let s = env.storage().persistent();
  s.set(..)` is a sink; `let s: Persistent = env.storage().persistent();`
  is not, because the shared `convert_stmt` names an annotated binding
  `destructured`. Fixing it touches the Solana pipeline and needs its own
  sweep re-diff.
- **`cfg(any(test, feature = "testutils"))` counts as test-only.**
  soroban-sdk's `testutils` feature does not build for `wasm32`, so code
  behind it can never be part of a deployed contract. An entrypoint behind
  any other feature that the crate's `Cargo.toml` does not list in
  `[features] default` (as in `cfg(any(test, feature = "testing"))`) is
  still analysed, but its writes are reported as INFO, not Critical: it is
  absent from a default build, and Critical only in a build that turns
  the feature on. The `default = [..]` list is read by hand; a
  workspace-inherited or dotted key reads as no defaults.
- **Merkle verifiers are recognised by name.** A call whose name contains
  `verify` and whose path mentions `merkle` or `proof`, or OZ's
  `verify_and_set_claimed`, is a proof gate. It authorizes only the writes
  bound to the values it verifies, so a misnamed function cannot clear an
  unrelated write; a verifier under another name is missed.
- **Closures.** A write inside a closure is reported. An authorization
  inside a closure counts only when the closure is called on the spot
  (`(|| { .. })()`). In the closure of an `Option`/`Result`/iterator
  method (`map`, `and_then`, `for_each`, ..) it may not run, so it guards
  nothing. In a callback handed to any other function, whether it runs is
  unknown and the finding is INCONCLUSIVE. Macro arguments are treated
  the same way.
- **Loops are one pass.** `break` and `continue` leave the pass; an
  authorization that only a second iteration would reach is not modelled.
