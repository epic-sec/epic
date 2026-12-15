# EPIC-SOROBAN-001: State Write or Transfer Without Authorization

**Command:** `epic soroban-audit` · **Severity:** Critical (`__constructor`: Info) · **SARIF level:** error

## Description
Flags a storage write (`env.storage().{instance,persistent,temporary}()
.set/.remove`) or token `.transfer(..)` in a `#[contractimpl]` entrypoint
that is reachable, on some completing path, without passing a
`require_auth`/`require_auth_for_args` call.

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

- **`Self::f` helpers are not followed by 001.** 001 resolves only free
  helpers (`f(..)`, `module::f(..)`). An auth check inside an associated
  fn reached as `Self::check(..)` is not credited, so the write is still
  reported. 002 does follow `Self::f`; extending 001 changes its eval
  numbers and is deferred.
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
  behind it can never be part of a deployed contract. Any other feature,
  as in `cfg(any(test, feature = "admin-tools"))`, is analysed: it is
  compiled into any build that enables it.
- Loop bodies and closures are opaque to the CFG. Auth inside them is
  never credited (002 reports INCONCLUSIVE instead).
