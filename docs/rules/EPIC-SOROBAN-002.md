# EPIC-SOROBAN-002: Authorization on the Wrong Address

**Command:** `epic soroban-audit` · **Severity:** Medium · **SARIF level:** warning

## Description
Flags a Soroban entrypoint that replaces an admin slot (admin, owner,
governance, authority) with a
caller-supplied `Address` while the only authorization on the path is of a
*different* address. EPIC-SOROBAN-001 asks whether any `require_auth`
guards a write; this asks whether the right one does.

The canonical case is admin rotation: `set_admin` authorizes the outgoing
admin but never `new_admin` (CoinFabrik scout-audit's
`missing-new-admin-auth`).

## Threat Model
The outgoing admin consented, so this is not an open door the way 001 is.
The risk is that the new holder never proves control of the address. One
typo, a wrong paste or a front-end bug installs an address nobody holds,
and admin control is gone for good. Requiring `new_admin.require_auth()`
is the on-chain form of a two-step ownership transfer.

## Vulnerable Example
```rust
pub fn set_admin(env: Env, new_admin: Address) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
    admin.require_auth();
    env.storage().instance().set(&DataKey::Admin, &new_admin); // new_admin never signed
}
```

## Safe Example
```rust
pub fn set_admin(env: Env, new_admin: Address) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
    admin.require_auth();
    new_admin.require_auth();
    env.storage().instance().set(&DataKey::Admin, &new_admin);
}
```

## What is followed
- **Aliases:** `let c: Address = new_admin.clone();` then `.set(.., &c)` is
  a write of `new_admin`. `c.require_auth()` likewise authorizes it.
- **One-hop helpers:** a free fn or `Self::f` that stores the parameter it
  was handed (`write_administrator(&e, &new_admin)`), or authorizes it on
  every completing path (`Self::check(&new_admin)`), counts at the call
  site.
- **Paths:** the authorization must be on every completing path to the
  write. `if confirm { new_admin.require_auth(); }` does not count, and
  neither does a literal `if false { .. }`. An authorization later in the
  same invocation does count, because a failed auth reverts every earlier
  write.

## Scope and limits
- Only entrypoint parameters typed `Address`/`&Address`, written as the
  **value** of a storage `.set`. A key alone is not a role assignment:
  crediting `to`'s balance needs no consent from `to`. Addresses inside a
  struct literal (`Offer { seller, .. }`) are not followed.
- Reported only when another authorization does guard the write. With no
  authorization at all, the write is 001's finding and is not reported
  twice.
- `__constructor` is skipped. It runs once at deployment (see 001).
- **INCONCLUSIVE, never a guess:** if the address's `require_auth` sits
  where the CFG cannot place it (a closure or loop body), or the address is
  handed to a call that could not be followed (an unresolved or ambiguous
  helper, a second hop), the finding is INCONCLUSIVE and carries no
  witness.
- **Only admin slots.** A write is reported only when it replaces the
  contract's admin slot. The check is a token match on the key name:
  1. Take the key's name: the last `::` segment (`DataKey::Admin` gives
     `Admin`), a string literal (`Symbol::new(&env, "admin")`), or what a
     local key was bound to (`let key = DataKey::Admin;`).
  2. Split it on `_`, other punctuation and CamelCase into lowercase
     tokens (`CONTRACT_OWNER` gives `contract`, `owner`; `MintAuthority`
     gives `mint`, `authority`).
  3. It is an admin slot if a token is exactly `admin`, `owner`, `gov`,
     `governor`, `governance` or `authority`, **and** every token in
     front of the first such token is a neutral qualifier: `new`,
     `pending`, `proposed`, `current` or `contract`.

  | Admin slot | Not an admin slot |
  |---|---|
  | `Admin`, `OWNER`, `DataKey::Admin`, `NewOwner`, `PendingAdmin`, `CONTRACT_OWNER`, `Gov`, `GOVERNOR`, `Governance`, `Authority` | `MintAuthority`, `FeeOwner`, `PoolAdmin` (a sub-role in front), `Minter`, `Administrator`, `Governed` (no exact token) |

  A third-party role grant, such as the admin installing a minter
  (`set_minter`, `add_minter`), changes someone else's role, not the
  authorizer's, and is **not** reported. Neither is replacing a sub-role
  such as `MintAuthority`, even by its own holder. A role slot named
  otherwise (`Manager`, `Administrator`) or behind an unlisted qualifier
  is missed.
- **Unreadable key, INCONCLUSIVE.** If the key cannot be read (an
  inline `symbol_short!(..)`, a tuple key), whether the write replaces a
  role or grants one cannot be told, so the finding is INCONCLUSIVE.

## CI
002 is Medium, below `soroban-audit`'s default `--fail-on high`. A
finding is printed but does not fail the run. For stricter CI that blocks
on it, use:

```bash
epic soroban-audit ./my-contract --fail-on medium
```

## Known limitations
See [EPIC-SOROBAN-001 § Known limitations](EPIC-SOROBAN-001.md#known-limitations)
for the ones shared across the Soroban frontend: `Self::f` not followed by
001, a `#[cfg(test)] pub fn` in a `#[contractimpl]` block still counted
as an entrypoint, typed storage aliases missed, and the `testutils`
rationale. Specific to 002: the admin-slot name match above, addresses
inside struct literals, and a single hop into helpers.

## Output
Asserted findings carry a witness: the CFG route from entry through the
write to a normal exit that never passes an authorization of the stored
address. In SARIF it is emitted as a `codeFlow`.

## Evaluation
Measured against `scout-audit@7d92dc8` `missing-new-admin-auth` (Asserted
in 6/6 vulnerable and 0/4 remediated cases) and `soroban-examples@03d42aa`
(2 findings, both true positives). See `docs/soroban-eval.md`.
