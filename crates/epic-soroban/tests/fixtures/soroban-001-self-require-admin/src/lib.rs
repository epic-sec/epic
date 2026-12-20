use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Fee,
}

#[contract]
pub struct C;

/// Rule 001 with a `Self::`-associated auth guard. `set_fee` is guarded by
/// `Self::require_admin`, an associated fn reached through `Self::` that
/// calls `admin.require_auth()`. v0.5 only resolved free-fn (`f()`,
/// `m::f()`) helpers, so every `Self::require_admin()`-style guard was
/// invisible and the guarded write read as a bypass (FP-ASSOC, 55 of the
/// field corpus's false positives, docs/soroban-field-corpus.md).
/// Expected: no EPIC-SOROBAN-001 finding.
#[contractimpl]
impl C {
    fn require_admin(env: &Env) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
    }

    pub fn set_fee(env: Env, fee: i128) {
        Self::require_admin(&env);
        env.storage().instance().set(&DataKey::Fee, &fee);
    }
}
