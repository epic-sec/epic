use access::Gate;
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Fee,
    Rate,
    Cap,
    Open,
}

/// Rule 001, guards two calls deep (FP-DEEP, docs/soroban-field-corpus.md).
/// Each entrypoint delegates to a one-hop helper whose auth is one call
/// further down:
/// - `set_fee`: helper -> free `require_admin()` -> `require_auth`.
///   v0.5 stopped at one hop and reported INCONCLUSIVE. Expected: clean.
/// - `set_rate`: helper -> same-crate `Admin::require_exist_auth()`.
///   `Type::f` was never resolved, so the write read as an Asserted
///   bypass. Expected: clean.
/// - `set_cap`: helper -> `Gate::require_exist_auth()` from another crate,
///   which EPIC cannot see. Asserted before. Expected: INCONCLUSIVE.
/// - `set_open`: helper with no auth anywhere. Expected: still Asserted.
pub struct Admin;

impl Admin {
    pub fn require_exist_auth(env: &Env) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
    }
}

fn require_admin(env: &Env) {
    let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
    admin.require_auth();
}

mod policy {
    use super::*;

    pub fn set_fee(env: &Env, fee: i128) {
        super::require_admin(env);
        env.storage().instance().set(&DataKey::Fee, &fee);
    }
}

fn set_rate_impl(env: &Env, rate: i128) {
    Admin::require_exist_auth(env);
    env.storage().instance().set(&DataKey::Rate, &rate);
}

fn set_cap_impl(env: &Env, cap: i128) {
    Gate::require_exist_auth(env);
    env.storage().instance().set(&DataKey::Cap, &cap);
}

fn set_open_impl(env: &Env, open: bool) {
    env.storage().instance().set(&DataKey::Open, &open);
}

#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_fee(env: Env, fee: i128) {
        policy::set_fee(&env, fee)
    }

    pub fn set_rate(env: Env, rate: i128) {
        set_rate_impl(&env, rate)
    }

    pub fn set_cap(env: Env, cap: i128) {
        set_cap_impl(&env, cap)
    }

    pub fn set_open(env: Env, open: bool) {
        set_open_impl(&env, open)
    }
}
