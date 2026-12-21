#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Vec};

fn guard_ret(a: &Address) {
    return a.require_auth();
}

fn guard_plain(a: &Address) {
    a.require_auth();
}

#[contract]
pub struct C;

#[contractimpl]
impl C {
    // Authorized through a helper that `return`s the auth call: clean.
    pub fn set_ret(env: Env, admin: Address, v: u32) {
        guard_ret(&admin);
        env.storage().instance().set(&symbol_short!("V"), &v);
    }

    // The same through a plain helper: clean, as before.
    pub fn set_plain(env: Env, admin: Address, v: u32) {
        guard_plain(&admin);
        env.storage().instance().set(&symbol_short!("V"), &v);
    }

    // An unguarded write inside a loop body: reported.
    pub fn set_loop(env: Env, keys: Vec<u32>) {
        for k in keys.iter() {
            env.storage().persistent().set(&k, &k);
        }
    }

    // Authorized before the loop: clean.
    pub fn set_loop_authed(env: Env, admin: Address, keys: Vec<u32>) {
        admin.require_auth();
        for k in keys.iter() {
            env.storage().persistent().set(&k, &k);
        }
    }

    // Auth only inside the loop body: zero iterations skip it, so the
    // write after the loop is reachable without auth. Reported.
    pub fn auth_in_loop(env: Env, signers: Vec<Address>, v: u32) {
        for s in signers.iter() {
            s.require_auth();
        }
        env.storage().instance().set(&symbol_short!("V"), &v);
    }

    // `loop` runs its body at least once: the auth always precedes the
    // write. Clean.
    pub fn auth_in_loop_once(env: Env, admin: Address, v: u32) {
        loop {
            admin.require_auth();
            break;
        }
        env.storage().instance().set(&symbol_short!("V"), &v);
    }
}
