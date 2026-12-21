#![no_std]
use soroban_kit::storage;
use soroban_sdk::{contract, contractimpl, Address, Env};

fn save_local(env: &Env, v: u32) {
    env.storage().instance().set(&0u32, &v);
}

#[contract]
pub struct C;

#[contractimpl]
impl C {
    // Writes through a storage wrapper from another crate, with no auth:
    // EPIC cannot see into it, so it may write. Reported, inconclusive.
    pub fn initialize(env: Env, admin: Address) {
        storage::set::<u32, Address>(&env, &0, &admin);
    }

    // The same wrapper behind auth: clean.
    pub fn set_guarded(env: Env, admin: Address, v: u32) {
        admin.require_auth();
        storage::set::<u32, u32>(&env, &1, &v);
    }

    // A wrapper read, and a write-like name that is not handed `env`: clean.
    pub fn read_only(env: Env, v: u32) -> u32 {
        let x: u32 = storage::get::<u32, u32>(&env, &1).unwrap_or(0);
        let _ = math::insert_sorted(x, v);
        x
    }

    // Delegates the whole entrypoint to a library implementation of the
    // same name, which owns its auth: not a storage wrapper. Clean.
    pub fn set_fee(e: Env, v: u32) {
        oracle_base::Base::set_fee(&e, v);
    }

    // A same-crate helper is followed as before: Asserted.
    pub fn local(env: Env, v: u32) {
        save_local(&env, v);
    }
}
