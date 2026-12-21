#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Env};

// Native-only tooling: never in the wasm build, so never deployed.
#[cfg(not(target_family = "wasm"))]
pub mod native;

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    // Deployed and unguarded: stays Critical.
    pub fn open(env: Env, v: u32) {
        env.storage().instance().set(&symbol_short!("V"), &v);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn native_only(env: Env, v: u32) {
        env.storage().instance().set(&symbol_short!("N"), &v);
    }
}
