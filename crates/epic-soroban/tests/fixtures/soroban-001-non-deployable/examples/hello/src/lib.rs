#![no_std]
use soroban_sdk::{contract, contractimpl, symbol_short, Env};

#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_price(env: Env, v: u32) {
        env.storage().instance().set(&symbol_short!("P"), &v);
    }
}
