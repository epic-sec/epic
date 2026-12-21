use soroban_sdk::{contract, contractimpl, symbol_short, Env};

#[contract]
pub struct Oracle;

#[contractimpl]
impl Oracle {
    pub fn initialize(env: Env, v: u32) {
        env.storage().instance().set(&symbol_short!("V"), &v);
    }
}
