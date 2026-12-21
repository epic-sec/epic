use soroban_sdk::{contract, contractimpl, symbol_short, Env};

#[contract]
pub struct NativeHarness;

#[contractimpl]
impl NativeHarness {
    pub fn debug_set(env: Env, v: u32) {
        env.storage().instance().set(&symbol_short!("D"), &v);
    }
}
