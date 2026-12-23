use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// A harness contract reached only through a `#![cfg(test)]` crate root.
/// It is never deployed. Expected: no entrypoint, no finding.
#[contract]
pub struct Harness;

#[contractimpl]
impl Harness {
    pub fn configure(env: Env, value: u32) {
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "value"), &value);
    }
}
