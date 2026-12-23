use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// A test-harness crate under the workspace's `tests/` directory: reported
/// as INFO (never deployed), not as a bypass.
#[contract]
pub struct Harness;

#[contractimpl]
impl Harness {
    pub fn seed(env: Env, value: u32) {
        env.storage().instance().set(&Symbol::new(&env, "seed"), &value);
    }
}
