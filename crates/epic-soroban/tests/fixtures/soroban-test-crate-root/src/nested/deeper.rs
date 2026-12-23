use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// Two modules below the test-only root. Expected: no finding.
#[contract]
pub struct Deeper;

#[contractimpl]
impl Deeper {
    pub fn set_flag(env: Env, on: bool) {
        env.storage().instance().set(&Symbol::new(&env, "on"), &on);
    }
}
