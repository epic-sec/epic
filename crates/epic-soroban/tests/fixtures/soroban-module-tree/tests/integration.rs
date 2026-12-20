use soroban_sdk::{contract, contractimpl, Env, Symbol};

#[contract]
pub struct Harness;

#[contractimpl]
impl Harness {
    pub fn seed(env: Env, amount: i128) {
        env.storage().instance().set(&Symbol::new(&env, "x"), &amount);
    }
}
