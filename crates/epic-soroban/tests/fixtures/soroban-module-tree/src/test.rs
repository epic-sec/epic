use soroban_sdk::{contract, contractimpl, Env, Symbol};

#[contract]
pub struct MockToken;

#[contractimpl]
impl MockToken {
    pub fn mint_unchecked(env: Env, amount: i128) {
        env.storage().instance().set(&Symbol::new(&env, "supply"), &amount);
    }
}
