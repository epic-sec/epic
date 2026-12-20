use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct Admin;

/// Real deployable submodule reached through `pub mod admin;`. Unguarded
/// write -- the one finding this fixture expects.
#[contractimpl]
impl Admin {
    pub fn rotate(env: Env, new_admin: Address) {
        let _ = &new_admin;
        env.storage().instance().set(&Symbol::new(&env, "admin"), &new_admin);
    }
}
