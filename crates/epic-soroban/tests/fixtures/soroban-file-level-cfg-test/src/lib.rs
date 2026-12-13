use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// The real contract: authenticates before writing, so it is clean.
/// Paired with `test.rs`, a file-level `#![cfg(test)]` mock.
#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn set_owner(env: Env, caller: Address, owner: Address) {
        caller.require_auth();
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "owner"), &owner);
    }
}
