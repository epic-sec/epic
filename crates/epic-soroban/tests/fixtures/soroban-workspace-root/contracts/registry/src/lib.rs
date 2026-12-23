use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// A sibling crate with its own `check`, which authorizes nothing.
#[contract]
pub struct Registry;

#[contractimpl]
impl Registry {
    pub fn register(env: Env, who: Address) {
        who.require_auth();
        check(&who);
        env.storage().instance().set(&Symbol::new(&env, "who"), &who);
    }
}

fn check(_who: &Address) {}
