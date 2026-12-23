use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// The deployable contract: one guarded write, one unguarded.
#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn set_owner(env: Env, caller: Address, owner: Address) {
        caller.require_auth();
        env.storage().instance().set(&Symbol::new(&env, "owner"), &owner);
    }

    // Guarded through `check`, a helper name the sibling crate `registry`
    // also defines (without a check). Each crate is audited on its own, so
    // the call resolves to this crate's helper and nothing is reported.
    pub fn set_fee(env: Env, admin: Address, fee: u32) {
        check(&admin);
        env.storage().instance().set(&Symbol::new(&env, "fee"), &fee);
    }

    pub fn set_limit(env: Env, limit: u32) {
        env.storage().instance().set(&Symbol::new(&env, "limit"), &limit); // !
    }
}

fn check(who: &Address) {
    who.require_auth();
}
