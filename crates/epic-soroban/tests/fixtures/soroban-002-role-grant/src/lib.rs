use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Symbol};

#[contracttype]
pub enum DataKey {
    Admin,
    Minter,
}

/// Third-party role grants: the admin authorizes, and the address written
/// is a *different* role's holder. The admin's own slot never changes, so
/// this is a grant by the admin, not a replacement of the admin. Expected:
/// no EPIC-SOROBAN-002 findings.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_minter(env: Env, minter: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::Minter, &minter);
    }

    pub fn add_minter(env: Env, minter: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage()
            .persistent()
            .set(&Symbol::new(&env, "minter"), &minter);
    }
}
