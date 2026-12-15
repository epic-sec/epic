use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Literal `if true` / `if false` branches. Expected: one
/// EPIC-SOROBAN-002 finding on `dead_auth` (its auth can never run), none
/// on `live_auth` (its auth always runs).
#[contractimpl]
impl C {
    pub fn live_auth(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if true {
            new_admin.require_auth();
        }
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }

    pub fn dead_auth(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if false {
            new_admin.require_auth();
        }
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
