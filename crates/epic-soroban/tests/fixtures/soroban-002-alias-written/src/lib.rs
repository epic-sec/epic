use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Vulnerable, tricky (alias): the parameter is written through a typed
/// `let` clone, so the written value is not syntactically `new_admin`.
/// Expected: one EPIC-SOROBAN-002 finding, Asserted.
#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let candidate: Address = new_admin.clone();
        env.storage().instance().set(&DataKey::Admin, &candidate);
    }
}
