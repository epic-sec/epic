use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Vulnerable: `new_admin` authorizes on one branch only. Expected: one
/// EPIC-SOROBAN-002 finding, Asserted.
#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address, confirm: bool) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if confirm {
            new_admin.require_auth();
        }
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
