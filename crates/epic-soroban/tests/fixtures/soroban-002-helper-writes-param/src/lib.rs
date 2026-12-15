use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

fn write_admin(env: &Env, who: &Address) {
    env.storage().instance().set(&DataKey::Admin, who);
}

/// Vulnerable, tricky (helper): the write lives in a one-hop helper that
/// stores its own parameter. Expected: one EPIC-SOROBAN-002 finding at the
/// call site, Asserted.
#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        write_admin(&env, &new_admin);
    }
}
