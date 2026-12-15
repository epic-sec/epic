use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

/// The slot is named by an inline macro the IR cannot read, so whether
/// this replaces the admin or grants some other role cannot be told.
/// Expected: 1 INCONCLUSIVE EPIC-SOROBAN-002 finding, never a guess.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&symbol_short!("admin"), &new_admin);
    }
}
