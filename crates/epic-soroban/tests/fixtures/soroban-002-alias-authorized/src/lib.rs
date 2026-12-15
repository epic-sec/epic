use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Safe, tricky (alias): the incoming admin authorizes through a typed
/// `let` clone of the parameter. Expected: no findings.
#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let incoming: Address = new_admin.clone();
        incoming.require_auth();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
