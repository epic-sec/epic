use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Inconclusive: the incoming admin's `require_auth` sits inside a closure
/// handed to another call, so whether it runs cannot be told. Never a
/// guess either way. Expected: one EPIC-SOROBAN-002 finding, Inconclusive.
#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        Some(()).map(|_| {
            new_admin.require_auth();
        });
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
