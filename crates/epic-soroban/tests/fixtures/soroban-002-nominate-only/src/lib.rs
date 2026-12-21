#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    PendingAdmin,
}

#[contract]
pub struct C;

#[contractimpl]
impl C {
    // A nomination nothing ever asks the nominee to accept.
    pub fn nominate_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::PendingAdmin, &new_admin);
    }
}
