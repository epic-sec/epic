#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    ProposedAdmin,
}

#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn propose_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::ProposedAdmin, &new_admin);
    }

    // The accepting address is a parameter, checked against the stored
    // nominee and then authorized.
    pub fn accept_admin(env: Env, new_admin: Address) {
        new_admin.require_auth();
        let proposed: Option<Address> = env.storage().instance().get(&DataKey::ProposedAdmin);
        if proposed != Some(new_admin.clone()) {
            panic!("not the nominee");
        }
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
