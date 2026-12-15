use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Safe: the address written is the one that authorized (a self-service
/// write, e.g. registering yourself). Also: a function with no auth at all
/// is EPIC-SOROBAN-001's finding, and 002 must not report it a second time.
/// Expected: exactly one finding, EPIC-SOROBAN-001 on `unguarded`.
#[contractimpl]
impl C {
    pub fn register(env: Env, user: Address) {
        user.require_auth();
        env.storage().persistent().set(&user, &user);
    }

    pub fn unguarded(env: Env, new_admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
