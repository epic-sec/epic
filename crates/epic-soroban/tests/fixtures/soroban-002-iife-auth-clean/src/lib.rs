use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Clean: the incoming admin's `require_auth` is in a closure that is
/// called on the spot, so it always runs. Expected: no finding.
#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        (|| {
            new_admin.require_auth();
        })();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
