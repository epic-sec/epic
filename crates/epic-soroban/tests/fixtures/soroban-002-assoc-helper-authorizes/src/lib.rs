use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct C;

/// Safe, tricky (helper): the incoming admin authorizes inside an
/// associated fn reached through `Self::`. Expected: no findings.
#[contractimpl]
impl C {
    fn check(who: &Address) {
        who.require_auth();
    }

    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        Self::check(&new_admin);
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
