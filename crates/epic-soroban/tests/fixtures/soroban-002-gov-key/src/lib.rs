use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Gov,
}

/// The governance slot, keyed by an enum variant, is replaced while only
/// the current governance address authorizes. Expected: 1 Asserted
/// EPIC-SOROBAN-002 finding.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_gov(env: Env, new_gov: Address) {
        let gov: Address = env.storage().instance().get(&DataKey::Gov).unwrap();
        gov.require_auth();
        env.storage().instance().set(&DataKey::Gov, &new_gov);
    }
}
