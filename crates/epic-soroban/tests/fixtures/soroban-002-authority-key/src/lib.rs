use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// The authority slot, keyed by a `Symbol::new` literal, is replaced while
/// only the current authority signs. Expected: 1 Asserted EPIC-SOROBAN-002
/// finding.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_authority(env: Env, new_authority: Address) {
        let key = Symbol::new(&env, "Authority");
        let authority: Address = env.storage().instance().get(&key).unwrap();
        authority.require_auth();
        env.storage().instance().set(&key, &new_authority);
    }
}
