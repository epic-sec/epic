use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const GOVERNOR: Symbol = symbol_short!("GOVERNOR");

/// The governor slot, keyed by a const, is replaced while only the current
/// governor authorizes. Expected: 1 Asserted EPIC-SOROBAN-002 finding.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_governor(env: Env, new_governor: Address) {
        let governor: Address = env.storage().instance().get(&GOVERNOR).unwrap();
        governor.require_auth();
        env.storage().instance().set(&GOVERNOR, &new_governor);
    }
}
