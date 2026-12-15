use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const OWNER: Symbol = symbol_short!("OWNER");

/// Self-replacement: the current owner authorizes, and the write replaces
/// the owner slot itself -- keyed through a `const`, not an enum variant.
/// Expected: 1 Asserted EPIC-SOROBAN-002 finding.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn transfer_ownership(env: Env, new_owner: Address) {
        let owner: Address = env.storage().instance().get(&OWNER).unwrap();
        owner.require_auth();
        env.storage().instance().set(&OWNER, &new_owner);
    }
}
