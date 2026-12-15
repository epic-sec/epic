use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const CONTRACT_OWNER: Symbol = symbol_short!("C_OWNER");

/// `CONTRACT_OWNER` is the contract's own owner slot: `CONTRACT` is a
/// neutral qualifier, not a sub-role. Replaced while only the outgoing
/// owner authorizes. Expected: 1 Asserted EPIC-SOROBAN-002 finding.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn transfer_ownership(env: Env, new_owner: Address) {
        let owner: Address = env.storage().instance().get(&CONTRACT_OWNER).unwrap();
        owner.require_auth();
        env.storage().instance().set(&CONTRACT_OWNER, &new_owner);
    }
}
