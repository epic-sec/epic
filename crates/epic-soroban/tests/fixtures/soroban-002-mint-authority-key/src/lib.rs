use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    MintAuthority,
}

/// `MintAuthority` names a sub-role (minting), not the contract's admin:
/// `Mint` in front of `Authority` scopes it. Replacing it is not an admin
/// handover, even when the current holder is the one who authorizes.
/// Expected: no EPIC-SOROBAN-002 findings.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_mint_authority(env: Env, new_mint_authority: Address) {
        let current: Address = env.storage().instance().get(&DataKey::MintAuthority).unwrap();
        current.require_auth();
        env.storage()
            .instance()
            .set(&DataKey::MintAuthority, &new_mint_authority);
    }
}
