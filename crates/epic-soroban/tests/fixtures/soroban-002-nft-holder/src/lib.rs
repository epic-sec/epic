use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    /// Who holds the NFT, not who administers the contract.
    Owner,
}

/// Rule 002 on an NFT holder slot (FP-002-HOLDER,
/// docs/soroban-field-corpus.md). `Owner` here is the token's holder.
/// `transfer`, `transfer_from` and `mint` store a recipient who never
/// signs, which is how every Soroban token standard works: receiving a
/// token needs no signature. v0.5 matched `Owner` as an admin slot and
/// reported all three. Expected: no EPIC-SOROBAN-002 finding for them.
///
/// `transfer_ownership` is an admin handoff with the same shape (current
/// owner signs, new owner doesn't). Expected: still EPIC-SOROBAN-002.
#[contract]
pub struct Nft;

fn write_owner(env: &Env, to: &Address) {
    env.storage().persistent().set(&DataKey::Owner, to);
}

#[contractimpl]
impl Nft {
    pub fn transfer(env: Env, from: Address, to: Address, amount: i128) {
        from.require_auth();
        let owner: Address = env.storage().persistent().get(&DataKey::Owner).unwrap();
        assert!(owner == from && amount == 1);
        write_owner(&env, &to);
    }

    pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
        spender.require_auth();
        let owner: Address = env.storage().persistent().get(&DataKey::Owner).unwrap();
        assert!(owner == from && amount == 1);
        env.storage().persistent().set(&DataKey::Owner, &to);
    }

    pub fn mint(env: Env, recipient: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        write_owner(&env, &recipient);
    }

    pub fn transfer_ownership(env: Env, new_owner: Address) {
        let owner: Address = env.storage().persistent().get(&DataKey::Owner).unwrap();
        owner.require_auth();
        env.storage().persistent().set(&DataKey::Owner, &new_owner);
    }
}
