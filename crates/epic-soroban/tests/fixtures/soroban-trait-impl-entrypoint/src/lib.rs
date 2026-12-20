use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Trait-impl entrypoint. Soroban exports every function of a
/// `#[contractimpl] impl Trait for Contract` block, yet trait methods carry
/// no `pub` -- their visibility is inherited. v0.5 required `Visibility::
/// Public`, so these entrypoints were invisible and the unguarded write
/// below went unanalyzed (the trait-impl recall gap, docs/soroban-field-
/// corpus.md).
///
/// `set_owner` takes a caller-supplied address and writes it to the `owner`
/// slot with no `require_auth` on any path.
/// Expected: EPIC-SOROBAN-001 fires (Asserted).
pub trait LifecycleTrait {
    fn set_owner(env: Env, owner: Address);
}

#[contract]
pub struct Contract;

#[contractimpl]
impl LifecycleTrait for Contract {
    fn set_owner(env: Env, owner: Address) {
        let _ = &owner;
        env.storage().instance().set(&Symbol::new(&env, "owner"), &owner);
    }
}
