use soroban_sdk::{contract, contractimpl, Address, Env, Map, Symbol};

/// Pins the shape review finding #4 was about: a storage *read* bound to a
/// local collection, mutated in memory, then written back. The claim was
/// that the storage-alias pass matches the read and so reports the
/// in-memory `balances.set(..)` as a second storage write.
///
/// It is real, but only for an *untyped* `let`. Here the binding carries a
/// type annotation, which makes it `syn::Pat::Type` wrapping
/// `Pat::Ident` -- and `epic_core`'s `convert_stmt` reads only
/// `Pat::Ident`, so it names the binding `"destructured"`. The alias is
/// registered under that wrong name and `balances.set(..)` is never
/// matched. One bug masks the other.
///
/// Expected here: exactly 1 finding, the real write-back. The untyped
/// variant that does produce the spurious extra finding is recorded as a
/// known false positive in docs/soroban-eval.md; it was explicitly out of
/// scope for this phase.

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn credit(env: Env, to: Address, amount: i128) {
        let mut balances: Map<Address, i128> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "b"))
            .unwrap_or(Map::new(&env));
        balances.set(to, amount);
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "b"), &balances);
    }
}
