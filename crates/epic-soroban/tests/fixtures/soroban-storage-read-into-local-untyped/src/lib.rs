use soroban_sdk::{contract, contractimpl, Address, Env, Map, Symbol};

/// Review finding #4: a storage *read* bound to an untyped local, mutated
/// in memory, then written back. `balances.set(..)` touches only the local
/// map; only the `env.storage()` write-back is a storage write.
///
/// Expected: exactly 1 finding, on the write-back.

#[contract]
pub struct Token;

#[contractimpl]
impl Token {
    pub fn credit(env: Env, to: Address, amount: i128) {
        let mut balances = env.storage().instance().get(&Symbol::new(&env, "b")).unwrap();
        balances.set(to, amount);
        env.storage().instance().set(&Symbol::new(&env, "b"), &balances);
    }
}
