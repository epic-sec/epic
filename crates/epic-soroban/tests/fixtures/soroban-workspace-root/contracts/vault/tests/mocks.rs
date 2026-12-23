use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// An integration-test mock in the crate's `tests/` directory. It is not a
/// module of the crate and is never deployed. Expected: no finding, also
/// when the audit starts at the workspace root.
#[contract]
pub struct MockOracle;

#[contractimpl]
impl MockOracle {
    pub fn set_price(env: Env, price: i128) {
        env.storage().instance().set(&Symbol::new(&env, "price"), &price);
    }
}
