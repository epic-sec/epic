use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// D1 review: `cfg(any(test, feature = "x"))` is compiled into a non-test
/// build whenever `x` is on, so it is not test-only. `testutils` is the
/// exception: soroban-sdk's testutils feature does not build for wasm, so
/// nothing behind it can be deployed. Expected: 1 finding, in `admin_set`.
#[contract]
pub struct C;

#[cfg(any(test, feature = "admin-tools"))]
#[contractimpl]
impl C {
    pub fn admin_set(env: Env, v: u32) {
        env.storage().instance().set(&Symbol::new(&env, "v"), &v);
    }
}

#[cfg(any(test, feature = "testutils"))]
#[contractimpl]
impl C {
    pub fn test_set(env: Env, v: u32) {
        env.storage().instance().set(&Symbol::new(&env, "w"), &v);
    }
}
