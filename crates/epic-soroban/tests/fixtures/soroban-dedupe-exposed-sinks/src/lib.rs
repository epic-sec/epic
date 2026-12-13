use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// Regression fixture for Deliverable 1 item (d). The helper has two
/// unguarded writes of the same kind, and both surface at the entrypoint's
/// single call-site line via `exposed_sinks` -- two diagnostics with
/// identical rule, function, location and message, indistinguishable to a
/// reader. Expected: exactly 1 finding, not 2.
#[contract]
pub struct Counter;

#[contractimpl]
impl Counter {
    pub fn bump(env: Env) {
        write_two(&env);
    }
}

pub fn write_two(env: &Env) {
    env.storage().instance().set(&Symbol::new(env, "a"), &1u32);
    env.storage().instance().set(&Symbol::new(env, "b"), &2u32);
}
