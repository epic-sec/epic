use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// Regression fixture for review finding #1, false-negative direction.
/// The sink lives inside a helper reached through a `let` binding, so the
/// call site was never recorded and `exposed_sinks` -- which is only
/// harvested from `helper_call_sites` -- never saw the helper's own
/// unguarded write.
/// Expected: EPIC-SOROBAN-001 fires. No auth anywhere on the path.
#[contract]
pub struct Counter;

#[contractimpl]
impl Counter {
    pub fn bump(env: Env) -> u32 {
        let next = write_it(&env);
        next
    }
}

pub fn write_it(env: &Env) -> u32 {
    let mut count: u32 = env
        .storage()
        .persistent()
        .get(&Symbol::new(env, "count"))
        .unwrap_or_default();
    count += 1;
    env.storage()
        .persistent()
        .set(&Symbol::new(env, "count"), &count);
    count
}
