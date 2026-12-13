use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// Regression fixture for review finding #8. `is_cfg_test` used
/// `parse_args::<syn::Ident>()`, which only matches a lone ident, so
/// `#[cfg(all(test, ..))]` was not recognized. The test fn below shares a
/// name with the production helper `bump_it`, so the helper index saw two
/// and marked the name ambiguous -- the real helper became unresolvable
/// and the finding silently downgraded to Inconclusive. Exactly the
/// `set-contract-storage-4` failure leak #5 was meant to fix.
/// Expected: EPIC-SOROBAN-001 fires, Asserted (not Inconclusive).
#[contract]
pub struct Counter;

#[contractimpl]
impl Counter {
    pub fn bump(env: Env) -> u32 {
        bump_it(&env)
    }
}

pub fn bump_it(env: &Env) -> u32 {
    let mut n: u32 = env
        .storage()
        .persistent()
        .get(&Symbol::new(env, "n"))
        .unwrap_or_default();
    n += 1;
    env.storage().persistent().set(&Symbol::new(env, "n"), &n);
    n
}

#[cfg(all(test, feature = "testutils"))]
mod tests {
    #[test]
    fn bump_it() {
        assert_eq!(1 + 1, 2);
    }
}
