use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Regression fixture for review finding #1. `HelperIndex` only ever
/// contains free functions (`syn::ItemFn`); an inherent associated fn is
/// an `ImplItemFn` and is never indexed. Matching a call on its path's
/// last segment alone therefore let `Self::check(&env)` bind to the
/// unrelated free `check` below -- which does call `require_auth` -- and
/// the genuinely unguarded write in `set_admin` reported clean. A false
/// negative on exactly the pattern this rule exists to catch.
/// Expected: EPIC-SOROBAN-001 fires.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn set_admin(env: Env, new_admin: Address) {
        Self::check(&env);
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "admin"), &new_admin);
    }
}

impl C {
    fn check(_env: &Env) {}
}

pub fn check(env: &Env, who: &Address) {
    let _ = env;
    who.require_auth();
}
