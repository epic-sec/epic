use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Probe for review finding #2: `compile_if` returns `merge_id` as the
/// live continuation even when both branches already exited, so nothing
/// ever links to it. `analyze_helper` then pushes that predecessor-less
/// node onto `exit_nodes` as a *normal* exit, where no auth node can
/// dominate it, and the helper is misclassified `NotAGuard`.
///
/// `ensure_auth` authenticates and returns on one branch and panics on the
/// other, so every completing execution through it calls `require_auth`
/// (Soroban rolls the invocation back on the panic path).
/// Expected: clean.
#[contract]
pub struct Admin;

#[contractimpl]
impl Admin {
    pub fn set_value(env: Env, user: Address, allowed: bool, v: i128) {
        ensure_auth(&user, allowed);
        env.storage().instance().set(&Symbol::new(&env, "v"), &v);
    }
}

pub fn ensure_auth(user: &Address, allowed: bool) {
    if allowed {
        user.require_auth();
        return;
    } else {
        panic!("denied");
    }
}
