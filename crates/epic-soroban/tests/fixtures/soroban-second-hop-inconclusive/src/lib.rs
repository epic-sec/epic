use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Round 2 task 4, fixture (i): the entrypoint calls a one-hop helper
/// (`check`) that has no require_auth of its own. The *only* require_auth
/// lives in `check_inner`, three calls down (`check` -> `check_mid` ->
/// `check_inner`). EPIC follows a helper's calls one level further
/// (FP-DEEP), to `check_mid`, but not to `check_inner` -- so whether the
/// write is guarded is genuinely unknown, not a guess either way.
/// Expected: EPIC-SOROBAN-001 fires with FactConfidence::Inconclusive.
fn check_inner(admin: &Address) {
    admin.require_auth();
}

fn check_mid(admin: &Address) {
    check_inner(admin);
}

fn check(admin: &Address) {
    check_mid(admin);
}

#[contract]
pub struct SecondHop;

#[contractimpl]
impl SecondHop {
    pub fn risky(env: Env, admin: Address, value: u32) {
        check(&admin);
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "value"), &value);
    }
}
