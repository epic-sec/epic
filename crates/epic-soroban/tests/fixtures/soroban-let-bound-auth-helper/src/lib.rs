use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Regression fixture for review finding #1, false-positive direction.
/// `scan_helper_calls` was only reached under
/// `if let syn::Stmt::Expr(e, _) = stmt`, and a `let` is
/// `syn::Stmt::Local`, so the auth helper bound below was never seen --
/// the handler read as unauthenticated and the write was reported as an
/// Asserted Critical require_auth bypass.
/// Expected: clean. `read_and_auth` always calls `require_auth`.
#[contract]
pub struct Bank;

#[contractimpl]
impl Bank {
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let balance = read_and_auth(&env, &user);
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "bal"), &(balance - amount));
    }
}

pub fn read_and_auth(env: &Env, user: &Address) -> i128 {
    user.require_auth();
    env.storage()
        .instance()
        .get(&Symbol::new(env, "bal"))
        .unwrap_or(0)
}
