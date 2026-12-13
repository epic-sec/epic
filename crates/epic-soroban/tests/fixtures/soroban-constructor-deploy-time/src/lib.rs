use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Regression fixture for Deliverable 1 item (a) / leak #15.
///
/// `__constructor` writes storage with no `require_auth`. The host invokes
/// it once, atomically with deployment, and it is never callable as an
/// ordinary contract function afterward, so this is not the bypass
/// EPIC-SOROBAN-001 targets -- it must be reported at INFO (deploy-time),
/// not Critical. The ordinary entrypoint below has the same shape and no
/// auth, and must still be Critical, so the fixture pins both directions
/// at once.
#[contract]
pub struct Config;

#[contractimpl]
impl Config {
    pub fn __constructor(env: Env, admin: Address) {
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "admin"), &admin);
    }

    pub fn set_admin(env: Env, admin: Address) {
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "admin"), &admin);
    }
}
