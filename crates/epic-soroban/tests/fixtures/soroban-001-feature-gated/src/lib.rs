use soroban_sdk::{contract, contractimpl, contracttype, Env};

#[contracttype]
pub enum DataKey {
    Seed,
    Oracle,
    Open,
}

/// Rule 001 on entrypoints behind a cargo feature (FP-FEATURE,
/// docs/soroban-field-corpus.md). Every write here is unguarded; what
/// differs is whether the entrypoint exists in a default build.
/// - `seed`: `cfg(any(test, feature = "testing"))`, and `testing` is not a
///   default feature (Cargo.toml). Absent from the deployed contract
///   unless someone builds with it on. Expected: INFO, not Critical.
/// - `set_oracle`: `cfg(feature = "oracle")`, a default feature. Expected:
///   Critical.
/// - `open`: no cfg. Expected: Critical.
#[contract]
pub struct C;

#[cfg(any(test, feature = "testing"))]
#[contractimpl]
impl C {
    pub fn seed(env: Env, v: u32) {
        env.storage().instance().set(&DataKey::Seed, &v);
    }
}

#[contractimpl]
impl C {
    #[cfg(feature = "oracle")]
    pub fn set_oracle(env: Env, v: u32) {
        env.storage().instance().set(&DataKey::Oracle, &v);
    }

    pub fn open(env: Env, v: u32) {
        env.storage().instance().set(&DataKey::Open, &v);
    }
}
