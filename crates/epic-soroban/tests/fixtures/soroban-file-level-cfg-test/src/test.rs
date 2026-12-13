#![cfg(test)]

use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// Regression fixture for leak #11: a file-level `#![cfg(test)]` inner
/// attribute is a different construct from an outer `#[cfg(test)]` on a
/// single item, and `EntrypointVisitor` inspected neither. This mock token
/// contract exists only for the crate's own tests and is never deployed,
/// but its `#[contractimpl]` block was analyzed as a real entrypoint --
/// the single false positive at privacy-pools/contract/src/test.rs:22.
/// Expected: contributes no entrypoint and no finding.
#[contract]
pub struct MockToken;

#[contractimpl]
impl MockToken {
    pub fn mint_unchecked(env: Env, amount: i128) {
        env.storage()
            .instance()
            .set(&Symbol::new(&env, "supply"), &amount);
    }
}
