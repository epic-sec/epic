use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

/// Module-tree discovery. v0.5 walked every `.rs` file in the folder, so
/// `#[cfg(test)] mod` files, in-crate `tests/` dirs, and orphan/WIP files
/// were all analyzed -- the FP-TESTCFG, FP-TESTDIR and spurious-INCOMPLETE
/// gaps (docs/soroban-field-corpus.md). Walking the module tree from the
/// crate root reaches only deployable code.
///
/// `admin` module is a real, non-test submodule with an unguarded write:
/// it MUST still be reached. `test` is `#[cfg(test)]`, `tests/` is an
/// integration-test dir, and `orphan.rs` is not declared anywhere (and is
/// not even valid Rust) -- none of the three may be analyzed, and the
/// orphan must not make the run INCOMPLETE.
/// Expected: exactly one EPIC-SOROBAN-001 finding (in `admin::rotate`),
/// status ok.
pub mod admin;

#[cfg(test)]
mod test;

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    pub fn set_owner(env: Env, caller: Address, owner: Address) {
        caller.require_auth();
        env.storage().instance().set(&Symbol::new(&env, "owner"), &owner);
    }
}
