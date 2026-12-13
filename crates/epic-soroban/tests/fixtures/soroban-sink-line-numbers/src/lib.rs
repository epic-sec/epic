use soroban_sdk::{contract, contractimpl, Env, Symbol};

/// Regression fixture for review finding #3: `stmt_line` ignored its
/// expression and returned the CFG node's *first* statement line, so every
/// sink in a straight-line handler (which is a single node) reported the
/// same line. Three sinks on three known lines -- 14, 15 and 16 -- must be
/// reported at 14, 15 and 16, not 14, 14, 14.
#[contract]
pub struct Multi;

#[contractimpl]
impl Multi {
    pub fn write_three(env: Env, a: i128, b: i128, c: i128) {
        env.storage().instance().set(&Symbol::new(&env, "a"), &a);
        env.storage().instance().set(&Symbol::new(&env, "b"), &b);
        env.storage().instance().set(&Symbol::new(&env, "c"), &c);
    }
}
