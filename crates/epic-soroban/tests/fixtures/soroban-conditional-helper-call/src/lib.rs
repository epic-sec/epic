use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

fn require_admin(env: &Env) -> bool {
    let admin: Address = env.storage().instance().get(&Symbol::new(env, "admin")).unwrap();
    admin.require_auth();
    true
}

/// D1 review: an auth helper called where it may not run -- the right side
/// of `||`, inside a closure, inside a nested `if` -- must not confirm auth
/// for the whole statement. Expected: 3 Asserted findings, one per write.
#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn short_circuit(env: Env, skip: bool, v: u32) {
        let _ok = skip || require_admin(&env);
        env.storage().instance().set(&Symbol::new(&env, "v"), &v);
    }

    pub fn in_closure(env: Env, opt: Option<u32>, v: u32) {
        let _ = opt.map(|_| require_admin(&env));
        env.storage().instance().set(&Symbol::new(&env, "v"), &v);
    }

    pub fn in_nested_if(env: Env, flag: bool, v: u32) {
        let _ = { if flag { require_admin(&env) } else { false } };
        env.storage().instance().set(&Symbol::new(&env, "v"), &v);
    }
}
