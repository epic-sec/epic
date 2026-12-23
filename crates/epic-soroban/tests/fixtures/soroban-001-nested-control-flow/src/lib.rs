use soroban_sdk::{contract, contractimpl, Address, Env, Vec};

#[contract]
pub struct C;

fn with_lock(_env: &Env, f: impl FnOnce()) {
    f()
}

/// Sinks and authorizations nested inside another statement: a `let`
/// initializer, a `let .. else`, a closure, a loop left early. Each
/// `BYPASS` function has exactly one finding, on the line marked `// !`.
/// Each `GUARDED` function has none.
#[contractimpl]
impl C {
    // BYPASS: the write is inside a `let` initializer's branch.
    pub fn write_in_let_if(env: Env, v: Address, c: bool) {
        let _r = if c {
            env.storage().instance().set(&1u32, &v); // !
            1
        } else {
            0
        };
    }

    // BYPASS: the write is inside a `let` initializer's match arm.
    pub fn write_in_let_match(env: Env, v: Address, c: u32) {
        let _r = match c {
            0 => env.storage().instance().remove(&1u32), // !
            _ => (),
        };
    }

    // BYPASS: the write is in the diverging block of a `let .. else`.
    pub fn write_in_let_else(env: Env, admin: Option<Address>, v: u32) {
        let Some(a) = admin else {
            env.storage().instance().set(&1u32, &v); // !
            return;
        };
        a.require_auth();
    }

    // BYPASS: the write is in a closure.
    pub fn write_in_closure(env: Env, vs: Vec<Address>) {
        vs.iter()
            .for_each(|v| env.storage().persistent().set(&v, &true)); // !
    }

    // BYPASS: `break` leaves the loop before the authorization.
    pub fn break_before_auth(env: Env, admin: Address, c: bool) {
        loop {
            if c {
                break;
            }
            admin.require_auth();
            break;
        }
        env.storage().instance().set(&1u32, &admin); // !
    }

    // BYPASS: `break` leaves the labeled block before the authorization.
    pub fn labeled_break_before_auth(env: Env, admin: Address, c: bool) {
        'check: {
            if c {
                break 'check;
            }
            admin.require_auth();
        }
        env.storage().instance().set(&1u32, &admin); // !
    }

    // BYPASS: `update` writes storage like `set` does.
    pub fn update_no_auth(env: Env, n: u32) {
        env.storage() // !
            .instance()
            .update(&1u32, |old: Option<u32>| old.unwrap_or(0) + n);
    }

    // BYPASS: the write is inside a bare block's `if`.
    pub fn write_in_block_if(env: Env, v: Address, c: bool) {
        {
            if c {
                env.storage().instance().set(&1u32, &v); // !
            }
        }
    }

    // BYPASS: the write is in an `if` condition.
    pub fn write_in_condition(env: Env, v: Address) -> bool {
        if env.storage().instance().try_update(&1u32, |_: Option<Address>| Ok::<_, ()>(v.clone())).is_ok() { // !
            return true;
        }
        false
    }

    // INCONCLUSIVE: the authorization is in a callback, and EPIC cannot
    // tell whether `with_lock` always calls it.
    pub fn auth_in_callback(env: Env, admin: Address) {
        with_lock(&env, || admin.require_auth());
        env.storage().instance().set(&1u32, &admin); // ?
    }

    // BYPASS: the right side of `||` does not run when `skip` is true.
    pub fn auth_right_of_or(env: Env, admin: Address, skip: bool) {
        let _ = skip || admin.require_auth() == ();
        env.storage().instance().set(&1u32, &admin); // !
    }

    // GUARDED: both branches of the initializer authorize.
    pub fn auth_in_both_let_branches(env: Env, a: Address, b: Address, c: bool) {
        let who = if c {
            a.require_auth();
            a
        } else {
            b.require_auth();
            b
        };
        env.storage().instance().set(&1u32, &who);
    }

    // GUARDED: the closure is called on the spot.
    pub fn auth_in_called_closure(env: Env, admin: Address) {
        (|| admin.require_auth())();
        env.storage().instance().set(&1u32, &admin);
    }

    // GUARDED: authorization comes before the closure that writes.
    pub fn auth_then_closure_write(env: Env, admin: Address, vs: Vec<Address>) {
        admin.require_auth();
        vs.iter()
            .for_each(|v| env.storage().persistent().set(&v, &true));
    }

    // GUARDED: every way out of the loop passes the authorization.
    pub fn auth_before_break(env: Env, admin: Address, c: bool) {
        loop {
            admin.require_auth();
            if c {
                break;
            }
            break;
        }
        env.storage().instance().set(&1u32, &admin);
    }

    // GUARDED: `update` after an authorization.
    pub fn update_with_auth(env: Env, admin: Address, n: u32) {
        admin.require_auth();
        env.storage()
            .instance()
            .update(&1u32, |old: Option<u32>| old.unwrap_or(0) + n);
    }

    // GUARDED: the write and its authorization share a closure.
    pub fn auth_and_write_in_closure(env: Env, admin: Option<Address>) {
        admin.map(|a| {
            a.require_auth();
            env.storage().instance().set(&1u32, &a);
        });
    }
}
