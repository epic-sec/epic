use soroban_sdk::token::{StellarAssetClient, TokenClient};
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct C;

/// Token calls that spend this contract's authority. Each `BYPASS`
/// function has exactly one finding, on the line marked `// !`. Each
/// `GUARDED` or `TOKEN-CHECKED` function has none.
#[contractimpl]
impl C {
    // BYPASS: anyone pulls `from`'s allowance into `to`.
    pub fn pull(env: Env, t: Address, from: Address, to: Address, amount: i128) {
        TokenClient::new(&env, &t).transfer_from(&env.current_contract_address(), &from, &to, &amount); // !
    }

    // BYPASS: the contract address reaches the call through a local.
    pub fn pull_via_local(env: Env, t: Address, from: Address, amount: i128) {
        let this = env.current_contract_address();
        let token = TokenClient::new(&env, &t);
        token.transfer_from(&this, &from, &this, &amount); // !
    }

    // BYPASS: anyone burns the contract's balance.
    pub fn burn_reserve(env: Env, t: Address, amount: i128) {
        TokenClient::new(&env, &t).burn(&env.current_contract_address(), &amount); // !
    }

    // BYPASS: anyone burns what a user approved to the contract.
    pub fn burn_allowance(env: Env, t: Address, from: Address, amount: i128) {
        let this = env.current_contract_address();
        TokenClient::new(&env, &t).burn_from(&this.clone(), &from, &amount); // !
    }

    // BYPASS: anyone makes the contract approve a spender.
    pub fn open_allowance(env: Env, t: Address, spender: Address, amount: i128) {
        TokenClient::new(&env, &t).approve(&env.current_contract_address(), &spender, &amount, &100u32); // !
    }

    // BYPASS: anyone mints.
    pub fn mint_free(env: Env, t: Address, to: Address, amount: i128) {
        StellarAssetClient::new(&env, &t).mint(&to, &amount); // !
    }

    // BYPASS: the check is on one branch only.
    pub fn mint_one_branch(env: Env, t: Address, admin: Address, to: Address, amount: i128, c: bool) {
        if c {
            admin.require_auth();
        }
        StellarAssetClient::new(&env, &t).mint(&to, &amount); // !
    }

    // GUARDED: the depositor signs before the pull.
    pub fn deposit(env: Env, t: Address, from: Address, amount: i128) {
        from.require_auth();
        let this = env.current_contract_address();
        TokenClient::new(&env, &t).transfer_from(&this, &from, &this, &amount);
    }

    // GUARDED: the admin signs before the mint.
    pub fn mint_guarded(env: Env, t: Address, admin: Address, to: Address, amount: i128) {
        admin.require_auth();
        StellarAssetClient::new(&env, &t).mint(&to, &amount);
    }

    // TOKEN-CHECKED: the token itself requires `spender`'s signature.
    pub fn relay_spend(env: Env, t: Address, spender: Address, from: Address, to: Address, amount: i128) {
        TokenClient::new(&env, &t).transfer_from(&spender, &from, &to, &amount);
    }

    // TOKEN-CHECKED: the token itself requires `from`'s signature.
    pub fn relay_burn(env: Env, t: Address, from: Address, amount: i128) {
        TokenClient::new(&env, &t).burn(&from, &amount);
    }

    // TOKEN-CHECKED: the token itself requires `owner`'s signature.
    pub fn relay_approve(env: Env, t: Address, owner: Address, spender: Address, amount: i128) {
        TokenClient::new(&env, &t).approve(&owner, &spender, &amount, &100u32);
    }

    // Not a token call: a different arity.
    pub fn other_shapes(env: Env, v: soroban_sdk::Vec<u32>) {
        let _ = (env, v.len());
    }
}
