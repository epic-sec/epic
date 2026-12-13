use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// Regression fixture for review finding #2. `env` was reaching both the
/// attested-leaf set (via the crypto argument `&leaf.to_xdr(&env)`) and
/// every sink binding whose recipient was derived from an expression
/// mentioning `env`. The intersection was then non-empty for *any* such
/// recipient, so a proof-gated transfer to an attacker-chosen address --
/// `let dest = pick(&env, &caller)` -- was suppressed as bound. That
/// defeats the binding requirement entirely.
/// Expected: EPIC-SOROBAN-001 fires. `dest` is not what the proof attests.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, caller: Address, receiver: Address, amount: i128) -> Result<(), Error> {
        let leaf = Leaf {
            address: receiver.clone(),
            amount,
        };
        let hash = env.crypto().sha256(&leaf.to_xdr(&env));
        let root: BytesN<32> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "root"))
            .unwrap();
        if !root.eq(&hash.to_bytes()) {
            return Err(Error::InvalidProof);
        }
        let t: Address = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "token"))
            .unwrap();
        let dest = pick(&env, &caller);
        token::TokenClient::new(&env, &t).transfer(
            &env.current_contract_address(),
            &dest,
            &amount,
        );
        Ok(())
    }
}

pub fn pick(env: &Env, who: &Address) -> Address {
    let _ = env;
    who.clone()
}
