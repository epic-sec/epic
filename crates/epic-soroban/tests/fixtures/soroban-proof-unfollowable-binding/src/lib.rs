use soroban_sdk::{contract, contractimpl, token, Address, BytesN, Env, Symbol};

/// Item (c), inconclusive case: a crypto check gates the transfer, but the
/// value it attests to cannot be followed to any identifier -- the crypto
/// call takes no arguments we can trace. Whether the recipient is bound to
/// the proof is then unanswerable, so this is INCONCLUSIVE rather than
/// either clean or Asserted. Never a guess in either direction.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, receiver: Address, amount: i128) -> Result<(), Error> {
        let seed = env.crypto().prng_seed();
        let root: BytesN<32> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "root"))
            .unwrap();
        if !root.eq(&seed) {
            return Err(Error::InvalidProof);
        }
        let t: Address = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "token"))
            .unwrap();
        token::TokenClient::new(&env, &t).transfer(
            &env.current_contract_address(),
            &receiver,
            &amount,
        );
        Ok(())
    }
}
