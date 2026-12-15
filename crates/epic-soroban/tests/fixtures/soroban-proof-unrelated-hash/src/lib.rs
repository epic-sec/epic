use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// The proof gate attests only `amount`. `receiver` is hashed too, but
/// into an event id that no gate checks -- it must not count as attested.
/// Expected: 1 Asserted finding on the transfer.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, receiver: Address, amount: i128) -> Result<(), Error> {
        let leaf = Leaf { amount };
        let hash = env.crypto().sha256(&leaf.to_xdr(&env));
        let root: BytesN<32> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "root"))
            .unwrap();
        if !root.eq(&hash.to_bytes()) {
            return Err(Error::InvalidProof);
        }
        let event_id = env.crypto().sha256(&receiver.clone().to_xdr(&env));
        env.events().publish((Symbol::new(&env, "claim"),), event_id);
        let t: Address = env.storage().instance().get(&Symbol::new(&env, "token")).unwrap();
        token::TokenClient::new(&env, &t).transfer(&env.current_contract_address(), &receiver, &amount);
        Ok(())
    }
}
