use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// Item (c), positive case: a Merkle-proof claim. Nobody is authenticated
/// -- anyone may submit a proof -- but the proof *gates* the transfer (its
/// failing branch returns Err, which rolls the invocation back) and
/// *binds* it (funds move only to the `receiver` that fed the hashed
/// leaf). Expected: clean.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, receiver: Address, amount: i128) -> Result<(), Error> {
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
        token::TokenClient::new(&env, &t).transfer(
            &env.current_contract_address(),
            &receiver,
            &amount,
        );
        Ok(())
    }
}
