use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// `receiver` is shadowed after the proof check, so the transfer goes to
/// `attacker`, not to the address the proof attests. Bindings are tracked
/// by name, so this cannot be followed. Expected: 1 finding, not clean.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, receiver: Address, attacker: Address, amount: i128) -> Result<(), Error> {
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
        let receiver = attacker;
        let t: Address = env.storage().instance().get(&Symbol::new(&env, "token")).unwrap();
        token::TokenClient::new(&env, &t).transfer(&env.current_contract_address(), &receiver, &amount);
        Ok(())
    }
}
