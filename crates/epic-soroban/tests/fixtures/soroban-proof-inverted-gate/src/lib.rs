use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// The comparison's *matching* branch aborts, so getting past the `if`
/// means the proof did NOT match. That is a replay/deny-list check, not a
/// proof gate. Expected: 1 Asserted finding on the transfer.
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
        let used: BytesN<32> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "used"))
            .unwrap();
        if used.eq(&hash.to_bytes()) {
            return Err(Error::Replay);
        }
        let t: Address = env.storage().instance().get(&Symbol::new(&env, "token")).unwrap();
        token::TokenClient::new(&env, &t).transfer(&env.current_contract_address(), &receiver, &amount);
        Ok(())
    }
}
