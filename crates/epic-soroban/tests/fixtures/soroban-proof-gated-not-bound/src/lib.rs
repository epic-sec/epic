use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// Item (c), negative case: the proof is checked and gates the transfer,
/// but the funds go to `caller` -- an address the proof attests nothing
/// about. Gating without binding would let anyone with any valid proof
/// drain to themselves, so this must still fire.
///
/// Note `amount` *is* part of the attested leaf, which is exactly why the
/// binding test looks at the recipient argument specifically rather than
/// at every identifier the statement mentions.
/// Expected: EPIC-SOROBAN-001 fires.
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
        token::TokenClient::new(&env, &t).transfer(
            &env.current_contract_address(),
            &caller,
            &amount,
        );
        Ok(())
    }
}
