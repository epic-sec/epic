use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// Item (c), negative case: the proof is compared and the recipient is
/// bound, but the failing branch does not abort -- it only logs. Execution
/// continues to the transfer whether or not the proof matched, so the
/// comparison gates nothing.
/// Expected: EPIC-SOROBAN-001 fires.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, receiver: Address, amount: i128) {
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
            env.events().publish((Symbol::new(&env, "bad"),), ());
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
    }
}
