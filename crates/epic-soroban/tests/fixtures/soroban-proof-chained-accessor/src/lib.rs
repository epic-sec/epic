use soroban_sdk::{contract, contractimpl, token, xdr::ToXdr, Address, BytesN, Env, Symbol};

/// Regression fixture for review finding #3. The unfollowable flag was set
/// for *any* zero-argument method call whose receiver chain mentioned
/// `.crypto()` -- which includes `.to_bytes()`, `.to_array()` and
/// `.clone()`. One incidental chained accessor therefore downgraded every
/// proof gate in the function, turning a correct Merkle airdrop into a
/// Critical INCONCLUSIVE finding that fails CI.
///
/// Identical to `soroban-proof-gated-and-bound` except that `.to_bytes()`
/// sits in the hash binding rather than in the comparison.
/// Expected: clean.
#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    pub fn claim(env: Env, receiver: Address, amount: i128) -> Result<(), Error> {
        let leaf = Leaf {
            address: receiver.clone(),
            amount,
        };
        let hash = env.crypto().sha256(&leaf.to_xdr(&env)).to_bytes();
        let root: BytesN<32> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "root"))
            .unwrap();
        if !root.eq(&hash) {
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
