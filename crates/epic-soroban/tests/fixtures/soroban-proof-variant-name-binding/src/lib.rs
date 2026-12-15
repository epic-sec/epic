use soroban_sdk::{contract, contractimpl, contracttype, xdr::ToXdr, Address, BytesN, Env, Symbol};

#[contracttype]
pub enum DataKey {
    Receipt,
}

/// The leaf and the sink key share only an enum variant name,
/// `DataKey::Receipt`, which carries no caller data. That is not a
/// binding. Expected: 1 Asserted finding on the write.
#[contract]
pub struct Claims;

#[contractimpl]
impl Claims {
    pub fn claim(env: Env, amount: i128, val: Address) -> Result<(), Error> {
        let hash = env.crypto().sha256(&(DataKey::Receipt, amount).to_xdr(&env));
        let root: BytesN<32> = env
            .storage()
            .instance()
            .get(&Symbol::new(&env, "root"))
            .unwrap();
        if !root.eq(&hash.to_bytes()) {
            return Err(Error::InvalidProof);
        }
        env.storage().persistent().set(&DataKey::Receipt, &val);
        Ok(())
    }
}
