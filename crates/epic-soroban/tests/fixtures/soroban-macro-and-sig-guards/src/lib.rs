use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, BytesN, Env, Symbol};

#[contracttype]
pub enum DataKey {
    Fee,
    Nonce,
}

#[contract]
pub struct C;

/// Two authorizations v0.5 could not see, so both writes read as bypasses
/// (FP-MACRO and FP-PROOF, docs/soroban-field-corpus.md):
///
/// - `set_fee` carries `#[only_owner]` (OpenZeppelin `stellar_macros`),
///   whose expansion injects an owner `require_auth` the source never
///   shows.
/// - `record` has no caller to authenticate: `env.crypto().ed25519_verify`
///   traps on an invalid signature, so reaching the write proves the holder
///   of `signer` signed `msg`. Same for `secp256r1_verify` (WebAuthn P-256)
///   and `secp256k1_verify`.
///
/// Expected: no EPIC-SOROBAN-001 finding on either.
#[contractimpl]
impl C {
    #[only_owner]
    pub fn set_fee(env: Env, fee: i128) {
        env.storage().instance().set(&DataKey::Fee, &fee);
    }

    pub fn record(env: Env, signer: BytesN<32>, msg: Bytes, signature: BytesN<64>, nonce: u64) {
        env.crypto().ed25519_verify(&signer, &msg, &signature);
        env.storage().instance().set(&DataKey::Nonce, &nonce);
    }
}
