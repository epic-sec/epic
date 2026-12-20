use soroban_sdk::{contract, contractimpl, contracttype, token, Address, BytesN, Env, Vec};
use stellar_contract_utils::crypto::merkle_distributor::MerkleDistributor;

type Distributor = MerkleDistributor<Keccak256>;

#[contracttype]
pub struct Leaf {
    pub index: u32,
    pub receiver: Address,
    pub amount: i128,
}

#[contracttype]
pub struct VoteData {
    pub index: u32,
    pub voter: Address,
    pub power: i128,
}

#[contracttype]
pub enum DataKey {
    Token,
    Root,
    Total,
    Done(u32),
}

/// Rule 001 with Merkle-proof authorization (FP-PROOF,
/// docs/soroban-field-corpus.md). The proof is the authorization: there is
/// no caller to authenticate. Each write is either bound to the verified
/// leaf (clean) or not (still a finding).
///
/// - `claim`: OZ's `Distributor::verify_and_set_claimed` traps on a bad
///   proof; the transfer goes to the leaf's receiver. Expected: clean.
/// - `claim_to`: same proof, but the transfer goes to a caller-chosen
///   `to`. Expected: Asserted.
/// - `vote`: verified leaf, constant-key tally whose *value* comes from
///   the leaf. Expected: clean.
/// - `import`: `if !merkle_verify(..) { panic }` inside a helper, then a
///   write keyed by the verified page. Expected: clean.
/// - `import_other`: same check, write keyed by an unverified page.
///   Expected: Asserted.
#[contract]
pub struct Drop;

pub fn merkle_verify(env: &Env, root: &BytesN<32>, page: u32, siblings: &Vec<BytesN<32>>) -> bool {
    let leaf = env.crypto().sha256(&page.to_xdr(env));
    siblings.len() > 0 && leaf.to_bytes() == *root
}

fn import_impl(env: &Env, page: u32, siblings: Vec<BytesN<32>>) {
    let root: BytesN<32> = env.storage().instance().get(&DataKey::Root).unwrap();
    if !merkle_verify(env, &root, page, &siblings) {
        panic!("bad proof");
    }
    let mut i = 0u32;
    while i < siblings.len() {
        i += 1;
    }
    let mut i = 0u32;
    i += 1;
    let key = DataKey::Done(page);
    env.storage().persistent().set(&key, &i);
}

fn import_other_impl(env: &Env, page: u32, other: u32, siblings: Vec<BytesN<32>>) {
    let root: BytesN<32> = env.storage().instance().get(&DataKey::Root).unwrap();
    if !merkle_verify(env, &root, page, &siblings) {
        panic!("bad proof");
    }
    env.storage().persistent().set(&DataKey::Done(other), &true);
}

#[contractimpl]
impl Drop {
    pub fn claim(e: &Env, index: u32, receiver: Address, amount: i128, proof: Vec<BytesN<32>>) {
        let data = Leaf { index, receiver: receiver.clone(), amount };
        Distributor::verify_and_set_claimed(e, data, proof);
        let tok = e.storage().instance().get::<_, Address>(&DataKey::Token).unwrap();
        token::TokenClient::new(e, &tok).transfer(&e.current_contract_address(), &receiver, &amount);
    }

    pub fn claim_to(e: &Env, index: u32, receiver: Address, amount: i128, proof: Vec<BytesN<32>>, to: Address) {
        let data = Leaf { index, receiver: receiver.clone(), amount };
        Distributor::verify_and_set_claimed(e, data, proof);
        let tok = e.storage().instance().get::<_, Address>(&DataKey::Token).unwrap();
        token::TokenClient::new(e, &tok).transfer(&e.current_contract_address(), &to, &amount);
    }

    pub fn vote(e: &Env, vote_data: VoteData, proof: Vec<BytesN<32>>) {
        Distributor::verify_and_set_claimed(e, vote_data.clone(), proof);
        let cur: i128 = e.storage().instance().get(&DataKey::Total).unwrap_or(0);
        e.storage().instance().set(&DataKey::Total, &(cur + vote_data.power));
    }

    pub fn import(env: Env, page: u32, siblings: Vec<BytesN<32>>) {
        import_impl(&env, page, siblings)
    }

    pub fn import_other(env: Env, page: u32, other: u32, siblings: Vec<BytesN<32>>) {
        import_other_impl(&env, page, other, siblings)
    }
}
