// Deliberately NOT valid Rust. Regression fixture for review finding #5:
// a crate whose source fails to parse must never read as a clean audit.
// Not part of any cargo target, so it is never compiled or formatted.
use soroban_sdk::{contract, contractimpl};

#[contractimpl]
impl Broken {
    pub fn oops(env: Env) -> { @@@ unclosed
