// Deliberately NOT valid Rust: `fn a` (line 18) is never closed, so the
// `}` on the last line closes it instead of `mod tests` (line 15). Shape
// of the mux-delegation parse failure in the field corpus. Not part of any
// cargo target, so it is never compiled or formatted.
use soroban_sdk::{contract, contractimpl, Env};

#[contract]
pub struct C;

#[contractimpl]
impl C {
    pub fn ok(_env: Env) -> char { '{' }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a() {
        let _s = "}"; // a brace in a string, a char and a comment: }
    // the body of `a` was never closed: a spliced-in test starts here

    #[test]
    fn b() {}
}
