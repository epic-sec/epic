//! One Soroban source file, as `src/lib.rs` of a crate.
#![no_main]

use epic_fuzz::{check_soroban, mutate, Scratch};
use libfuzzer_sys::{fuzz_crossover, fuzz_mutator, fuzz_target};
use std::sync::OnceLock;

static SCRATCH: OnceLock<Scratch> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let scratch = SCRATCH.get_or_init(|| {
        let s = Scratch::new("soroban-source");
        s.write(
            "Cargo.toml",
            b"[package]\nname = \"c\"\n\n[features]\ndefault = [\"on\"]\non = []\noff = []\n",
        );
        s
    });
    scratch.write("src/lib.rs", data);
    check_soroban(scratch.root());
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate::mutate(data, size, max_size, seed, libfuzzer_sys::fuzzer_mutate)
});

fuzz_crossover!(|a: &[u8], b: &[u8], out: &mut [u8], seed: u32| {
    mutate::crossover(a, b, out, seed)
});
