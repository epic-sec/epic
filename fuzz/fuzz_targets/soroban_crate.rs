//! A whole crate: several files, a manifest, a module tree. Files are
//! separated by `//@ relative/path` lines.
#![no_main]

use epic_fuzz::{check_soroban, mutate, split_files, Scratch};
use libfuzzer_sys::{fuzz_crossover, fuzz_mutator, fuzz_target};
use std::sync::OnceLock;

static SCRATCH: OnceLock<Scratch> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let scratch = SCRATCH.get_or_init(|| Scratch::new("soroban-crate"));
    scratch.reset();
    for (path, content) in split_files(data) {
        scratch.write(&path, content);
    }
    check_soroban(scratch.root());
});

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    mutate::mutate_crate(data, size, max_size, seed, libfuzzer_sys::fuzzer_mutate)
});

fuzz_crossover!(|a: &[u8], b: &[u8], out: &mut [u8], seed: u32| {
    mutate::crossover_crate(a, b, out, seed)
});
