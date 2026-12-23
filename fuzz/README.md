# Fuzzing EPIC

EPIC reads source code written by strangers. This harness feeds it source
nobody would write and checks that it still behaves: no crash, no hang, no
"internal error", the same answer twice.

It is a crate of its own (not a workspace member, never published) and
needs a nightly toolchain and a C++ runtime for libFuzzer:

```bash
rustup toolchain install nightly
fuzz/seed.sh ../soroban-examples     # optional: more seeds than EPIC's own fixtures
fuzz/run.sh soroban_source -max_total_time=600
```

## Targets

| Target | Input | What runs |
|---|---|---|
| `soroban_source` | one Rust file | `soroban-audit` on a crate holding that file as `src/lib.rs` |
| `soroban_crate` | several files, split at `//@ path` lines (a `Cargo.toml` is allowed) | `soroban-audit` on that crate: module tree, `mod` resolution, manifests, `#[cfg]` gates |
| `solana_source` | one Rust file | `audit` and `coverage` on an Anchor program holding it |

## What counts as a failure

Every input is audited twice on a thread with the CLI's 256 MB stack.

- a panic, an abort, a stack overflow, or more than 20 seconds on one input;
- a file reported as skipped with an "internal error" (a caught panic);
- two runs on the same input that differ;
- findings that do not serialize to JSON and SARIF;
- an entrypoint count that disagrees with `count_entrypoints`;
- a finding with no line, or a route that is empty or over the cap.

A parse failure is not a failure: most mutated inputs are not valid Rust,
and saying so is the correct answer.

## How inputs are made

libFuzzer's byte mutations mostly produce text that does not lex, which
exercises the error path and little else. `src/mutate.rs` adds a mutator
that works on the token tree: it duplicates, deletes, swaps and nests
groups, splices a subtree from one corpus entry into another, and inserts
the words EPIC cares about (`require_auth`, `storage`, `set`, `transfer`,
`#[contractimpl]`, `mod`, `#[cfg(test)]`, ...), so most inputs still
parse and reach the control-flow builder and the path search.

## Replaying a crash

```bash
fuzz/run.sh soroban_source fuzz/artifacts/soroban_source/crash-<hash>
```

Add the minimized input as a regression test before fixing it
(`crates/epic-soroban/tests/hostile_input_tests.rs` holds the ones found
so far).

## Why `run.sh` and not `cargo fuzz run`

`cargo fuzz` builds with `--cfg fuzzing`, and proc-macro2 stops tracking
line numbers under that cfg. Every finding would be on line 0 and the
checks on lines would be off. `run.sh` builds with the same coverage
instrumentation and without the cfg. `cargo +nightly fuzz run -s none
<target>` also works, with those checks compiled out.

## What it does not cover

Coverage-guided fuzzing keeps inputs small (12 KB here), so it does not
find problems that need size: a chain of 100,000 `else if`s, a function
with 20,000 writes, a 3 GB file, a symlink to a device. Those were found
with generated stress cases and are pinned by
`hostile_input_tests.rs` and the tests in `crates/epic-core/src/source.rs`
and `dominance.rs`. Limits that remain are listed in
`KNOWN_LIMITATIONS.md`.
