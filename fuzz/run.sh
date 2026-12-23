#!/usr/bin/env bash
# Builds and runs one fuzz target.
#
#   fuzz/run.sh <target> [libFuzzer options]
#   fuzz/run.sh soroban_source -max_total_time=600
#   fuzz/run.sh soroban_source fuzz/artifacts/soroban_source/crash-...   # replay
#
# Targets: soroban_source, soroban_crate, solana_source.
#
# This is `cargo fuzz run` without `--cfg fuzzing`: proc-macro2 drops line
# numbers under that cfg, and with them every check on a finding's line.
# `cargo +nightly fuzz run -s none <target>` works too, minus those checks.
set -euo pipefail
cd "$(dirname "$0")"

target=${1:?usage: fuzz/run.sh <target> [libFuzzer options]}
shift
triple=$(rustc +nightly -vV | sed -n 's/^host: //p')

RUSTFLAGS="-Cpasses=sancov-module \
  -Cllvm-args=-sanitizer-coverage-level=4 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
  -Cllvm-args=-sanitizer-coverage-pc-table \
  -Cllvm-args=-sanitizer-coverage-trace-compares \
  -Cdebug-assertions -Ccodegen-units=1" \
  cargo +nightly build --release --target "$triple" --bin "$target"

[ -d "corpus/$target" ] || ./seed.sh
mkdir -p "artifacts/$target"

# A path argument means "replay these inputs"; otherwise fuzz the corpus.
for arg in "$@"; do
  case $arg in -*) ;; *) exec "target/$triple/release/$target" "$@" ;; esac
done
exec "target/$triple/release/$target" "corpus/$target" \
  -artifact_prefix="artifacts/$target/" -dict=soroban.dict \
  -max_len=12000 -timeout=20 "$@"
