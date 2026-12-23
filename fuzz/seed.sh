#!/usr/bin/env bash
# Builds the seed corpora for the fuzz targets from EPIC's own fixtures,
# plus any extra source trees given as arguments (a clone of
# stellar/soroban-examples is a good one).
#
#   fuzz/seed.sh [extra-dir ...]
set -euo pipefail
cd "$(dirname "$0")/.."

max_bytes=12000
mkdir -p fuzz/corpus/soroban_source fuzz/corpus/soroban_crate fuzz/corpus/solana_source

add() { # <target> <file>
  [ "$(wc -c <"$2")" -le "$max_bytes" ] || return 0
  cp "$2" "fuzz/corpus/$1/$(sha1sum "$2" | cut -c1-16)"
}

# One file per seed.
find crates/epic-soroban/tests/fixtures "$@" -name '*.rs' -not -path '*/target/*' -print0 |
  while IFS= read -r -d '' f; do add soroban_source "$f"; done
find fixtures crates/epic-solana/tests examples -name '*.rs' -not -path '*/target/*' -print0 2>/dev/null |
  while IFS= read -r -d '' f; do add solana_source "$f"; done

# One crate per seed: files joined by `//@ path` lines, `src/lib.rs` first.
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
for crate in crates/epic-soroban/tests/fixtures/*/; do
  : >"$tmp"
  [ -f "$crate/src/lib.rs" ] && cat "$crate/src/lib.rs" >>"$tmp"
  (cd "$crate" && find . -type f \( -name '*.rs' -o -name 'Cargo.toml' \) ! -path './src/lib.rs' | sort) |
    while IFS= read -r f; do
      printf '\n//@ %s\n' "${f#./}" >>"$tmp"
      cat "$crate/$f" >>"$tmp"
    done
  add soroban_crate "$tmp"
done

for t in soroban_source soroban_crate solana_source; do
  echo "$t: $(find "fuzz/corpus/$t" -type f | wc -l) seeds"
done
