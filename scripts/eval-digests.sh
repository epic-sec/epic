#!/usr/bin/env bash
# Prints sha256 digests of the evaluation outputs, with checkout-specific
# absolute paths stripped so two machines can compare them. Run after
# scripts/sweep.sh and scripts/soroban-eval.sh. Expected values are in
# docs/soroban-eval.md ("Reproducing v0.5"); field digests are in
# docs/soroban-field-corpus.md.
set -euo pipefail
# Byte order for every sort and glob, so output and digests don't depend
# on the machine's locale (en_US sorts `increment_with_fuzz/` first).
export LC_ALL=C
cd "$(dirname "${BASH_SOURCE[0]}")/.."

rel() { jq -cS "walk(if type == \"string\" then sub(\"^.*/$1/\"; \"\") else . end)"; }

printf 'solana-sweep      '
for p in marginfi mango-v4 orca-whirlpools squads-mpl marinade; do
    rel 'bench/corpus' < "bench/results/raw/$p.json"
done | shasum -a 256 | cut -d' ' -f1

F=bench/results/soroban/raw/soroban-examples.findings.json
printf 'soroban-001       '
jq '[.[] | select(.rule_id == "EPIC-SOROBAN-001")]' "$F" | rel 'soroban-corpus' | shasum -a 256 | cut -d' ' -f1
printf 'soroban-002       '
jq '[.[] | select(.rule_id == "EPIC-SOROBAN-002")]' "$F" | rel 'soroban-corpus' | shasum -a 256 | cut -d' ' -f1
printf 'scout-recall      '
shasum -a 256 < bench/results/soroban/recall.tsv | cut -d' ' -f1

# Field corpus (scripts/soroban-field.sh). Paths there are already
# repo-relative, so the JSON is hashed as written.
for f in bench/results/soroban/field/*.findings.json; do
    printf 'field %-22s ' "$(basename "$f" .findings.json)"
    jq -cS . "$f" | shasum -a 256 | cut -d' ' -f1
done
