#!/usr/bin/env bash
# Runs `epic soroban-audit` over the role = "field" corpora pinned in
# bench/soroban-corpus.toml and writes per-repo results to
# bench/results/soroban/field/. SOROBAN_FIELD_ROLE=holdout runs the holdout
# corpora instead; set SOROBAN_FIELD_OUT too, so their results stay out of
# the field digests. Kept apart from scripts/soroban-eval.sh so
# these repos can never move its precision/recall gates.
#
# Clones go to $SOROBAN_FIELD_DIR (default: bench/soroban-corpus, which is
# gitignored), fetched at the pinned commit only, depth 1. Paths in the
# JSON are written relative to each repo's root so the output -- and the
# digests scripts/eval-digests.sh prints from it -- match across machines.
#
# Per repo:
#   <name>.crates.txt     contract crates audited (same rule as soroban-eval:
#                         a Cargo.toml naming soroban-sdk whose src/ contains
#                         contractimpl)
#   <name>.runs.json      one envelope per crate: crate, status, entrypoints,
#                         parse_failures
#   <name>.findings.json  every finding, all crates
set -uo pipefail
# Byte order for every sort and glob, so output and digests don't depend
# on the machine's locale (en_US sorts `increment_with_fuzz/` first).
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS_DIR="${SOROBAN_FIELD_DIR:-$REPO_ROOT/bench/soroban-corpus}"
ROLE="${SOROBAN_FIELD_ROLE:-field}"
OUT="${SOROBAN_FIELD_OUT:-$REPO_ROOT/bench/results/soroban/field}"
mkdir -p "$CORPUS_DIR" "$OUT"

cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p epic >/dev/null
EPIC="$REPO_ROOT/target/release/epic"

# Same fixed-shape manifest reading as soroban-eval.sh; $ROLE entries only.
awk -v role="$ROLE" '/^\[\[corpus\]\]/ {n=r=c=x=""}
     /^name = /   {gsub(/"/,"",$3); n=$3}
     /^repo = /   {gsub(/"/,"",$3); r=$3}
     /^commit = / {gsub(/"/,"",$3); c=$3}
     /^role = /   {gsub(/"/,"",$3); if ($3==role) print n, r, c}' \
    "$REPO_ROOT/bench/soroban-corpus.toml" |
while read -r name repo commit; do
    dest="$CORPUS_DIR/$name"
    if [[ "$(git -C "$dest" rev-parse HEAD 2>/dev/null)" != "$commit" ]]; then
        echo "Fetching $name @ $commit..."
        rm -rf "$dest" && git init -q "$dest" &&
            git -C "$dest" fetch -q --depth 1 "$repo" "$commit" &&
            git -C "$dest" checkout -q FETCH_HEAD || { echo "FETCH FAILED: $name"; continue; }
    fi

    while IFS= read -r ct; do
        d=$(dirname "$ct")
        rel="${d#"$dest"/}"
        # A contract crate at the repository root: `d` is `dest` itself,
        # listed as an empty line and audited as "$dest".
        [[ "$d" == "$dest" ]] && rel=""
        # Mock and test-support crates build only for a repo's own tests and
        # are never deployed; every field FP-MOCKCRATE lived under one of
        # these dirs (docs/soroban-field-corpus.md). A `tests/` segment also
        # covers test-harness and fuzz crates nested under it.
        case "/$rel/" in */tests/*|*/mock/*|*/mocks/*|*/test-support/*) continue ;; esac
        grep -rqs contractimpl "$d/src" && echo "$rel"
    done < <(grep -rl soroban-sdk --include=Cargo.toml "$dest" | grep -v /target/ | sort) \
        > "$OUT/$name.crates.txt"

    # `soroban-audit` exits non-zero on findings or a partial run; the JSON
    # envelope's status is what records completeness.
    while IFS= read -r c; do
        "$EPIC" soroban-audit "$dest${c:+/$c}" --format json 2>/dev/null |
            jq -c --arg c "$c" '. + {crate: $c}'
    done < "$OUT/$name.crates.txt" |
        jq -s --arg p "$dest/" 'walk(if type == "string" then ltrimstr($p) else . end)' > "$OUT/$name.all.json"

    jq '[.[] | {crate, status, entrypoints, parse_failures}]' "$OUT/$name.all.json" > "$OUT/$name.runs.json"
    # A root crate's run also covers the member crates below it, which are
    # audited on their own lines too: keep each finding once, first seen.
    jq 'reduce .[].findings[]? as $f ([]; if any(.[]; . == $f) then . else . + [$f] end)' \
        "$OUT/$name.all.json" > "$OUT/$name.findings.json"
    rm "$OUT/$name.all.json"
    printf '%-28s crates=%-3s partial=%-2s findings=%s (non-INFO %s)\n' "$name" \
        "$(wc -l < "$OUT/$name.crates.txt" | tr -d ' ')" \
        "$(jq '[.[] | select(.status != "ok")] | length' "$OUT/$name.runs.json")" \
        "$(jq 'length' "$OUT/$name.findings.json")" \
        "$(jq '[.[] | select(.severity != "Info")] | length' "$OUT/$name.findings.json")"
done
