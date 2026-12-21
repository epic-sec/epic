#!/usr/bin/env bash
# Fetches the pinned Soroban corpora (bench/soroban-corpus.toml) into a
# gitignored directory and runs `epic soroban-audit` over them, writing
# JSON results and a summary to bench/results/soroban/. Re-run to
# reproduce; existing clones are checked out to their pin again rather
# than re-cloned. Mirrors scripts/sweep.sh.
#
# Two roles, reported separately and never summed:
#   precision - every contract crate is audited; raw/unique/severity
#               counts feed the TP/FP classification in
#               docs/soroban-eval.md
#   recall    - detector test cases with known answers. A naive
#               "vulnerable fires / remediated is clean" count is
#               misleading here: EPIC can fire on an unrelated unguarded
#               function in the same crate and so "pass" a vulnerable case
#               without detecting the bug the detector is about. So this
#               records *which function* was flagged and judges a detector
#               by whether its verdict actually discriminates between the
#               vulnerable and remediated twins.
set -uo pipefail
# Byte order for every sort and glob, so output and digests don't depend
# on the machine's locale (en_US sorts `increment_with_fuzz/` first).
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORPUS_DIR="$REPO_ROOT/bench/soroban-corpus"
RESULTS_DIR="$REPO_ROOT/bench/results/soroban"
MANIFEST="$REPO_ROOT/bench/soroban-corpus.toml"
SUMMARY="$RESULTS_DIR/summary.md"

mkdir -p "$CORPUS_DIR" "$RESULTS_DIR/raw"

echo "Building epic (release)..."
cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p epic >/dev/null
EPIC="$REPO_ROOT/target/release/epic"

# `soroban-audit` exits 1 on findings and 2 on a partial run, so every
# invocation here is wrapped to keep a non-zero exit from aborting the
# script. Completeness is read from the JSON envelope's `status` instead.
run_json() { "$EPIC" soroban-audit "$1" --format json 2>/dev/null; }

names=(); repos=(); commits=(); roles=(); subdirs=(); detectors=()
name=""; repo=""; commit=""; role=""; subdir=""; dets=""
flush() {
    if [[ -n "$name" ]]; then
        names+=("$name"); repos+=("$repo"); commits+=("$commit")
        roles+=("$role"); subdirs+=("$subdir"); detectors+=("$dets")
    fi
}
while IFS= read -r line; do
    case "$line" in
        '[[corpus]]') flush; name=""; repo=""; commit=""; role=""; subdir=""; dets="" ;;
        name\ =\ *)      name=$(sed -E 's/name = "(.*)"/\1/' <<<"$line") ;;
        repo\ =\ *)      repo=$(sed -E 's/repo = "(.*)"/\1/' <<<"$line") ;;
        commit\ =\ *)    commit=$(sed -E 's/commit = "(.*)"/\1/' <<<"$line") ;;
        role\ =\ *)      role=$(sed -E 's/role = "(.*)"/\1/' <<<"$line") ;;
        subdir\ =\ *)    subdir=$(sed -E 's/subdir = "(.*)"/\1/' <<<"$line") ;;
        detectors\ =\ *) dets=$(sed -E 's/detectors = "(.*)"/\1/' <<<"$line") ;;
    esac
done < "$MANIFEST"
flush

for i in "${!names[@]}"; do
    # field and holdout corpora belong to scripts/soroban-field.sh, not this gate
    [[ "${roles[$i]}" == "precision" || "${roles[$i]}" == "recall" ]] || continue
    n="${names[$i]}"; dest="$CORPUS_DIR/$n"
    if [[ ! -d "$dest/.git" ]]; then
        echo "Cloning $n..."
        git clone --quiet "${repos[$i]}" "$dest"
    fi
    echo "Checking out $n @ ${commits[$i]}..."
    (cd "$dest" && { git checkout --quiet "${commits[$i]}" 2>/dev/null \
        || { git fetch --quiet origin "${commits[$i]}" && git checkout --quiet "${commits[$i]}"; }; })
done

PRECISION_RAW=0; PRECISION_CRATES=0
: > "$RESULTS_DIR/recall.tsv"

for i in "${!names[@]}"; do
    n="${names[$i]}"; dest="$CORPUS_DIR/$n"

    if [[ "${roles[$i]}" == "precision" ]]; then
        echo "Auditing $n (precision)..."
        # A contract crate: a Cargo.toml depending on soroban-sdk whose own
        # src/ contains a #[contractimpl].
        : > "$RESULTS_DIR/raw/$n.crates.txt"
        while IFS= read -r ct; do
            d=$(dirname "$ct")
            # Same deployable-crate rule as scripts/soroban-field.sh: skip
            # mock and test-support crates, which build only for a repo's own
            # tests. (soroban-examples has none, so this is a no-op here; kept
            # identical so the two harnesses select crates the same way.)
            case "/${d#"$dest"/}/" in */tests/*|*/mock/*|*/mocks/*|*/test-support/*) continue ;; esac
            grep -rqs "contractimpl" "$d/src" 2>/dev/null && echo "$d" >> "$RESULTS_DIR/raw/$n.crates.txt"
        done < <(grep -rl "soroban-sdk" --include=Cargo.toml "$dest" | sort)

        : > "$RESULTS_DIR/raw/$n.findings.json"
        tmp=$(mktemp -d)
        while IFS= read -r d; do
            safe=$(sed "s#^$dest/##; s#/#_#g" <<<"$d")
            run_json "$d" | jq '.findings' > "$tmp/$safe.json"
        done < "$RESULTS_DIR/raw/$n.crates.txt"
        jq -s 'add' "$tmp"/*.json > "$RESULTS_DIR/raw/$n.findings.json"
        rm -rf "$tmp"

        PRECISION_CRATES=$(wc -l < "$RESULTS_DIR/raw/$n.crates.txt" | tr -d ' ')
        PRECISION_RAW=$(jq 'length' "$RESULTS_DIR/raw/$n.findings.json")
        echo "$n: $PRECISION_CRATES crates, $PRECISION_RAW findings"
    fi

    if [[ "${roles[$i]}" == "recall" ]]; then
        echo "Auditing $n (recall)..."
        for det in ${detectors[$i]}; do
            for kind in vulnerable remediated; do
                base="$dest/${subdirs[$i]}/$det/$kind"
                [[ -d "$base" ]] || continue
                for case_dir in "$base"/*/; do
                    [[ -d "$case_dir/src" ]] || continue
                    case_name=$(basename "$case_dir")
                    out=$(run_json "${case_dir%/}")
                    # Deploy-time INFO notes are not detections.
                    count=$(jq '[.findings[] | select(.severity != "Info")] | length' <<<"$out")
                    # rule:function, e.g. 002:set_admin -- which rule fired
                    # matters as much as where. A trailing `?` marks an
                    # INCONCLUSIVE finding: a refusal to judge, not a claim.
                    fns=$(jq -r '[.findings[] | select(.severity != "Info") | ((.rule_id | sub("EPIC-SOROBAN-"; "")) + ":" + (.message | capture("in `(?<f>[^`]+)`").f) + (if .confidence == "Inconclusive" then "?" else "" end))] | unique | join(",")' <<<"$out")
                    status=$(jq -r '.status' <<<"$out")
                    if [[ "$status" != "ok" ]]; then
                        # an incomplete run is neither a detection nor clean
                        verdict="PARTIAL-RUN"
                    elif [[ "$kind" == "vulnerable" ]]; then
                        [[ "$count" -ge 1 ]] && verdict="FIRES" || verdict="MISS"
                    else
                        [[ "$count" -eq 0 ]] && verdict="CLEAN" || verdict="STILL-FIRES"
                    fi
                    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$det" "$kind" "$case_name" "$count" "${fns:--}" "$verdict" \
                        >> "$RESULTS_DIR/recall.tsv"
                done
            done
        done
    fi
done

{
    echo "# Soroban eval summary"
    echo
    echo "Generated by \`scripts/soroban-eval.sh\` against the pins in"
    echo "\`bench/soroban-corpus.toml\`. Classification of the precision"
    echo "findings is in \`docs/soroban-eval.md\`."
    echo
    echo "## Precision (stellar/soroban-examples)"
    echo
    echo "| Metric | Value |"
    echo "|---|---|"
    echo "| Contract crates audited | $PRECISION_CRATES |"
    echo "| Findings (raw) | $PRECISION_RAW |"
    for sev in Critical High Medium Warning Info; do
        c=$(jq --arg s "$sev" '[.[] | select(.severity == $s)] | length' \
            "$RESULTS_DIR/raw/soroban-examples.findings.json")
        [[ "$c" == "0" ]] || echo "| $sev | $c |"
    done
    echo
    echo "## Recall (CoinFabrik/scout-audit test cases)"
    echo
    echo "Judged per detector, by whether the verdict *discriminates*"
    echo "between a vulnerable case and its remediated twin. Firing on an"
    echo "unrelated unguarded function in the same crate is not detection,"
    echo "so the flagged function is recorded for every case."
    echo
    echo "| Detector | Verdict |"
    echo "|---|---|"
    for det in $(cut -f1 "$RESULTS_DIR/recall.tsv" | sort -u); do
        vuln_total=$(awk -F'\t' -v d="$det" '$1==d && $2=="vulnerable"' "$RESULTS_DIR/recall.tsv" | wc -l | tr -d ' ')
        vuln_fire=$(awk -F'\t' -v d="$det" '$1==d && $2=="vulnerable" && $6=="FIRES"' "$RESULTS_DIR/recall.tsv" | wc -l | tr -d ' ')
        rem_total=$(awk -F'\t' -v d="$det" '$1==d && $2=="remediated"' "$RESULTS_DIR/recall.tsv" | wc -l | tr -d ' ')
        rem_clean=$(awk -F'\t' -v d="$det" '$1==d && $2=="remediated" && $6=="CLEAN"' "$RESULTS_DIR/recall.tsv" | wc -l | tr -d ' ')
        vuln_fns=$(awk -F'\t' -v d="$det" '$1==d && $2=="vulnerable" {print $5}' "$RESULTS_DIR/recall.tsv" | sort -u | paste -sd';' -)
        rem_fns=$(awk -F'\t' -v d="$det" '$1==d && $2=="remediated" {print $5}' "$RESULTS_DIR/recall.tsv" | sort -u | paste -sd';' -)
        # Signal: a rule with an Asserted finding in every vulnerable case and
        # in no remediated one -- detection of the detector's own subject
        # even when an unrelated function in the same crate (typically an
        # unguarded `initialize`) fires in both.
        signal=$(awk -F'\t' -v d="$det" -v n="$vuln_total" '
            $1==d { delete seen; split($5, a, ",")
                    for (k in a) if (a[k] !~ /[?]$/ && a[k] != "-") { split(a[k], rf, ":"); seen[rf[1]] = 1 }
                    for (x in seen) { if ($2=="vulnerable") v[x]++; else r[x]++ } }
            END { for (x in v) if (v[x]==n && !(x in r)) print x }' "$RESULTS_DIR/recall.tsv" | sort | paste -sd',' -)
        if [[ "$vuln_fire" == "$vuln_total" && "$rem_clean" == "$rem_total" ]]; then
            v="DISCRIMINATED ($vuln_fire/$vuln_total fire, $rem_clean/$rem_total clean)"
        elif [[ -n "$signal" ]]; then
            v="SIGNAL via EPIC-SOROBAN-$signal -- Asserted in $vuln_total/$vuln_total vulnerable, 0/$rem_total remediated ($rem_clean/$rem_total remediated fully clean)"
        elif [[ "$vuln_fns" == "$rem_fns" ]]; then
            v="**NO SIGNAL** -- flags the same function (\`$vuln_fns\`) in both; the detector's own subject is never reached"
        else
            v="PARTIAL ($vuln_fire/$vuln_total fire, $rem_clean/$rem_total clean)"
        fi
        echo "| $det | $v |"
    done
    echo
    echo "| Detector | Kind | Case | Findings | Flagged fn | Verdict |"
    echo "|---|---|---|---|---|---|"
    awk -F'\t' '{print "| " $1 " | " $2 " | " $3 " | " $4 " | \`" $5 "\` | " $6 " |"}' "$RESULTS_DIR/recall.tsv"
} > "$SUMMARY"

echo
echo "Precision: $PRECISION_CRATES crates, $PRECISION_RAW findings"
echo "Recall:    see per-detector verdicts in $SUMMARY"
cat "$SUMMARY"
