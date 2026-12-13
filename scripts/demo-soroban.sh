#!/usr/bin/env bash
# EPIC Soroban demo — for recording the Instawards demo video / asciinema cast.
# Run from repo root after: git checkout 59d35e1 && cargo build --release
# Press Enter to advance each step.
set -u
EPIC=./target/release/epic
FX=crates/epic-soroban/tests/fixtures
SOLIS="${SOLIS:-$HOME/solis-escrow}"

step() { echo; echo "────────────────────────────────────────"; echo "▶ $1"; echo "────────────────────────────────────────"; read -r -p "" _; }
show() { sed -n '/pub fn/,/^    }/p' "$1/src/lib.rs"; }
run()  { echo "\$ epic soroban-audit $1"; $EPIC soroban-audit "$1"; }

echo "EPIC — path-sensitive require_auth analysis for Soroban"
echo "commit: $(git rev-parse --short HEAD)"

step "1. require_auth is present... but only on one branch"
show $FX/soroban-withdraw-one-branch-vulnerable
step "   A pattern scanner sees require_auth and passes it. EPIC:"
run $FX/soroban-withdraw-one-branch-vulnerable

step "2. Fixed version: auth on every path"
show $FX/soroban-withdraw-one-branch-fixed
run $FX/soroban-withdraw-one-branch-fixed

step "3. Auth AFTER the write — Soroban rolls back on auth failure, so this is safe. No false alarm:"
show $FX/soroban-write-then-auth
run $FX/soroban-write-then-auth

step "4. Auth hidden inside a helper that only authorizes sometimes"
run $FX/soroban-helper-conditional-auth

step "5. When EPIC can't prove it, it says INCONCLUSIVE — it doesn't guess"
run $FX/soroban-second-hop-inconclusive

if [ -d "$SOLIS" ]; then
  step "6. A real contract (Solis Escrow): every mutating entrypoint authorizes first"
  run "$SOLIS"
fi

step "7. SARIF output for CI"
$EPIC soroban-audit $FX/soroban-withdraw-one-branch-vulnerable --format sarif | head -30

echo; echo "Reproduce: github.com/epic-sec/epic @ 59d35e1"
