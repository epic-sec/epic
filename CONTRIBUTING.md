# Contributing to EPIC

Thank you for your interest in contributing to EPIC! We welcome contributions from Solana protocol engineers, developer experience enthusiasts, and Rust developer tooling enthusiasts.

This guide will walk you through setting up your local environment, building the codebase, and running tests.

---

## Code of Conduct

As a contributor, you agree to uphold our values of:
*   **Trust and Correctness**: EPIC is a security safety tool. Analysis must be deterministic: the same input gives byte-identical output.
*   **Developer Focus**: Keep tools fast, clean, and local-first. We do not integrate tracking, analytics, or third-party SaaS dependencies.

---

## Getting Started

### Prerequisites
*   **Rust and Cargo**, 1.85 or newer (`rustup` recommended)
*   `jq` and `git`, for the regression scripts

### 1. Repository Setup
```bash
git clone https://github.com/epic-sec/epic.git
cd epic
cargo build --workspace
```

---

## Workspace Architecture

A Cargo workspace of four crates under `crates/`:

*   `crates/epic-core` (published as `epic-ir`, library name `epic_core`): IR, AST, CFG/SSA, dominance, findings and SARIF output.
*   `crates/epic-solana`: the Solana/Anchor frontend and the `EPIC-SEC-*` rules.
*   `crates/epic-soroban`: the Soroban frontend and the `EPIC-SOROBAN-*` rules. Depends only on `epic-core`.
*   `crates/epic-cli` (published as `epic`): the `epic` binary.

---

## Development Workflow

### Checks CI runs
```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Regression gate
A change to analysis code must not move the evaluation outputs unless that
is the point of the change:

```bash
scripts/sweep.sh           # Solana sweep, must stay at Total 248
scripts/soroban-eval.sh    # Soroban corpora
scripts/eval-digests.sh    # compare with docs/soroban-eval.md
```

### Documentation Policy
*   **Do not delete or modify docstrings/comments** unless you are directly correcting outdated behavior.
*   Write clean, self-documenting code.
*   Keep user guides and documentation updated inside `/docs`.

---

## Submitting Pull Requests

1.  Create a feature branch from `main` (e.g., `git checkout -b feature/my-feature`).
2.  Make your changes. Ensure you add unit tests if you are introducing new logic or resolving bugs.
3.  Run the CI checks above locally, and the regression gate if you touched analysis code.
4.  Commit your changes following standard commit conventions.
5.  Open a Pull Request against the `main` branch. CI must pass cleanly before merge.
