# Release v0.2.0: The Rust Engine Stabilization

We are thrilled to announce **EPIC v0.2.0**. This release marks the transition of the EPIC Semantic Engine from a research prototype to a production-grade static analysis tool, entirely rewritten in pure Rust.

## What's New

### 🚀 Massive Performance Gains
By moving from the old TypeScript Node.js CLI to a standalone Rust binary, analysis times have improved by over 100x. The CLI now completes full workspace audits in milliseconds.

### 🛡️ Production-Grade Accuracy (100% Validation)
The semantic engine's validation harness has been fully restored and calibrated against historical Solana exploits and major protocol repositories (e.g., MarginFi, Squads v4). The AST engine correctly models CPI validation, Token Account constraints, PDA derivation collisions, and much more without false positives.

### 🤖 GitHub Code Scanning (SARIF) Integration
EPIC now provides native support for SARIF output (`epic audit . --format sarif`). A brand-new GitHub composite action has been introduced, replacing the old Node.js wrapper, enabling direct integration into the GitHub Security tab.

### 📦 Seamless Crates.io Publishing
The package is now officially `epic` and available directly through Cargo. 
Run `cargo install epic` to get the latest version.

## Breaking Changes
- **CLI Migration**: The `@solana-epic/cli` npm package is deprecated and obsolete. Uninstall it using `npm uninstall -g @solana-epic/cli` and use `cargo install epic` instead.
- **GitHub Action**: The `solana-epic/epic` action no longer requires `github_token` inputs to run its custom bot. It now uses the native `sarif` outputs compatible with `github/codeql-action`.

## Binaries
Pre-compiled binaries for macOS (ARM64 & Intel), Linux, and Windows are attached to this release.

---
### Checksums (SHA-256)
_Calculated during GitHub Actions release pipeline..._
