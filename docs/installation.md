# EPIC Installation Guide

The EPIC Semantic Engine is now a standalone Rust binary, for Solana Anchor programs and Stellar Soroban contracts.

## Option 1: Install from crates.io (Recommended)
```bash
cargo install epic --locked
```
Requires Rust 1.85 or newer. One binary covers Solana Anchor (`epic audit`)
and Stellar Soroban (`epic soroban-audit`).

## Option 2: Pre-compiled Binaries
You can download the pre-compiled binaries from the GitHub Releases page.
Supported platforms:
- macOS (Apple Silicon / ARM64)
- macOS (Intel / x64)
- Linux (x64)
- Windows (x64)

Extract the binary and place it in your `$PATH`.

## Option 3: Build from Source
```bash
git clone https://github.com/epic-sec/epic.git
cd epic
cargo install --path crates/epic-cli
```

## Verifying Installation
Once installed, verify the installation by running:
```bash
epic doctor
```
If you see a healthy environment output, EPIC is successfully installed and ready to audit your workspaces!
