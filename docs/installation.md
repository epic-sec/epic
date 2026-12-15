# EPIC Installation Guide

The EPIC Semantic Engine is now a standalone Rust binary, providing massive performance improvements and stronger static analysis guarantees for Solana Anchor programs.

## Option 1: Install with Cargo from GitHub (Recommended)
```bash
cargo install --git https://github.com/epic-sec/epic --tag v0.5.0 epic-cli
```
v0.5.0 isn't on crates.io yet; crates.io has 0.4.0 (Solana only). `cargo install epic` therefore installs
0.4.0, without Soroban support.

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
