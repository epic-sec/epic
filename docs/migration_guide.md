# Migration Guide: NPM to Rust CLI

The EPIC Semantic Engine has been rewritten from TypeScript to pure Rust to dramatically improve performance, security, and developer experience.

## Uninstalling the Legacy NPM Package
If you previously installed EPIC via npm, you must uninstall it to prevent conflicts:

```bash
npm uninstall -g @solana-epic/cli
```

## Installing the New Rust Binary
Install the new Rust version via Cargo:

```bash
cargo install epic --locked
```
This installs 0.5.1 or newer, which covers Solana (`epic audit`) and Stellar
Soroban (`epic soroban-audit`). *(For pre-compiled binaries, check the GitHub Releases page).*

**Upgrading from `epic` 0.4 or earlier:** `epic audit` now exits non-zero:
1 when a finding reaches `--fail-on` (default `high`), 2 for a partial run,
3 for a tool error. Pass `--fail-on never` to keep the old always-zero
behaviour for findings.

## Command Changes
The new CLI offers a streamlined, developer-first experience.

### Auditing
**Old (TypeScript):**
```bash
epic analyze ./my-program
```

**New (Rust):**
```bash
epic audit ./my-program
```
*(You can also use `epic audit . --format sarif` for GitHub Code Scanning integration).*

### Diffing Workspaces
**Old (TypeScript):**
```bash
epic diff ./v1 ./v2
```

**New (Rust):**
```bash
epic diff ./v1 ./v2
```

## GitHub Actions Migration
If you use the EPIC GitHub Action, update your workflow from using the Node-based version to the new composite action:

**`.github/workflows/epic.yml`**
```yaml
name: Security Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run EPIC
        uses: epic-sec/epic/github-action@main
        with:
          path: '.'
          format: 'sarif'
```
