# CLI Reference

EPIC CLI (`epic`) provides Upgrade Intelligence for Solana programs.

---

## Commands

### 1. `epic check` (Compatibility Analysis)
Compare two Solana program versions and perform a Compatibility Analysis to prevent mainnet state corruption.
```bash
epic check <old_path> <new_path> [options]
```
*   **Arguments**:
    *   `<old_path>`: Path to the old program version source directory.
    *   `<new_path>`: Path to the new program version source directory.
*   **Options**:
    *   `-f, --format <format>`: Output format (text, json).

### 2. `epic audit` (Security Audit)
Perform a Security Audit against a repository to catch missing invariants.
```bash
epic audit [path] [options]
```
*   **Arguments**:
    *   `[path]`: Directory or file path to scan (defaults to `.`).
*   **Options**:
    *   `-f, --format <format>`: Output format. Supported options: `text`, `json`, `sarif`, `markdown` (defaults to `text`).
    *   `--include-tests`: Include test directories in the scan.

### 3. `epic doctor` (Environment Diagnostics)
Run Environment Diagnostics to verify dependencies.
```bash
epic doctor
```

### 4. `epic analyze` (Workspace Analysis)
Run a Workspace Analysis to scan a Solana program and report state account sizes.
```bash
epic analyze <path>
```
*   **Arguments**:
    *   `<path>`: Path to Anchor project, source directory, or file.

### 5. `epic rules`
List all security rules implemented in EPIC.
```bash
epic rules
```

### 6. `epic explain`
Print detailed explanations, threat models, and code examples for a specific rule.
```bash
epic explain <rule_id>
```
*   **Arguments**:
    *   `<rule_id>`: The rule identifier (e.g. `EPIC-SEC-004`).


### 7. `epic soroban-audit` (Soroban Authorization Audit)

Audits a Soroban contract for a state write or token transfer reachable
without a dominating `require_auth` (`EPIC-SOROBAN-001`).

```bash
epic soroban-audit ./my-contract
epic soroban-audit ./my-contract --format json
epic soroban-audit ./my-contract --fail-on critical
```

| Flag | Values | Default |
|---|---|---|
| `--format` | `human`, `json`, `sarif` | `human` |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `never` | `high` |

`low` is an alias for the `Warning` level, the lowest real severity.
Deploy-time `INFO` findings never cause a non-zero exit.

**Exit codes** (this command only — `epic audit` always exits 0):

| Code | Meaning |
|---|---|
| 0 | analysed; nothing at or above the threshold |
| 1 | findings at or above `--fail-on` |
| 2 | incomplete run: a file failed to parse, or 0 entrypoints found |
| 3 | tool error (e.g. the path does not exist) |

Code 2 takes precedence over 1: an analysis that did not fully run must
not report a clean pass/fail verdict. **0 entrypoints is a blind spot, not
a verified-clean crate.**

`--format json` prints an envelope, not a bare array:

```json
{
  "schema_version": 1,
  "status": "ok",
  "entrypoints": 12,
  "parse_failures": [],
  "findings": [ ... ]
}
```

`status` is `ok`, `partial` or `error`.
