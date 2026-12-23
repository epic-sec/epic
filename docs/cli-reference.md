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
Audit a Solana Anchor program or workspace with the `EPIC-SEC-*` rules.
```bash
epic audit [path] [options]
epic audit ./my-program --format sarif --fail-on critical
```
*   **Arguments**:
    *   `[path]`: Directory to scan (defaults to `.`).
*   **Options**:
    *   `-f, --format <format>`: `human`, `json` or `sarif` (defaults to `human`). `json` is a bare array of findings.
    *   `--fail-on <level>`: `critical`, `high`, `medium`, `low` or `never` (defaults to `high`).

Exit codes are the same as `soroban-audit` (below): 0 clean, 1 findings at
or above `--fail-on`, 2 incomplete run (a file failed to parse, or 0
instruction handlers found), 3 tool error such as a missing path. Before
0.5.1 `epic audit` always exited 0.

`check`, `coverage`, `diff` and `explain` use the same codes: 3 for a
path that does not exist or a rule id `explain` does not know, 2 when a
file could not be read or parsed.

Human output is coloured in EPIC's gold (24-bit where the terminal sets
`COLORTERM=truecolor`, the 256-colour palette otherwise). It is plain
when piped or when `NO_COLOR` is set; `CLICOLOR_FORCE=1` forces colour.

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
without a dominating `require_auth` (`EPIC-SOROBAN-001`), or an admin slot
handed to an address that never authorized (`EPIC-SOROBAN-002`).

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

**Exit codes** (shared with `epic audit`):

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
  "parse_errors": [],
  "findings": [ ... ]
}
```

`status` is `ok`, `partial` or `error`. `parse_failures` lists the paths
of files that failed to parse; `parse_errors` gives the same files as
`{ "file", "error" }` with syn's message (and line, when it has one).
