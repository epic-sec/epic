# CLI Reference

`epic` is one binary with seven commands. Every one of them reads source
code and never builds, runs or deploys it.

| Command | What it does |
|---|---|
| [`epic soroban-audit [PATH]`](#epic-soroban-audit) | Audits a Stellar Soroban contract crate for authorization bugs |
| [`epic audit [PATH]`](#epic-audit) | Audits a Solana Anchor program or workspace |
| [`epic coverage [PATH]`](#epic-coverage) | Reports how much of an Anchor program `audit` could actually analyze |
| [`epic check [PATH]`](#epic-check) | Parses every `.rs` file and reports the ones that fail |
| [`epic diff <OLD> <NEW>`](#epic-diff) | Compares the account layouts of two versions of an Anchor program |
| [`epic explain <RULE_ID>`](#epic-explain) | Prints what a rule means and how to fix what it reports |
| [`epic doctor`](#epic-doctor) | Prints the version and what kind of project the current folder is |

`PATH` defaults to the current directory. `epic --version` prints the
version; `epic --help` and `epic <command> --help` print usage.

---

## Exit codes

All commands share one set.

| Code | Meaning |
|---|---|
| 0 | The command ran completely and found nothing at or above the threshold |
| 1 | Findings at or above `--fail-on` (`audit` and `soroban-audit` only) |
| 2 | Incomplete run: a file could not be read or parsed, or nothing was found to analyze. Also a command line that could not be understood (an unknown flag, a missing argument) |
| 3 | Tool error: the path does not exist, an unknown rule id, an unsupported format, an internal error |

Code 2 takes precedence over 1. An analysis that did not fully run must
not report a clean pass or fail verdict, so **a run that exits 2 is never
a clean result**, whatever it printed. Before 0.5.1 `epic audit` always
exited 0.

`coverage`, `explain` and `doctor` report and do not judge: they exit 0
unless the path or the rule id does not exist.

### What is read

Only regular files named `*.rs`, each up to 64 MiB. A symbolic link is
followed to the file it names. Anything else with that name (a device, a
named pipe, a directory) is not opened, and a larger file is reported as
one that could not be read, so a repository cannot make a run hang or
take all the memory by what it puts on disk.

---

## `epic soroban-audit`

Audits a Soroban contract crate for:

- `EPIC-SOROBAN-001`: a storage write or token movement that can be
  reached on a path with no `require_auth` before it;
- `EPIC-SOROBAN-002`: an admin or owner slot handed to an address that
  never authorized.

```bash
epic soroban-audit ./my-contract
epic soroban-audit ./my-contract --format json
epic soroban-audit ./my-contract --format sarif > epic.sarif
epic soroban-audit ./my-contract --fail-on critical
```

| Flag | Values | Default |
|---|---|---|
| `-f`, `--format` | `human`, `json`, `sarif` | `human` |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `never` | `high` |

`--fail-on` is the lowest severity that makes the command exit 1. `low`
is an alias for the `Warning` level, the lowest real severity. Deploy-time
`INFO` findings (a write in `__constructor`, code in a mock, test or
example crate, code behind a feature that is off by default) never cause a
non-zero exit.

`PATH` is a contract crate (the folder with `Cargo.toml` and `src/`).
The audit follows the crate's module tree from `src/lib.rs`, so tests,
`#[cfg(test)]` modules and files no `mod` declares are not analyzed. A
folder with no crate root of its own (a workspace, a loose folder of
sources) is walked file by file instead, and then every `.rs` file under
it counts. For a workspace, run the command once per contract crate to
get the module-tree result.

### What "incomplete" means

The command exits 2, and says so, when:

- **0 entrypoints were found.** This is a blind spot, not a verified-clean
  crate.
- **A file could not be read or parsed.** The entrypoints and helpers it
  defines were not analyzed. The report names each file and why.
- **A file was refused.** Source that nests brackets more than 256 levels
  deep, or runs one expression or type for more than 4,096 tokens with no
  `;` or `,` (`a = a = a = ..`, `x.f().f().f()..`, `Vec<Vec<Vec<..`), is
  reported as a file that could not be parsed. No hand-written contract
  comes near either limit (the longest run in 4,303 real Rust source
  files surveyed is 390 tokens); generated or hostile input
  used to crash the process instead.

### JSON output

`--format json` prints one object:

```json
{
  "entrypoints": 1,
  "findings": [
    {
      "confidence": "Asserted",
      "location": {
        "column": 0,
        "file": "my-contract/src/lib.rs",
        "line": 11,
        "node_id": 0,
        "statement_index": null
      },
      "message": "storage write (.set) in `set_admin` is reachable on a path that never calls `require_auth`/`require_auth_for_args`.",
      "rule_id": "EPIC-SOROBAN-001",
      "severity": "Critical",
      "target_symbol": 0,
      "witness": {
        "check": null,
        "path": [{ "label": "node 0", "line": 11 }]
      }
    }
  ],
  "parse_errors": [],
  "parse_failures": [],
  "schema_version": 1,
  "status": "ok"
}
```

| Field | Meaning |
|---|---|
| `schema_version` | `1`. Bumped only for a breaking change |
| `status` | `ok`, `partial` (the run would exit 2) or `error` (the path does not exist) |
| `entrypoints` | Contract functions found and analyzed |
| `parse_failures` | Paths of the files that could not be analyzed |
| `parse_errors` | The same files as `{ "file", "error" }`, with the reason and, when there is one, the line |
| `findings` | The findings. `severity` is `Critical`, `High`, `Medium`, `Warning` or `Info`; `confidence` is `Asserted` or `Inconclusive` |

`witness.path` is the route from the function's entry through the write
to a normal return, one step per block of the control-flow graph.
`witness.check`, when present, is the `require_auth` that exists but does
not cover that route. A route longer than 64 steps on either side of the
write keeps both ends and one step labelled `... N steps omitted ...`.

### SARIF output

`--format sarif` prints SARIF 2.1.0 for GitHub code scanning. Each
finding's route is a `codeFlow`. An incomplete run sets
`executionSuccessful` to `false` and lists the files that were skipped as
notifications. SARIF repeats each route in full, so it is the largest of
the three formats: a generated function with thousands of findings can
produce a report of hundreds of megabytes.

---

## `epic audit`

Audits a Solana Anchor program or workspace with the `EPIC-SEC-*` rules.

```bash
epic audit ./my-program
epic audit ./my-program --format sarif --fail-on critical
```

| Flag | Values | Default |
|---|---|---|
| `-f`, `--format` | `human`, `json`, `sarif` | `human` |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `never` | `high` |

Every `.rs` file under `PATH` is read, except build output (`target/`
next to a `Cargo.toml`), `node_modules/` and `.git/`.

`--format json` prints a bare array of findings, in the same shape as the
`findings` array above. It has no envelope, so an incomplete run shows
only in the exit code and on stderr: exit 2 when a file failed to parse or
0 instruction handlers were found.

---

## `epic coverage`

Reports how much of an Anchor program's instruction surface `audit`
analyzed: handlers found, handlers resolved to their `Accounts` struct,
handlers fully analyzed, why any other was skipped or only partly seen,
and how many of each handler's writes the rules can see.

```bash
epic coverage ./my-program
epic coverage ./my-program --format json
```

| Flag | Values | Default |
|---|---|---|
| `-f`, `--format` | `human`, `json` | `human` |

There is no SARIF output; `--format sarif` is a tool error (exit 3).

---

## `epic check`

Parses every `.rs` file under `PATH` and lists the ones that fail. It runs
no rules. Use it to find out why an audit was incomplete.

```bash
epic check ./my-program
```

Exits 0 when every file parsed, 2 when a file failed or no `.rs` file was
found.

---

## `epic diff`

Compares the account structs of two versions of an Anchor program and
reports changes that break accounts already on chain: a field added,
removed, reordered or retyped, an account that grew or shrank.

```bash
epic diff ./program-v1 ./program-v2
```

Both arguments are required. Exits 0 when both versions were read
completely, 2 when a file in either could not be parsed (a type defined in
it is missing from the comparison). The risk level is in the report, not
in the exit code.

---

## `epic explain`

Prints a rule's description, risk, impact, fix and an example.

```bash
epic explain EPIC-SOROBAN-001
epic explain epic-sec-002
```

The rule id is not case-sensitive. Known rules: `EPIC-SOROBAN-001`,
`EPIC-SOROBAN-002`, `EPIC-SEC-001` to `EPIC-SEC-007`, `EPIC-SEC-009`,
`EPIC-SEC-010`, `EPIC-SEC-ARITH`, `EPIC-SEC-PDA` and `EPIC-SEC-TOKEN`. An
unknown id prints the list and exits 3.

---

## `epic doctor`

Prints the installed version, the Rust version it was built for, the
platform, the number of rules, and which audit command fits the current
folder.

```bash
epic doctor
```

---

## Colour

Human output is coloured in EPIC's gold: 24-bit where the terminal sets
`COLORTERM=truecolor`, the 256-colour palette otherwise. It is plain when
piped or when `NO_COLOR` is set; `CLICOLOR_FORCE=1` forces colour. JSON
and SARIF output is never coloured.
