# EPIC GitHub Action

Runs `epic audit` (Solana Anchor) or `epic soroban-audit` (Stellar Soroban)
in CI, uploads the SARIF report to GitHub Code Scanning, and fails the job
when a finding reaches `fail-on`.

## Usage

```yaml
name: EPIC
on: [pull_request]

jobs:
  epic:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # for the SARIF upload
    steps:
      - uses: actions/checkout@v4
      - uses: epic-sec/epic/github-action@main
        with:
          command: audit        # or soroban-audit
          path: .
          fail-on: high
```

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `command` | `audit` | `audit` for Solana Anchor, `soroban-audit` for Stellar Soroban |
| `path` | `.` | Repository, program or contract crate to audit |
| `format` | `sarif` | `human`, `json` or `sarif` |
| `fail-on` | `high` | Lowest severity that fails the job: `critical`, `high`, `medium`, `low`, `never` |
| `upload-sarif` | `true` | Upload to Code Scanning (only when `format` is `sarif`) |

## Exit codes

The job fails with the CLI's exit code: `1` findings at or above `fail-on`,
`2` partial run (a file failed to parse, or nothing was found to analyze),
`3` tool error. The SARIF upload runs either way.

## Installation

The action runs `cargo install epic --locked` unless `epic` is already on
`PATH`. This compiles from source, so the first run takes a few minutes; a
cached `~/.cargo/bin` or a prebuilt binary from the
[GitHub releases](https://github.com/epic-sec/epic/releases) skips it.

## License

MIT
