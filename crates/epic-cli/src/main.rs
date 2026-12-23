mod ui;
use clap::{builder::Styles, Parser, Subcommand, ValueEnum};

use crate::ui::{
    create_spinner, print_banner, print_deploy_time_section, print_diagnostics_report,
    print_doc_card, print_error, print_footer, print_info, print_section_header, print_success,
    print_warning, Scope,
};
use epic_solana::{
    compare_workspaces, format_impact_terminal, generate_aggregated_impact, Workspace,
};

/// Severity threshold for a non-zero exit. `Low` maps to `RuleSeverity::
/// Warning`, the lowest real severity -- `Info` is deliberately
/// unreachable, so deploy-time constructor notes never fail a build.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, ValueEnum)]
enum FailOn {
    Critical,
    High,
    Medium,
    Low,
    Never,
}

impl FailOn {
    fn threshold(self) -> Option<epic_core::findings::RuleSeverity> {
        use epic_core::findings::RuleSeverity as S;
        match self {
            FailOn::Critical => Some(S::Critical),
            FailOn::High => Some(S::High),
            FailOn::Medium => Some(S::Medium),
            FailOn::Low => Some(S::Warning),
            FailOn::Never => None,
        }
    }
}

/// `--help` in the logo's gold. 256-colour codes, which every terminal
/// that shows colour at all understands.
fn cli_styles() -> Styles {
    use clap::builder::styling::{Ansi256Color, AnsiColor, Color, Style};
    let gold = Style::new().fg_color(Some(Color::Ansi256(Ansi256Color(179))));
    let gold_hi = Style::new().fg_color(Some(Color::Ansi256(Ansi256Color(221))));
    Styles::styled()
        .header(gold.bold())
        .usage(gold.bold())
        .literal(gold_hi.bold())
        .placeholder(gold)
        .error(AnsiColor::Red.on_default().bold())
        .valid(AnsiColor::Green.on_default().bold())
        .invalid(AnsiColor::Yellow.on_default().bold())
}

#[derive(Parser)]
#[command(
    name = "epic",
    about = "EPIC is a compiler-grade semantic security engine for smart contracts.",
    long_about = None,
    version,
    styles = cli_styles()
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Audit a Solana program or workspace for security vulnerabilities
    Audit {
        /// Lowest severity that makes the command exit 1. `low` is an alias
        /// for the Warning level, the bottom of the severity ladder.
        #[arg(long, value_enum, default_value_t = FailOn::High)]
        fail_on: FailOn,
        /// Path to the repository or program to audit
        #[arg(default_value = ".")]
        path: String,

        /// Output format
        #[arg(short, long, default_value = "human")]
        format: OutputFormat,
    },
    /// Explain a specific rule or finding
    Explain {
        /// Rule ID (e.g., EPIC-SEC-009)
        rule_id: String,
    },
    /// Check system environment and Epic installation
    Doctor,
    /// Run quick syntax and AST checks without full semantic analysis
    Check {
        /// Path to the repository or program
        #[arg(default_value = ".")]
        path: String,
    },
    /// Diff two versions of a workspace to identify upgrade risks
    Diff { old_path: String, new_path: String },
    /// Report how much of a program's instruction surface was actually
    /// analyzed: handlers found, resolved to an Accounts struct, fully
    /// analyzed, and why any others were skipped or only partially seen
    Coverage {
        /// Path to the repository or program
        #[arg(default_value = ".")]
        path: String,

        /// Output format
        #[arg(short, long, default_value = "human")]
        format: OutputFormat,
    },
    /// Audit a Soroban contract for a state-write/token-transfer reachable
    /// without a dominating require_auth (v0, separate frontend)
    SorobanAudit {
        /// Lowest severity that makes the command exit 1. `low` is an alias
        /// for the Warning level, the bottom of the severity ladder.
        /// Deploy-time INFO findings never trigger it.
        #[arg(long, value_enum, default_value_t = FailOn::High)]
        fail_on: FailOn,
        /// Path to the Soroban contract crate
        #[arg(default_value = ".")]
        path: String,

        /// Output format
        #[arg(short, long, default_value = "human")]
        format: OutputFormat,
    },
}

#[derive(Clone, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

fn main() {
    #[cfg(windows)]
    let _ = colored::control::set_virtual_terminal(true);

    // The parser and the CFG builder recurse once per nesting level, so
    // deeply nested (usually generated) source overflowed the default 8 MB
    // main-thread stack and killed the process with no report at all.
    const STACK_BYTES: usize = 256 * 1024 * 1024;
    let worker = std::thread::Builder::new()
        .name("epic".into())
        .stack_size(STACK_BYTES)
        .spawn(run_cli);
    let code = match worker.map(|handle| handle.join()) {
        Ok(Ok(code)) => code,
        Ok(Err(_)) => {
            eprintln!();
            print_error("EPIC hit an internal error and stopped. This run produced no");
            eprintln!("  result -- it is NOT a clean result. Please report it, with the");
            eprintln!("  message above, at https://github.com/epic-sec/epic/issues");
            EXIT_TOOL_ERROR
        }
        Err(e) => {
            print_error(&format!("could not start the analysis thread: {e}"));
            EXIT_TOOL_ERROR
        }
    };
    std::process::exit(code);
}

fn run_cli() -> i32 {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Audit {
            path,
            format,
            fail_on,
        } => run_audit(&path, format, fail_on),
        Commands::Explain { rule_id } => run_explain(&rule_id),
        Commands::Doctor => run_doctor(),
        Commands::Check { path } => run_check(&path),
        Commands::Diff { old_path, new_path } => run_diff(&old_path, &new_path),
        Commands::Coverage { path, format } => run_coverage(&path, format),
        Commands::SorobanAudit {
            path,
            format,
            fail_on,
        } => run_soroban_audit(&path, format, fail_on),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            print_error(&format!("{e:#}"));
            EXIT_TOOL_ERROR
        }
    }
}

/// `Ok(())` if `path` exists; otherwise the error every command reports
/// for a missing target, so none of them can call a typo a clean result.
fn require_path(path: &str) -> anyhow::Result<()> {
    if std::path::Path::new(path).exists() {
        Ok(())
    } else {
        anyhow::bail!("no such path: {path}")
    }
}

fn run_audit(path: &str, format: OutputFormat, fail_on: FailOn) -> anyhow::Result<i32> {
    require_path(path)?;

    let report = match format {
        OutputFormat::Human => {
            print_banner();
            print_info(&format!("Target: {}", path));

            let spinner = create_spinner("Analyzing...");
            let report = epic_solana::audit_report(path);
            spinner.finish_and_clear();

            print_diagnostics_report(
                &report.findings,
                &Scope {
                    unit: "Instruction handlers",
                    analyzed: report.handlers,
                    files_skipped: report.parse_failures.len(),
                },
            );
            print_footer();
            report
        }
        OutputFormat::Json => {
            // Still a bare array, so existing consumers and the sweep
            // digests are unaffected. Incompleteness shows in the exit code
            // and on stderr.
            let report = epic_solana::audit_report(path);
            println!("{}", serde_json::to_string_pretty(&report.findings)?);
            report
        }
        OutputFormat::Sarif => {
            let report = epic_solana::audit_report(path);
            println!("{}", epic_core::sarif::generate_sarif(&report.findings));
            report
        }
    };

    if !report.parse_failures.is_empty() {
        eprintln!(
            "ERROR: {} file(s) could not be analyzed. This run is INCOMPLETE -- any",
            report.parse_failures.len()
        );
        eprintln!("instruction handler they define was not analyzed:");
        for f in &report.parse_failures {
            eprintln!("  {f}");
        }
    }
    if report.handlers == 0 {
        eprintln!("ERROR: 0 instruction handlers found. This is a blind spot, not a");
        eprintln!("verified-clean program -- nothing was analyzed.");
    }

    Ok(verdict(report.is_partial(), &report.findings, fail_on))
}

/// Incompleteness outranks findings: an analysis that did not fully run
/// must not report a clean pass/fail verdict. Info findings (Soroban
/// deploy-time notes) never fail a run.
fn verdict(
    partial: bool,
    findings: &[epic_core::findings::RuleDiagnostic],
    fail_on: FailOn,
) -> i32 {
    use epic_core::findings::RuleSeverity;
    let fails = fail_on.threshold().is_some_and(|t| {
        findings
            .iter()
            .any(|d| d.severity >= t && d.severity != RuleSeverity::Info)
    });
    if partial {
        EXIT_PARTIAL
    } else if fails {
        EXIT_FINDINGS
    } else {
        EXIT_CLEAN
    }
}

use crate::ui::DocCard;

/// Every rule `explain` has a card for, in display order.
const EXPLAINABLE: &[&str] = &[
    "EPIC-SEC-001",
    "EPIC-SEC-002",
    "EPIC-SEC-003",
    "EPIC-SEC-004",
    "EPIC-SEC-005",
    "EPIC-SEC-006",
    "EPIC-SEC-007",
    "EPIC-SEC-009",
    "EPIC-SEC-010",
    "EPIC-SEC-ARITH",
    "EPIC-SEC-PDA",
    "EPIC-SEC-TOKEN",
    "EPIC-SOROBAN-001",
    "EPIC-SOROBAN-002",
];

fn run_explain(rule_id: &str) -> anyhow::Result<i32> {
    // `epic explain epic-sec-001` is the same question.
    let rule_id = rule_id.trim().to_ascii_uppercase();
    let rule_id = rule_id.as_str();
    if !EXPLAINABLE.contains(&rule_id) {
        print_error(&format!("Unknown rule ID: {rule_id}"));
        eprintln!("  Known rules: {}", EXPLAINABLE.join(", "));
        return Ok(EXIT_TOOL_ERROR);
    }
    print_banner();
    match rule_id {
        "EPIC-SEC-001" => print_doc_card(&DocCard {
            rule_id,
            name: "Missing Program Owner Verification",
            description: "Mutable state or operations rely on account data without checking the owning program.",
            risk: "High",
            impact: "An attacker could pass in a maliciously crafted account owned by a different program to manipulate state.",
            mitigation: "Add `#[account(owner = ...)]` or statically check the account owner.",
            example: "```rust\n#[account(owner = token_program.key())]\npub token_account: AccountInfo<'info>,\n```",
            references: "- https://docs.rs/anchor-lang",
        }),
        "EPIC-SEC-002" => print_doc_card(&DocCard {
            rule_id,
            name: "Missing Signer Verification",
            description: "Privileged instructions mutating state must ensure the authority-like account signed the transaction.",
            risk: "Critical",
            impact: "An attacker can execute unauthorized actions impersonating another user.",
            mitigation: "Add `#[account(signer)]` or `Signer<'info>` to the authority account, or verify it is a PDA.",
            example: "```rust\n#[account(mut, signer)]\npub authority: Signer<'info>,\n```",
            references: "- https://solanacookbook.com/core-concepts/accounts.html#signers",
        }),
        "EPIC-SEC-003" => print_doc_card(&DocCard {
            rule_id,
            name: "Stale State After CPI",
            description: "Accounts passed to a CPI might be mutated by the callee. Reading from them directly afterwards without reloading can lead to using stale data.",
            risk: "Medium",
            impact: "Logic may operate on outdated values leading to incorrect accounting or bypassing of constraints.",
            mitigation: "Call `account.reload()?` before reading state post-CPI.",
            example: "```rust\ntoken::transfer(cpi_ctx, amount)?;\nuser_account.reload()?;\n```",
            references: "- https://docs.rs/anchor-lang/latest/anchor_lang/accounts/account/struct.Account.html#method.reload",
        }),
        "EPIC-SEC-004" => print_doc_card(&DocCard {
            rule_id,
            name: "PDA Seed Collision",
            description: "PDA derivations with ambiguous or colliding seeds.",
            risk: "High",
            impact: "Attacker could spoof PDA accounts if user-controlled strings/bytes can be manipulated to match other derivations.",
            mitigation: "Ensure safe literal delimiters or fixed length byte slices between variable PDA seeds.",
            example: "```rust\n#[account(seeds = [b\"vault\", user.key().as_ref()], bump)]\npub vault: AccountInfo<'info>,\n```",
            references: "- https://docs.solana.com/developing/programming-model/calling-between-programs#program-derived-addresses",
        }),
        "EPIC-SEC-005" => print_doc_card(&DocCard {
            rule_id,
            name: "Arbitrary CPI Target Program Validation",
            description: "CPI calls must validate the target program statically or imperatively.",
            risk: "Critical",
            impact: "Malicious program can be invoked instead of the intended system/token program, causing loss of funds.",
            mitigation: "Use `Program<'info, T>` for static checking or enforce `require_keys_eq`.",
            example: "```rust\npub token_program: Program<'info, Token>,\n```",
            references: "- https://docs.rs/anchor-lang/latest/anchor_lang/accounts/program/struct.Program.html",
        }),
        "EPIC-SEC-006" => print_doc_card(&DocCard {
            rule_id,
            name: "Duplicate Mutable Accounts",
            description: "Two Accounts fields of the same program-defined #[account] type with nothing proving they are different accounts.",
            risk: "High",
            impact: "A caller passing the same account for both can corrupt state or bypass logic that assumes two distinct accounts.",
            mitigation: "Add `constraint = a.key() != b.key()` to one of the fields, or an equivalent early return in the handler.",
            example: "```rust\n#[account(mut, constraint = from.key() != to.key())]\npub from: Account<'info, Vault>,\n#[account(mut)]\npub to: Account<'info, Vault>,\n```",
            references: "- docs/rules_reference.md",
        }),
        "EPIC-SEC-007" => print_doc_card(&DocCard {
            rule_id,
            name: "Unsafe Manual Account Close",
            description: "An account is drained of lamports by hand with neither Anchor's `close = <dest>` constraint nor a closed-account discriminator write.",
            risk: "Critical",
            impact: "The account can be revived later in the same transaction by refunding its rent, and then used again as if it were never closed.",
            mitigation: "Prefer `#[account(mut, close = destination)]` over a manual close.",
            example: "```rust\n#[account(mut, close = receiver)]\npub position: Account<'info, Position>,\n```",
            references: "- docs/rules_reference.md",
        }),
        "EPIC-SEC-ARITH" => print_doc_card(&DocCard {
            rule_id,
            name: "Unchecked Arithmetic on Untrusted Input",
            description: "Raw `+`, `-` or `*` on a value that traces back to an instruction parameter or account data, with no bound on every path reaching it.",
            risk: "Critical",
            impact: "An overflow or underflow on attacker-chosen input can mint balances, skip limits or drain funds.",
            mitigation: "Use `checked_add`/`checked_sub`/`checked_mul` (or `saturating_*`), or add an unconditional `require!` bound before every use.",
            example: "```rust\nvault.balance = vault.balance.checked_add(amount).ok_or(ErrorCode::Overflow)?;\n```",
            references: "- docs/rules_reference.md",
        }),
        "EPIC-SEC-PDA" => print_doc_card(&DocCard {
            rule_id,
            name: "PDA Derivation and Bump Canonicality",
            description: "An account is used as a PDA without a `seeds = [..], bump` constraint, or a caller-supplied (non-canonical) bump is trusted.",
            risk: "Critical (Warning when compared against `find_program_address`)",
            impact: "An attacker can pass an account at a different address, or a second valid bump, and have it treated as the program's PDA.",
            mitigation: "Use `seeds = [..], bump` in the account constraint, or derive with `find_program_address` and check the canonical bump.",
            example: "```rust\n#[account(seeds = [b\"vault\", user.key().as_ref()], bump = vault.bump)]\npub vault: Account<'info, Vault>,\n```",
            references: "- docs/rules_reference.md",
        }),
        "EPIC-SEC-TOKEN" => print_doc_card(&DocCard {
            rule_id,
            name: "Missing Token Account Constraints",
            description: "A token account has no declarative `mint` and/or `authority` constraint. This rule reads only the #[account(..)] attributes, not the handler body.",
            risk: "High (mint or authority), Medium (combined)",
            impact: "A token account of the wrong mint, or owned by someone else, can be passed in. A check written in the handler body is not seen, so review each finding (see KNOWN_LIMITATIONS.md).",
            mitigation: "Add `token::mint = ..` and `token::authority = ..`, or a `has_one` on another account.",
            example: "```rust\n#[account(mut, token::mint = mint, token::authority = user)]\npub user_tokens: Account<'info, TokenAccount>,\n```",
            references: "- docs/rules_reference.md\n- KNOWN_LIMITATIONS.md",
        }),
        "EPIC-SEC-009" => print_doc_card(&DocCard {
            rule_id,
            name: "Missing Mint Constraint",
            description: "Token accounts missing a declarative `mint` constraint could be injected with malicious tokens.",
            risk: "High",
            impact: "Attackers can pass an unexpected token mint to drain value or inflate balances.",
            mitigation: "Add `#[account(token::mint = ...)]` or ensure another account exerts a `has_one` constraint over it.",
            example: "```rust\n#[account(token::mint = expected_mint)]\npub token_account: Account<'info, TokenAccount>,\n```",
            references: "- https://docs.rs/anchor-spl/latest/anchor_spl/token/struct.TokenAccount.html",
        }),
        "EPIC-SEC-010" => print_doc_card(&DocCard {
            rule_id,
            name: "Missing Authority Constraint",
            description: "Token accounts missing an `authority` constraint could be owned by an attacker.",
            risk: "High",
            impact: "Token logic might credit/debit the wrong party if ownership isn't enforced.",
            mitigation: "Add `#[account(token::authority = ...)]`.",
            example: "```rust\n#[account(token::authority = user)]\npub token_account: Account<'info, TokenAccount>,\n```",
            references: "- https://docs.rs/anchor-spl/latest/anchor_spl/token/struct.TokenAccount.html",
        }),
        "EPIC-SOROBAN-001" => print_doc_card(&DocCard {
            rule_id,
            name: "State Write or Transfer Without Authorization",
            description: "A storage write (set, remove, update) or token transfer in a #[contractimpl] entrypoint is reachable on some completing path without a require_auth/require_auth_for_args call. Reported by `epic soroban-audit`.",
            risk: "Critical (writes in __constructor: Info, deploy-time only)",
            impact: "Every pub fn in a #[contractimpl] block is callable by anyone. An unauthorized write lets anyone overwrite the admin, mint balances or move funds.",
            mitigation: "Call `require_auth()` on the authorizing address on every completing path to the write.",
            example: "```rust\nlet admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();\nadmin.require_auth();\nenv.storage().instance().set(&DataKey::Admin, &new_admin);\n```",
            references: "- docs/rules/EPIC-SOROBAN-001.md\n- https://developers.stellar.org/docs/build/smart-contracts/example-contracts/auth",
        }),
        "EPIC-SOROBAN-002" => print_doc_card(&DocCard {
            rule_id,
            name: "Authorization on the Wrong Address",
            description: "A caller-supplied Address is stored into an admin slot (admin, owner, governance, authority) while the only authorization on the path is of a different address. Reported by `epic soroban-audit`.",
            risk: "Medium",
            impact: "The new holder never proves control of the address. A typo or wrong paste installs an address nobody holds, and admin control is lost for good.",
            mitigation: "Also call `new_admin.require_auth()`, the on-chain form of a two-step ownership transfer.",
            example: "```rust\nadmin.require_auth();\nnew_admin.require_auth();\nenv.storage().instance().set(&DataKey::Admin, &new_admin);\n```",
            references: "- docs/rules/EPIC-SOROBAN-002.md",
        }),
        _ => unreachable!("every id in EXPLAINABLE has a card"),
    }
    print_footer();
    Ok(EXIT_CLEAN)
}

fn run_doctor() -> anyhow::Result<i32> {
    print_banner();
    print_section_header("Environment Diagnostics");
    print_success(concat!("epic ", env!("CARGO_PKG_VERSION")));
    print_success(&format!(
        "Built for Rust {} or newer, running on {}/{}",
        env!("CARGO_PKG_RUST_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    print_success(&format!(
        "{} rules available (`epic explain <RULE-ID>`)",
        EXPLAINABLE.len()
    ));
    let cwd = std::env::current_dir()?;
    if cwd.join("Anchor.toml").is_file() {
        print_info("Anchor workspace here: run `epic audit .`");
    } else if cwd.join("Cargo.toml").is_file() {
        print_info(
            "Cargo project here: `epic audit .` (Anchor) or `epic soroban-audit .` (Soroban)",
        );
    } else {
        print_info("No Cargo.toml in this folder: pass a path, e.g. `epic audit path/to/program`");
    }
    print_footer();
    Ok(EXIT_CLEAN)
}

/// Every `.rs` file under `path`, loaded into a workspace. Files that
/// cannot be read or parsed are returned, not fatal: one bad file used to
/// abort `check` and `diff` on the spot. Build output is not source.
fn load_workspace(path: &str) -> (Workspace, usize, Vec<String>) {
    let mut workspace = Workspace::new();
    let (mut files, mut failed) = (0usize, Vec::new());
    let walk = walkdir::WalkDir::new(path)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            e.depth() == 0
                || !(e.file_type().is_dir()
                    && (name == ".git"
                        || name == "node_modules"
                        || (name == "target"
                            && e.path()
                                .parent()
                                .is_some_and(|p| p.join("Cargo.toml").is_file()))))
        })
        .filter_map(|e| e.ok());
    for entry in walk {
        if entry.path().extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        files += 1;
        let shown = entry.path().to_string_lossy().into_owned();
        let content = match epic_core::source::read_file(entry.path()) {
            Ok(c) => c,
            Err(e) => {
                failed.push(format!("{shown}: {e}"));
                continue;
            }
        };
        let stem = entry
            .path()
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Err(e) = workspace.add_file("program", &[&stem], &content, Some(&shown)) {
            failed.push(format!("{shown}: {e:#}"));
        }
    }
    (workspace, files, failed)
}

fn run_check(path: &str) -> anyhow::Result<i32> {
    require_path(path)?;
    print_banner();
    print_info(&format!("Running fast syntax check on {}...", path));

    let spinner = create_spinner("Parsing workspace...");
    let (_, files, failed) = load_workspace(path);
    spinner.finish_and_clear();

    if files == 0 {
        print_warning("No .rs files found. Nothing was checked.");
        print_footer();
        return Ok(EXIT_PARTIAL);
    }
    if failed.is_empty() {
        print_success(&format!("Syntax OK. {files} file(s) parsed."));
        print_footer();
        return Ok(EXIT_CLEAN);
    }
    print_error(&format!(
        "{} of {files} file(s) could not be parsed:",
        failed.len()
    ));
    for f in &failed {
        eprintln!("  {f}");
    }
    print_footer();
    Ok(EXIT_PARTIAL)
}

fn run_coverage(path: &str, format: OutputFormat) -> anyhow::Result<i32> {
    require_path(path)?;
    let report = epic_solana::coverage::collect_coverage(path);

    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Sarif => {
            anyhow::bail!("coverage has no SARIF output; use --format human or --format json");
        }
        OutputFormat::Human => {
            print_banner();
            print_info(&format!("Target: {}", path));
            print_section_header("Coverage Summary");
            println!(
                "  Instruction handlers found:     {}",
                report.total_handlers
            );
            println!(
                "  Resolved to an Accounts struct: {}",
                report.resolved_to_struct
            );
            println!(
                "  Fully analyzed (no boundary):   {}",
                report.fully_analyzed
            );
            if !report.files_failed_to_parse.is_empty() {
                println!(
                    "  Files that failed to parse:     {}",
                    report.files_failed_to_parse.len()
                );
                for f in &report.files_failed_to_parse {
                    println!("    - {}", f);
                }
            }

            let skipped: Vec<_> = report
                .handlers
                .iter()
                .filter(|h| {
                    !matches!(
                        h.status,
                        epic_solana::coverage::CoverageStatus::FullyAnalyzed
                    )
                })
                .collect();
            if !skipped.is_empty() {
                print_section_header("Unresolved / Partially Analyzed Handlers");
                for h in skipped {
                    let reason = match &h.status {
                        epic_solana::coverage::CoverageStatus::Unresolved { reason } => {
                            reason.clone()
                        }
                        epic_solana::coverage::CoverageStatus::CfgBuildFailed => {
                            "CFG build failed".to_string()
                        }
                        epic_solana::coverage::CoverageStatus::PartiallyAnalyzed {
                            boundary_warnings,
                        } => {
                            format!("{:?}", boundary_warnings)
                        }
                        epic_solana::coverage::CoverageStatus::FullyAnalyzed => unreachable!(),
                    };
                    println!("  {} ({}): {}", h.name, h.file, reason);
                }
            }

            let (mut visible, mut reachable, mut unresolved_calls) = (0usize, 0usize, 0usize);
            let mut mostly_invisible = Vec::new();
            for h in &report.handlers {
                if let Some(m) = &h.mutation {
                    visible += m.visible_writes;
                    reachable += m.reachable_via_resolved_delegate;
                    unresolved_calls += m.unresolved_delegate_calls;
                    if m.mostly_invisible() {
                        mostly_invisible.push(h);
                    }
                }
            }
            print_section_header("Mutation Visibility");
            println!("  Writes visible to rules today:          {}", visible);
            println!("  Writes reachable via resolved delegate: {}", reachable);
            println!(
                "  Unresolved delegate-shaped call sites:  {}",
                unresolved_calls
            );
            if !mostly_invisible.is_empty() {
                println!(
                    "\n  {} handler(s) where most reachable writes are invisible to rules:",
                    mostly_invisible.len()
                );
                for h in mostly_invisible {
                    let m = h.mutation.as_ref().unwrap();
                    println!(
                        "    {} ({}): {} visible, {} reachable via delegate",
                        h.name, h.file, m.visible_writes, m.reachable_via_resolved_delegate
                    );
                }
            }
            print_footer();
        }
    }
    Ok(EXIT_CLEAN)
}

/// Exit codes shared by every command.
const EXIT_CLEAN: i32 = 0;
const EXIT_FINDINGS: i32 = 1;
const EXIT_PARTIAL: i32 = 2;
const EXIT_TOOL_ERROR: i32 = 3;

/// JSON envelope version. The bare array this used to print could not say
/// whether a run was complete, so a crate that failed to parse was
/// indistinguishable from a clean one.
const SOROBAN_SCHEMA_VERSION: u32 = 1;

fn run_soroban_audit(path: &str, format: OutputFormat, fail_on: FailOn) -> anyhow::Result<i32> {
    use epic_core::findings::RuleSeverity;

    if !std::path::Path::new(path).exists() {
        if matches!(format, OutputFormat::Json) {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema_version": SOROBAN_SCHEMA_VERSION,
                    "status": "error",
                    "entrypoints": 0,
                    "parse_failures": [],
                    "parse_errors": [],
                    "findings": [],
                }))?
            );
        } else {
            eprintln!("error: no such path: {path}");
        }
        return Ok(EXIT_TOOL_ERROR);
    }

    let spinner = matches!(format, OutputFormat::Human).then(|| {
        print_banner();
        print_info(&format!("Target: {} (Soroban)", path));
        create_spinner("Analyzing...")
    });
    let report = epic_soroban::audit(path);
    if let Some(spinner) = spinner {
        spinner.finish_and_clear();
    }
    let partial = report.is_partial();
    let status = if partial { "partial" } else { "ok" };
    let failed_paths: Vec<String> = report
        .parse_failures
        .iter()
        .map(|p| p.file.clone())
        .collect();

    match format {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema_version": SOROBAN_SCHEMA_VERSION,
                    "status": status,
                    "entrypoints": report.entrypoints,
                    // Paths, unchanged for schema v1 consumers; the errors
                    // ride alongside additively.
                    "parse_failures": failed_paths,
                    "parse_errors": report.parse_failures.iter()
                        .map(|p| serde_json::json!({ "file": p.file, "error": p.error }))
                        .collect::<Vec<_>>(),
                    "findings": report.findings,
                }))?
            );
        }
        OutputFormat::Sarif => {
            println!(
                "{}",
                epic_core::sarif::generate_sarif_with_status(
                    &report.findings,
                    &failed_paths,
                    report.entrypoints == 0,
                )
            );
        }
        OutputFormat::Human => {
            // Deploy-time constructor writes are informational, so they get
            // their own section and stay out of the vulnerability count.
            let (deploy_time, findings): (Vec<_>, Vec<_>) = report
                .findings
                .iter()
                .cloned()
                .partition(|d| d.severity == RuleSeverity::Info);
            print_diagnostics_report(
                &findings,
                &Scope {
                    unit: "Entrypoints",
                    analyzed: report.entrypoints,
                    files_skipped: report.parse_failures.len(),
                },
            );
            if !deploy_time.is_empty() {
                print_deploy_time_section(&deploy_time);
            }
            if !report.parse_failures.is_empty() {
                eprintln!();
                eprintln!(
                    "ERROR: {} file(s) could not be analyzed. This run is INCOMPLETE -- any",
                    report.parse_failures.len()
                );
                eprintln!("entrypoint or helper they define was not analyzed:");
                for f in &report.parse_failures {
                    eprintln!("  {}: {}", f.file, f.error);
                }
            }
            if report.entrypoints == 0 {
                eprintln!();
                eprintln!("ERROR: 0 entrypoints found. This is a blind spot, not a");
                eprintln!("verified-clean crate -- nothing was analyzed.");
            }
            print_footer();
        }
    }

    Ok(verdict(partial, &report.findings, fail_on))
}

fn run_diff(old_path: &str, new_path: &str) -> anyhow::Result<i32> {
    require_path(old_path)?;
    require_path(new_path)?;
    print_banner();
    print_info(&format!("Diffing {} and {}...", old_path, new_path));

    let spinner = create_spinner("Parsing workspaces and generating diff...");
    let (old_ws, _, mut failed) = load_workspace(old_path);
    let (new_ws, _, new_failed) = load_workspace(new_path);
    failed.extend(new_failed);

    let diffs = compare_workspaces(&old_ws, &new_ws);
    let aggregated_impact = generate_aggregated_impact(&diffs);
    spinner.finish_and_clear();

    print_section_header("Diff Report");
    let terminal_report = format_impact_terminal("Solana Workspace", &aggregated_impact);
    println!("{}", terminal_report);
    if !failed.is_empty() {
        // A type defined in a skipped file is missing from the comparison.
        print_error(&format!(
            "{} file(s) could not be parsed, so this diff is INCOMPLETE:",
            failed.len()
        ));
        for f in &failed {
            eprintln!("  {f}");
        }
    }
    print_footer();

    Ok(if failed.is_empty() {
        EXIT_CLEAN
    } else {
        EXIT_PARTIAL
    })
}
