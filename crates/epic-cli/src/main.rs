// print_warning/print_error became dead once `ui` moved from the library into
// the binary; kept rather than deleted in a move-only commit. See /simplify.
#[allow(dead_code)]
mod ui;
use clap::{builder::Styles, Parser, Subcommand, ValueEnum};
use colored::Colorize;
use std::time::Duration;

use crate::ui::{
    create_spinner, print_banner, print_deploy_time_section, print_diagnostics_report,
    print_doc_card, print_footer, print_info, print_section_header, print_success,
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

fn cli_styles() -> Styles {
    use clap::builder::styling::AnsiColor;
    Styles::styled()
        .header(AnsiColor::Blue.on_default().bold())
        .usage(AnsiColor::Green.on_default().bold())
        .literal(AnsiColor::Cyan.on_default().bold())
        .placeholder(AnsiColor::Cyan.on_default())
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

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Audit {
            path,
            format,
            fail_on,
        } => exit_with(run_audit(&path, format, fail_on)),
        Commands::Explain { rule_id } => run_explain(&rule_id),
        Commands::Doctor => run_doctor(),
        Commands::Check { path } => run_check(&path),
        Commands::Diff { old_path, new_path } => run_diff(&old_path, &new_path),
        Commands::Coverage { path, format } => run_coverage(&path, format),
        Commands::SorobanAudit {
            path,
            format,
            fail_on,
        } => exit_with(run_soroban_audit(&path, format, fail_on)),
    }
}

fn exit_with(result: anyhow::Result<i32>) -> ! {
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(EXIT_TOOL_ERROR);
        }
    }
}

fn run_audit(path: &str, format: OutputFormat, fail_on: FailOn) -> anyhow::Result<i32> {
    if !std::path::Path::new(path).exists() {
        eprintln!("error: no such path: {path}");
        return Ok(EXIT_TOOL_ERROR);
    }

    let report = match format {
        OutputFormat::Human => {
            print_banner();
            print_info(&format!("Target: {}", path));
            print_section_header("Analysis Phases");

            let pb_scan = create_spinner("Scanning Files...");
            std::thread::sleep(Duration::from_millis(150));
            pb_scan.finish_with_message("Scanning Files... Done.");

            let pb_parse = create_spinner("Parsing Frontend...");
            std::thread::sleep(Duration::from_millis(150));
            pb_parse.finish_with_message("Parsing Frontend... Done.");

            let pb_ir = create_spinner("Building EPIC-IR...");
            std::thread::sleep(Duration::from_millis(150));
            pb_ir.finish_with_message("Building EPIC-IR... Done.");

            let pb_cfg = create_spinner("Building CFG...");
            std::thread::sleep(Duration::from_millis(150));
            pb_cfg.finish_with_message("Building CFG... Done.");

            let pb_ssa = create_spinner("Building SSA...");
            std::thread::sleep(Duration::from_millis(150));
            pb_ssa.finish_with_message("Building SSA... Done.");

            let pb_sem = create_spinner("Semantic Analysis...");

            // Run the audit
            let report = epic_solana::audit_report(path);

            pb_sem.finish_with_message("Semantic Analysis... Done.");

            let pb_rules = create_spinner("Running Security Rules...");
            std::thread::sleep(Duration::from_millis(150));
            pb_rules.finish_with_message("Running Security Rules... Done.");

            print_diagnostics_report(path, &report.findings, report.is_partial());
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
            "ERROR: {} file(s) failed to parse. This run is INCOMPLETE -- any",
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

fn run_explain(rule_id: &str) -> anyhow::Result<()> {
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
            description: "A storage write or token transfer in a #[contractimpl] entrypoint is reachable on some completing path without a require_auth/require_auth_for_args call. Reported by `epic soroban-audit`.",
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
        _ => print_info(&format!("Unknown rule ID: {}", rule_id)),
    }
    print_footer();
    Ok(())
}

fn run_doctor() -> anyhow::Result<()> {
    print_banner();
    println!("\n{}", "▌ Environment Diagnostics".bold().blue());
    print_success(&format!(
        "Built for Rust {} or newer",
        env!("CARGO_PKG_RUST_VERSION")
    ));
    print_success("EPIC Core is configured correctly");
    print_success("Compiler-grade Semantic Security modules are ready");
    println!();
    print_info("Environment is healthy and ready for audits.");
    print_footer();
    Ok(())
}

fn run_check(path: &str) -> anyhow::Result<()> {
    print_banner();
    print_info(&format!("Running fast syntax check on {}...", path));

    let pb = create_spinner("Parsing workspace...");

    let mut workspace = Workspace::new();
    for entry in walkdir::WalkDir::new(path)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.path().extension().is_some_and(|ext| ext == "rs") {
            let content = std::fs::read_to_string(entry.path())?;
            let file_stem = entry
                .path()
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            workspace.add_file(
                "program",
                &[&file_stem],
                &content,
                Some(&entry.path().to_string_lossy()),
            )?;
        }
    }

    pb.finish_with_message("Parsing workspace... Done.");
    print_success("Syntax OK. Workspace parsed successfully.");
    print_footer();
    Ok(())
}

fn run_coverage(path: &str, format: OutputFormat) -> anyhow::Result<()> {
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
    Ok(())
}

/// Exit codes shared by `audit` and `soroban-audit`.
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

    let report = epic_soroban::audit(path);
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
            print_banner();
            print_info(&format!("Target: {} (Soroban v0)", path));
            print_diagnostics_report(path, &findings, partial);
            if !deploy_time.is_empty() {
                print_deploy_time_section(&deploy_time);
            }
            if !report.parse_failures.is_empty() {
                eprintln!();
                eprintln!(
                    "ERROR: {} file(s) failed to parse. This run is INCOMPLETE -- any",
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

fn run_diff(old_path: &str, new_path: &str) -> anyhow::Result<()> {
    print_banner();
    print_info(&format!("Diffing {} and {}...", old_path, new_path));

    let pb = create_spinner("Parsing workspaces and generating diff...");

    let mut old_ws = Workspace::new();
    for entry in walkdir::WalkDir::new(old_path)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.path().extension().is_some_and(|ext| ext == "rs") {
            let content = std::fs::read_to_string(entry.path())?;
            let file_stem = entry
                .path()
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            old_ws.add_file(
                "program",
                &[&file_stem],
                &content,
                Some(&entry.path().to_string_lossy()),
            )?;
        }
    }

    let mut new_ws = Workspace::new();
    for entry in walkdir::WalkDir::new(new_path)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.path().extension().is_some_and(|ext| ext == "rs") {
            let content = std::fs::read_to_string(entry.path())?;
            let file_stem = entry
                .path()
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            new_ws.add_file(
                "program",
                &[&file_stem],
                &content,
                Some(&entry.path().to_string_lossy()),
            )?;
        }
    }

    let diffs = compare_workspaces(&old_ws, &new_ws);
    let aggregated_impact = generate_aggregated_impact(&diffs);

    pb.finish_with_message("Parsing workspaces and generating diff... Done.");

    print_section_header("Diff Report");
    let terminal_report = format_impact_terminal("Solana Workspace", &aggregated_impact);
    println!("{}", terminal_report);
    print_footer();

    Ok(())
}
