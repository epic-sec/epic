use colored::*;
use epic_core::findings::RuleDiagnostic;
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Duration;

pub fn print_banner() {
    println!("{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bold().cyan());
    println!(
        "{}",
        r#"███████╗ ██████╗  ██╗  ██████╗
██╔════╝ ██╔══██╗ ██║ ██╔════╝
█████╗   ██████╔╝ ██║ ██║
██╔══╝   ██╔═══╝  ██║ ██║
███████╗ ██║      ██║ ╚██████╗
╚══════╝ ╚═╝      ╚═╝  ╚═════╝"#
            .bold()
            .magenta()
    );
    println!(
        "{}",
        concat!(
            "Compiler-grade Semantic Security\nfor Smart Contracts\n\nv",
            env!("CARGO_PKG_VERSION")
        )
        .bold()
        .cyan()
    );
    println!("{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n".bold().cyan());
}

pub fn create_spinner(message: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::default_spinner()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ")
            .template("{spinner:.green} {msg} {elapsed_precise}")
            .unwrap(),
    );
    pb.set_message(message.to_string());
    pb.enable_steady_tick(Duration::from_millis(80));
    pb
}

pub fn print_section_header(title: &str) {
    println!("\n{}", format!("▌ {}", title).bold().blue());
}

pub fn print_footer() {
    println!("\n{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".dimmed());
    println!(
        "{}",
        concat!(
            "EPIC v",
            env!("CARGO_PKG_VERSION"),
            " · github.com/epic-sec/epic"
        )
        .dimmed()
        .italic()
    );
}

pub fn print_success(message: &str) {
    println!("{} {}", "✔".bold().green(), message);
}

pub fn print_warning(message: &str) {
    println!("{} {}", "⚠".bold().yellow(), message);
}

pub fn print_error(message: &str) {
    println!("{} {}", "✖".bold().red(), message);
}

pub fn print_info(message: &str) {
    println!("{} {}", "ℹ".bold().cyan(), message);
}

/// `incomplete`: something was not analyzed (a parse failure, or nothing
/// found to analyze), so an empty list must not read as a clean result.
pub fn print_diagnostics_report(path: &str, diagnostics: &[RuleDiagnostic], incomplete: bool) {
    println!("\n{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bold().cyan());
    println!("{}", "▌ Workspace".bold().blue());
    println!("  Target: {}", path);
    println!();

    println!("{}", "▌ Repository Overview".bold().blue());
    if incomplete {
        println!(
            "  Files Analyzed:    {}",
            "INCOMPLETE (see errors)".yellow().bold()
        );
    } else {
        println!("  Files Analyzed:    100% complete");
    }
    println!();

    println!("{}", "▌ Execution Metrics".bold().blue());
    println!("  IR Nodes:          Constructed");
    println!("  CFG Edges:         Computed");
    println!("  SSA Blocks:        Resolved");
    println!();

    println!("{}", "▌ Security Summary".bold().blue());
    if diagnostics.is_empty() && incomplete {
        println!(
            "  {}",
            "⚠ No findings, but this run is INCOMPLETE -- not a clean result."
                .yellow()
                .bold()
        );
    } else if diagnostics.is_empty() {
        println!("  {}", "✔ No vulnerabilities found.".green().bold());
    } else {
        println!(
            "  {}",
            format!("✖ Found {} potential vulnerabilities", diagnostics.len())
                .red()
                .bold()
        );
        for (i, diag) in diagnostics.iter().enumerate() {
            println!(
                "\n    {} {}",
                format!("[{}]", i + 1).bold().dimmed(),
                diag.rule_id.red().bold()
            );

            let severity_color = match diag.severity {
                epic_core::findings::RuleSeverity::Critical => "CRITICAL".red().bold().on_black(),
                epic_core::findings::RuleSeverity::High => "HIGH".red().bold(),
                epic_core::findings::RuleSeverity::Medium => "MEDIUM".yellow().bold(),
                epic_core::findings::RuleSeverity::Warning => "WARNING".cyan().bold(),
                epic_core::findings::RuleSeverity::Info => "INFO".blue().bold(),
            };

            println!("        Severity: {}", severity_color);
            println!("        Message:  {}", diag.message);
            println!(
                "        Location: {}:{}:{}",
                diag.location.file.cyan(),
                diag.location.line.to_string().yellow(),
                diag.location.column.to_string().yellow()
            );

            if let Some(witness) = &diag.witness {
                match &witness.check {
                    Some(check) => {
                        println!();
                        println!(
                            "        Check found at:  {}:{}  {}",
                            diag.location.file.cyan(),
                            check.line.to_string().yellow(),
                            check.text
                        );
                        let path = witness
                            .path
                            .iter()
                            .map(|s| s.label.as_str())
                            .collect::<Vec<_>>()
                            .join(" → ");
                        println!("        Bypassing path:  {}", path);
                    }
                    None => {
                        println!();
                        println!(
                            "        Check found at:  no authorization check found in this function"
                        );
                    }
                }
            }
        }
    }
    println!();

    println!("{}", "▌ Final Verdict".bold().blue());
    if diagnostics.is_empty() && incomplete {
        println!("  {}", "INCOMPLETE -- NOT VERIFIED".yellow().bold());
    } else if diagnostics.is_empty() {
        println!("  {}", "SECURE".green().bold());
    } else {
        println!("  {}", "ACTION REQUIRED".red().bold());
    }
    println!("{}\n", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bold().cyan());
}

pub struct DocCard<'a> {
    pub rule_id: &'a str,
    pub name: &'a str,
    pub description: &'a str,
    pub risk: &'a str,
    pub impact: &'a str,
    pub mitigation: &'a str,
    pub example: &'a str,
    pub references: &'a str,
}

pub fn print_doc_card(card: &DocCard) {
    println!(
        "\n{}",
        format!("╭─── Rule: {} ───", card.rule_id).bold().magenta()
    );
    println!("│ {}", format!("Name: {}", card.name).bold());
    println!("│");
    println!("│ {}", "Description:".bold().blue());
    println!("│   {}", card.description);
    println!("│");
    println!("│ {}", "Risk:".bold().red());
    println!("│   {}", card.risk);
    println!("│");
    println!("│ {}", "Impact:".bold().yellow());
    println!("│   {}", card.impact);
    println!("│");
    println!("│ {}", "Mitigation:".bold().green());
    println!("│   {}", card.mitigation);
    println!("│");
    println!("│ {}", "Example:".bold().cyan());
    for line in card.example.lines() {
        println!("│   {}", line);
    }
    println!("│");
    println!("│ {}", "References:".bold().blue());
    for line in card.references.lines() {
        println!("│   {}", line);
    }
    println!(
        "{}",
        "╰──────────────────────────────────────".bold().magenta()
    );
}

/// Deploy-time observations, kept out of the vulnerability count. A
/// `__constructor` is invoked once by the host atomically with deployment
/// and is never callable afterward, so an unauthenticated write in one is
/// not the bypass EPIC-SOROBAN-001 targets. Still shown, because a
/// constructor that moves funds from a caller-supplied address is worth a
/// human's eyes even when it is not a finding.
pub fn print_deploy_time_section(diagnostics: &[RuleDiagnostic]) {
    println!();
    println!("{}", "▌ Informational (not counted)".bold().blue());
    println!(
        "  {} write(s) not callable in a default deployed build: a constructor",
        diagnostics.len()
    );
    println!("  (runs once at deployment), an entrypoint behind a non-default feature,");
    println!("  native-only code, or a mock, test, bench or example crate. Not counted");
    println!("  as a vulnerability.");
    for diag in diagnostics {
        println!();
        println!("    {} {}", "INFO".blue().bold(), diag.rule_id.dimmed());
        println!("        Message:  {}", diag.message);
        println!(
            "        Location: {}:{}",
            diag.location.file.cyan(),
            diag.location.line.to_string().yellow()
        );
    }
}
