use colored::*;
use epic_core::findings::{RuleDiagnostic, RuleSeverity};
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Duration;

/// One brand colour in the two forms a terminal may need.
#[derive(Clone, Copy)]
struct Tone {
    rgb: (u8, u8, u8),
    /// Nearest entry in the 256-colour palette, for terminals without
    /// 24-bit colour (macOS Terminal before Tahoe, plain `xterm-256color`).
    ansi256: u8,
}

/// EPIC's gold, from the logo: #E8B04A, its highlight #F2C766, and the
/// shadow side of the mark.
const GOLD: Tone = Tone {
    rgb: (232, 176, 74),
    ansi256: 179,
};
const GOLD_HI: Tone = Tone {
    rgb: (242, 199, 102),
    ansi256: 221,
};
const GOLD_DEEP: Tone = Tone {
    rgb: (168, 118, 38),
    ansi256: 136,
};

fn truecolor() -> bool {
    std::env::var("COLORTERM").is_ok_and(|v| {
        let v = v.to_ascii_lowercase();
        v.contains("truecolor") || v.contains("24bit")
    })
}

/// Colours `text` in a brand tone. Follows `colored`'s own switch, so
/// `NO_COLOR`, `CLICOLOR=0` and a pipe all turn it off like every other
/// colour here.
fn paint(text: &str, tone: Tone, bold: bool) -> String {
    if !colored::control::SHOULD_COLORIZE.should_colorize() {
        return text.to_string();
    }
    let color = if truecolor() {
        let (r, g, b) = tone.rgb;
        format!("38;2;{r};{g};{b}")
    } else {
        format!("38;5;{}", tone.ansi256)
    };
    let weight = if bold { "1;" } else { "" };
    // Per line, so a multi-line string never leaves colour open across a
    // newline (some pagers reset at each one).
    text.split('\n')
        .map(|line| {
            if line.is_empty() {
                String::new()
            } else {
                format!("\x1b[{weight}{color}m{line}\x1b[0m")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn gold(text: &str) -> String {
    paint(text, GOLD, false)
}

fn gold_bold(text: &str) -> String {
    paint(text, GOLD, true)
}

fn gold_hi(text: &str) -> String {
    paint(text, GOLD_HI, false)
}

fn gold_deep(text: &str) -> String {
    paint(text, GOLD_DEEP, false)
}

const RULE: &str = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━";

const LOGO: [&str; 6] = [
    "███████╗ ██████╗  ██╗  ██████╗",
    "██╔════╝ ██╔══██╗ ██║ ██╔════╝",
    "█████╗   ██████╔╝ ██║ ██║",
    "██╔══╝   ██╔═══╝  ██║ ██║",
    "███████╗ ██║      ██║ ╚██████╗",
    "╚══════╝ ╚═╝      ╚═╝  ╚═════╝",
];

/// The wordmark, lit from above like the logo: highlight gold at the top
/// running down to the deep gold of its shadow side.
fn logo_line(i: usize) -> String {
    let t = i as f32 / (LOGO.len() - 1) as f32;
    let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
    let (hi, deep) = (GOLD_HI.rgb, GOLD_DEEP.rgb);
    let tone = Tone {
        rgb: (mix(hi.0, deep.0), mix(hi.1, deep.1), mix(hi.2, deep.2)),
        ansi256: [222, 221, 179, 179, 178, 136][i],
    };
    paint(LOGO[i], tone, true)
}

pub fn print_banner() {
    println!("{}", gold_deep(RULE));
    for i in 0..LOGO.len() {
        println!("{}", logo_line(i));
    }
    println!(
        "{}",
        gold(concat!(
            "Compiler-grade Semantic Security\nfor Smart Contracts\n\nv",
            env!("CARGO_PKG_VERSION")
        ))
    );
    println!("{}\n", gold_deep(RULE));
}

pub fn create_spinner(message: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::default_spinner()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ")
            // 179 is the 256-colour gold.
            .template("{spinner:.179} {msg} {elapsed_precise}")
            .unwrap(),
    );
    pb.set_message(message.to_string());
    pb.enable_steady_tick(Duration::from_millis(80));
    pb
}

pub fn print_section_header(title: &str) {
    println!("\n{}", gold_bold(&format!("▌ {}", title)));
}

/// A section header with no blank line before it.
fn section(title: &str) {
    println!("{}", gold_bold(&format!("▌ {}", title)));
}

pub fn print_footer() {
    println!("\n{}", RULE.dimmed());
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
    eprintln!("{} {}", "✖".bold().red(), message);
}

pub fn print_info(message: &str) {
    println!("{} {}", gold_bold("ℹ"), message);
}

fn severity_label(severity: &RuleSeverity) -> ColoredString {
    match severity {
        RuleSeverity::Critical => "CRITICAL".red().bold(),
        RuleSeverity::High => "HIGH".red().bold(),
        RuleSeverity::Medium => "MEDIUM".yellow().bold(),
        RuleSeverity::Warning => "WARNING".yellow(),
        RuleSeverity::Info => "INFO".dimmed().bold(),
    }
}

/// `2 critical, 1 medium`, highest severity first.
fn severity_breakdown(diagnostics: &[RuleDiagnostic]) -> String {
    [
        (RuleSeverity::Critical, "critical"),
        (RuleSeverity::High, "high"),
        (RuleSeverity::Medium, "medium"),
        (RuleSeverity::Warning, "warning"),
    ]
    .iter()
    .filter_map(|(severity, name)| {
        let n = diagnostics
            .iter()
            .filter(|d| d.severity == *severity)
            .count();
        (n > 0).then(|| format!("{n} {name}"))
    })
    .collect::<Vec<_>>()
    .join(", ")
}

/// The route as source lines a reader can follow (`entry → line 12 →
/// line 19 → return`). Graph node ids stay in the JSON and SARIF output; a step
/// with no line of its own (an empty join point) is left out.
fn witness_route(path: &[epic_core::findings::WitnessStep]) -> String {
    let mut lines: Vec<usize> = path.iter().map(|s| s.line).filter(|&l| l > 0).collect();
    lines.dedup();
    if lines.is_empty() {
        return path
            .iter()
            .map(|s| s.label.as_str())
            .collect::<Vec<_>>()
            .join(" → ");
    }
    std::iter::once("entry".to_string())
        .chain(lines.iter().map(|l| format!("line {l}")))
        .chain(std::iter::once("return".to_string()))
        .collect::<Vec<_>>()
        .join(" → ")
}

/// What a run actually covered, so the report states measured numbers and
/// never a fixed "100% complete".
pub struct Scope<'a> {
    /// What was counted: "Instruction handlers" or "Entrypoints".
    pub unit: &'a str,
    pub analyzed: usize,
    /// Source files that could not be read or parsed.
    pub files_skipped: usize,
}

/// An incomplete run (something skipped, or nothing found to analyze) must
/// never read as a clean result, whatever the finding list says.
pub fn print_diagnostics_report(diagnostics: &[RuleDiagnostic], scope: &Scope) {
    let incomplete = scope.files_skipped > 0 || scope.analyzed == 0;

    println!();
    section("Coverage");
    let unit = format!("{}:", scope.unit);
    if scope.analyzed == 0 {
        println!(
            "  {unit:<22} {}",
            "0 found -- nothing was analyzed".yellow().bold()
        );
    } else {
        println!("  {unit:<22} {} analyzed", scope.analyzed);
    }
    if scope.files_skipped > 0 {
        println!(
            "  {:<22} {}",
            "Files skipped:",
            format!("{} (see errors) -- INCOMPLETE", scope.files_skipped)
                .yellow()
                .bold()
        );
    }
    println!();

    section("Security Summary");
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
            format!(
                "✖ Found {} potential vulnerabilities ({})",
                diagnostics.len(),
                severity_breakdown(diagnostics)
            )
            .red()
            .bold()
        );
        for (i, diag) in diagnostics.iter().enumerate() {
            println!(
                "\n    {} {}",
                format!("[{}]", i + 1).bold().dimmed(),
                gold_bold(&diag.rule_id)
            );

            println!("        Severity: {}", severity_label(&diag.severity));
            println!("        Message:  {}", diag.message);
            // Soroban findings carry no column; `file:12:0` would point
            // editors at a column that does not exist.
            let column = match diag.location.column {
                0 => String::new(),
                c => format!(":{c}"),
            };
            println!(
                "        Location: {}:{}{}",
                gold_hi(&diag.location.file),
                diag.location.line,
                column
            );

            if let Some(witness) = &diag.witness {
                match &witness.check {
                    Some(check) => {
                        println!();
                        println!(
                            "        Check found at:  {}:{}  {}",
                            gold_hi(&diag.location.file),
                            check.line,
                            check.text
                        );
                        println!("        Bypassing path:  {}", witness_route(&witness.path));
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

    section("Final Verdict");
    if !diagnostics.is_empty() {
        println!("  {}", "ACTION REQUIRED".red().bold());
    } else if incomplete {
        println!("  {}", "INCOMPLETE -- NOT VERIFIED".yellow().bold());
    } else {
        // Not "SECURE": no finding from these rules is not a proof that
        // the program is safe.
        println!("  {}", "NO FINDINGS".green().bold());
    }
    println!("{}\n", gold_deep(RULE));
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
    let bar = gold_deep("│");
    println!(
        "\n{}",
        gold_bold(&format!("╭─── Rule: {} ───", card.rule_id))
    );
    println!("{bar} {}", format!("Name: {}", card.name).bold());
    println!("{bar}");
    println!("{bar} {}", gold_bold("Description:"));
    println!("{bar}   {}", card.description);
    println!("{bar}");
    println!("{bar} {}", "Risk:".bold().red());
    println!("{bar}   {}", card.risk);
    println!("{bar}");
    println!("{bar} {}", "Impact:".bold().yellow());
    println!("{bar}   {}", card.impact);
    println!("{bar}");
    println!("{bar} {}", "Mitigation:".bold().green());
    println!("{bar}   {}", card.mitigation);
    println!("{bar}");
    println!("{bar} {}", gold_bold("Example:"));
    for line in card.example.lines() {
        println!("{bar}   {}", line);
    }
    println!("{bar}");
    println!("{bar} {}", gold_bold("References:"));
    for line in card.references.lines() {
        println!("{bar}   {}", line);
    }
    println!("{}", gold_bold("╰──────────────────────────────────────"));
}

/// Deploy-time observations, kept out of the vulnerability count. A
/// `__constructor` is invoked once by the host atomically with deployment
/// and is never callable afterward, so an unauthenticated write in one is
/// not the bypass EPIC-SOROBAN-001 targets. Still shown, because a
/// constructor that moves funds from a caller-supplied address is worth a
/// human's eyes even when it is not a finding.
pub fn print_deploy_time_section(diagnostics: &[RuleDiagnostic]) {
    println!();
    section("Informational (not counted)");
    println!(
        "  {} write(s) not callable in a default deployed build: a constructor",
        diagnostics.len()
    );
    println!("  (runs once at deployment), an entrypoint behind a non-default feature,");
    println!("  native-only code, or a mock, test, bench or example crate. Not counted");
    println!("  as a vulnerability.");
    for diag in diagnostics {
        println!();
        println!(
            "    {} {}",
            severity_label(&RuleSeverity::Info),
            diag.rule_id.dimmed()
        );
        println!("        Message:  {}", diag.message);
        println!(
            "        Location: {}:{}",
            gold_hi(&diag.location.file),
            diag.location.line
        );
    }
}
