//! Shared pieces of the fuzz targets: a scratch crate on disk, the checks
//! every run must pass, and a mutator that edits Rust source as a token
//! tree so that most mutants still parse and reach the analysis.

pub mod mutate;

use std::path::{Component, Path, PathBuf};

/// A throwaway crate directory, one per fuzzing process.
pub struct Scratch {
    root: PathBuf,
}

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("epic-fuzz-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).expect("scratch dir");
        Scratch { root }
    }

    pub fn root(&self) -> &str {
        self.root.to_str().expect("utf-8 temp dir")
    }

    /// Empties the crate.
    pub fn reset(&self) {
        let _ = std::fs::remove_dir_all(&self.root);
        std::fs::create_dir_all(self.root.join("src")).expect("scratch dir");
    }

    /// Writes `bytes` at `rel`, which must stay inside the crate: a
    /// relative path of ordinary components, at most six deep. Anything
    /// else is skipped, so no input can write outside the scratch dir.
    pub fn write(&self, rel: &str, bytes: &[u8]) -> bool {
        let path = Path::new(rel);
        let ordinary = rel.len() <= 96
            && !rel.contains('\0')
            && path.components().count() <= 6
            && path.components().count() >= 1
            && path.components().all(|c| matches!(c, Component::Normal(_)));
        if !ordinary {
            return false;
        }
        let full = self.root.join(path);
        if let Some(dir) = full.parent() {
            if std::fs::create_dir_all(dir).is_err() {
                return false;
            }
        }
        std::fs::write(full, bytes).is_ok()
    }
}

/// A multi-file input: `//@ path` on its own line starts a file, and what
/// precedes the first marker is `src/lib.rs`.
pub fn split_files(data: &[u8]) -> Vec<(String, &[u8])> {
    const MARK: &[u8] = b"//@ ";
    let mut files: Vec<(String, &[u8])> = Vec::new();
    let mut name = "src/lib.rs".to_string();
    let mut start = 0;
    let mut i = 0;
    while i < data.len() {
        let line_end = data[i..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(data.len(), |p| i + p);
        if data[i..line_end].starts_with(MARK) {
            files.push((std::mem::take(&mut name), &data[start..i]));
            name = String::from_utf8_lossy(&data[i + MARK.len()..line_end])
                .trim()
                .to_string();
            start = (line_end + 1).min(data.len());
        }
        i = line_end + 1;
    }
    files.push((name, &data[start.min(data.len())..]));
    files.truncate(8);
    files
}

/// Runs `check` on a thread with the stack the CLI gives its analysis
/// (`crates/epic-cli/src/main.rs`), so that a stack overflow here is one a
/// user would hit, and what the parser's depth limits allow is exercised
/// on the stack they were sized for.
fn on_cli_stack(check: impl FnOnce() + Send) {
    const STACK_BYTES: usize = 256 * 1024 * 1024;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn_scoped(scope, check)
            .expect("analysis thread")
            .join()
            .expect("analysis thread panicked");
    });
}

/// What every Soroban audit must satisfy, whatever the input: no internal
/// error, findings that serialize, and the same answer when asked twice.
pub fn check_soroban(root: &str) {
    on_cli_stack(|| soroban_checks(root));
}

fn soroban_checks(root: &str) {
    let first = epic_soroban::audit(root);
    for f in &first.parse_failures {
        assert!(
            !f.error.contains("internal error"),
            "internal error in {}: {}",
            f.file,
            f.error
        );
    }
    for d in &first.findings {
        // proc-macro2 records no line numbers under `--cfg fuzzing`, which
        // `cargo fuzz` sets; `fuzz/run.sh` builds without it.
        #[cfg(not(fuzzing))]
        assert!(d.location.line >= 1, "finding with no line: {d:?}");
        assert!(!d.message.is_empty(), "finding with no message: {d:?}");
        if let Some(w) = &d.witness {
            assert!(!w.path.is_empty(), "empty witness path: {d:?}");
            assert!(
                w.path.len() <= 2 * 64 + 2,
                "witness path not capped: {}",
                w.path.len()
            );
        }
    }
    let json = serde_json::to_string(&first.findings).expect("findings serialize");
    let _ = epic_core::sarif::generate_sarif(&first.findings);

    let second = epic_soroban::audit(root);
    assert_eq!(
        first.entrypoints, second.entrypoints,
        "entrypoint count changed between runs"
    );
    assert_eq!(
        json,
        serde_json::to_string(&second.findings).expect("findings serialize"),
        "findings changed between two runs on the same input"
    );
    let (count, _) = epic_soroban::count_entrypoints(root);
    assert_eq!(
        count, first.entrypoints,
        "count_entrypoints disagrees with audit"
    );
}

/// The same for the Anchor pipeline.
pub fn check_solana(root: &str) {
    on_cli_stack(|| solana_checks(root));
}

fn solana_checks(root: &str) {
    let first = epic_solana::audit_report(root);
    for f in &first.parse_failures {
        assert!(!f.contains("internal error"), "{f}");
    }
    let json = serde_json::to_string(&first.findings).expect("findings serialize");
    let _ = epic_core::sarif::generate_sarif(&first.findings);
    let second = epic_solana::audit_report(root);
    assert_eq!(
        json,
        serde_json::to_string(&second.findings).expect("findings serialize"),
        "findings changed between two runs on the same input"
    );
    let coverage = epic_solana::collect_coverage(root);
    let _ = serde_json::to_string(&coverage).expect("coverage serializes");
}
