//! Minimal Soroban frontend for EPIC (v0).
//!
//! Entirely separate from the Anchor pipeline (`audit.rs`, `CFGBuilder`,
//! `GuardFact` extraction, the rule engine) -- nothing here is called by,
//! or changes the behavior of, `run_audit`/`for_each_analysis_context`.
//! Reuses shared *data types* (`ControlFlowGraph`, `GuardTarget`,
//! `RuleDiagnostic`, `DominanceChecker`) and, where the shapes actually
//! line up, shared *converters* (`cfg::builder::{convert_stmt, convert_expr}`).
//! Every place those shapes didn't line up is in `docs/soroban-core-leaks.md`.
//!
//! Entrypoints: `pub fn`s inside a `#[contractimpl]` block. Guards:
//! `<addr>.require_auth()` / `.require_auth_for_args(..)`. Sinks:
//! `env.storage().{instance,persistent,temporary}().set/remove(..)` and
//! `.transfer(..)`. One-hop same-crate helper calls are followed; anything
//! deeper is INCONCLUSIVE, never a guess.

mod analysis;
mod cfg_builder;
mod proof;

use epic_core::findings::RuleDiagnostic;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use syn::visit::Visit;
use walkdir::WalkDir;

pub struct SorobanEntrypoint {
    pub name: String,
    pub file_path: String,
    pub stmts: Vec<syn::Stmt>,
    pub sig_params: Vec<String>,
    /// `__constructor` is a soroban-sdk special form: the host invokes it
    /// automatically, exactly once, atomically with contract deployment,
    /// and it is never callable as an ordinary contract function
    /// afterward. The pattern EPIC-SOROBAN-001 targets -- a public
    /// entrypoint anyone can call reaching a write with no auth -- cannot
    /// apply to it, so its sinks are reported as deploy-time
    /// informational rather than as bypasses (leak #15).
    pub is_constructor: bool,
}

/// Crate-wide index of free (non-`#[contractimpl]`) functions, for one-hop
/// helper resolution. A name seen on 2+ functions anywhere in the crate is
/// recorded as ambiguous (`None`) -- same ambiguity-refusal convention
/// `callgraph.rs`'s bare-name resolution already uses -- so a call to it is
/// always treated as unresolved (INCONCLUSIVE), never a guess at which one.
#[derive(Default)]
pub(crate) struct HelperIndex(HashMap<String, Option<Vec<syn::Stmt>>>);

impl HelperIndex {
    fn record(&mut self, name: String, stmts: Vec<syn::Stmt>) {
        match self.0.get(&name) {
            None => {
                self.0.insert(name, Some(stmts));
            }
            Some(_) => {
                self.0.insert(name, None);
            }
        }
    }

    pub(crate) fn resolve(&self, name: &str) -> Option<&Vec<syn::Stmt>> {
        self.0.get(name).and_then(|s| s.as_ref())
    }

    pub(crate) fn names(&self) -> HashSet<String> {
        self.0.keys().cloned().collect()
    }
}

struct EntrypointVisitor {
    file_path: String,
    in_contractimpl: bool,
    entrypoints: Vec<SorobanEntrypoint>,
}

impl<'ast> Visit<'ast> for EntrypointVisitor {
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        // Test-only impl blocks are not deployable entrypoints.
        if is_cfg_test(&i.attrs) {
            return;
        }
        let is_contractimpl = i.attrs.iter().any(|a| a.path().is_ident("contractimpl"));
        let outer = self.in_contractimpl;
        if is_contractimpl {
            self.in_contractimpl = true;
        }
        syn::visit::visit_item_impl(self, i);
        self.in_contractimpl = outer;
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if is_cfg_test(&i.attrs) {
            return;
        }
        syn::visit::visit_item_mod(self, i);
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        if self.in_contractimpl && matches!(i.vis, syn::Visibility::Public(_)) {
            let sig_params = i.sig.inputs.iter().filter_map(param_name).collect();
            let name = i.sig.ident.to_string();
            self.entrypoints.push(SorobanEntrypoint {
                is_constructor: name == "__constructor",
                name,
                file_path: self.file_path.clone(),
                stmts: i.block.stmts.clone(),
                sig_params,
            });
        }
        syn::visit::visit_impl_item_fn(self, i);
    }
}

struct FreeFnVisitor<'a> {
    index: &'a mut HelperIndex,
}

impl<'ast> Visit<'ast> for FreeFnVisitor<'_> {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        if !is_cfg_test(&i.attrs) {
            self.index
                .record(i.sig.ident.to_string(), i.block.stmts.clone());
        }
        syn::visit::visit_item_fn(self, i);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        // Test code never runs in production and shouldn't collide with a
        // same-named production helper in the index -- confirmed against a
        // real scout-soroban fixture (`set-contract-storage-4`) where a
        // `#[cfg(test)] mod tests { fn increment() { .. } }` test function
        // happened to share a name with the real helper, making the real
        // one "ambiguous" and silently unresolvable.
        if is_cfg_test(&i.attrs) {
            return;
        }
        syn::visit::visit_item_mod(self, i);
    }
}

fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && matches!(&a.meta, syn::Meta::List(l) if cfg_is_test_only(l.tokens.clone()))
    })
}

/// Does this `cfg(..)` predicate make the item test-only, i.e. absent from
/// every deployable build?
///
/// `test` is test-only, and so is `feature = "testutils"`: soroban-sdk's
/// testutils feature does not build for wasm, so nothing behind it can be
/// deployed. `all(..)` is test-only if any arm is; `any(..)` only if every
/// arm is -- `any(test, feature = "x")` is compiled into a normal build
/// whenever `x` is on. `not(..)` and every other predicate are not.
///
/// The original check was `parse_args::<syn::Ident>()`, which missed
/// `all(test, ..)` and let same-named test fns re-enter the helper index
/// (leak #5); the D1 replacement then matched `test` anywhere, which
/// skipped `any(test, feature = "x")` production code silently.
fn cfg_is_test_only(tokens: proc_macro2::TokenStream) -> bool {
    use proc_macro2::TokenTree as T;
    let tts: Vec<T> = tokens.into_iter().collect();
    match tts.as_slice() {
        [T::Ident(id)] => id == "test",
        [T::Ident(id), T::Punct(eq), T::Literal(lit)] => {
            id == "feature" && eq.as_char() == '=' && lit.to_string() == "\"testutils\""
        }
        [T::Ident(id), T::Group(g)] if id == "all" || id == "any" => {
            let arms = cfg_arms(g.stream());
            if id == "all" {
                arms.into_iter().any(cfg_is_test_only)
            } else {
                !arms.is_empty() && arms.into_iter().all(cfg_is_test_only)
            }
        }
        _ => false,
    }
}

/// Splits a `cfg` combinator's arguments on top-level commas.
fn cfg_arms(tokens: proc_macro2::TokenStream) -> Vec<proc_macro2::TokenStream> {
    let mut arms = vec![proc_macro2::TokenStream::new()];
    for tt in tokens {
        match tt {
            proc_macro2::TokenTree::Punct(p) if p.as_char() == ',' => {
                arms.push(proc_macro2::TokenStream::new())
            }
            other => arms.last_mut().unwrap().extend([other]),
        }
    }
    arms.retain(|a| !a.is_empty());
    arms
}

fn param_name(arg: &syn::FnArg) -> Option<String> {
    match arg {
        syn::FnArg::Typed(pt) => match &*pt.pat {
            syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// Build-output and hidden directories hold second copies of the same
/// sources -- `cargo package` leaves one at
/// `target/package/<crate>-<ver>/src/lib.rs`. Indexing it makes every
/// helper name in the crate ambiguous, and because an unresolvable helper
/// never has its `exposed_sinks` harvested, a real Asserted finding does
/// not merely downgrade to Inconclusive: it disappears. Depth 0 is never
/// skipped, so auditing a directory that is itself named `target` (or a
/// relative `.`) still works.
fn is_build_artifact_dir(entry: &walkdir::DirEntry) -> bool {
    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    // Only cargo's build dir -- next to a `Cargo.toml`, or carrying the
    // `CACHEDIR.TAG` cargo writes into it -- is skipped. A source module
    // named `target` (`src/target/mod.rs`) is real code.
    name.starts_with('.')
        || (name == "target"
            && (entry.path().join("CACHEDIR.TAG").is_file()
                || entry
                    .path()
                    .parent()
                    .is_some_and(|p| p.join("Cargo.toml").is_file())))
}

/// Walks every `.rs` file under `root_path`, discovering entrypoints and
/// building the same-crate helper index -- shared by `run_soroban_audit`
/// and `count_entrypoints` so the two can never see a different set of
/// entrypoints from each other. Also returns the path of every `.rs` file
/// that failed to parse, so a 0-entrypoint result can be told apart from a
/// parse failure that hid them.
fn discover(root_path: &str) -> (Vec<SorobanEntrypoint>, HelperIndex, Vec<String>) {
    let root = Path::new(root_path);
    let mut entrypoints = Vec::new();
    let mut helper_index = HelperIndex::default();
    let mut parse_failures = Vec::new();

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_build_artifact_dir(e))
        .filter_map(|e| e.ok())
    {
        if entry.path().extension().is_some_and(|e| e == "rs") {
            let Ok(content) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let file_path = entry.path().to_string_lossy().into_owned();
            let Ok(file) = syn::parse_file(&content) else {
                parse_failures.push(file_path);
                continue;
            };

            // A file-level `#![cfg(test)]` inner attribute makes the whole
            // file test-only -- a different construct from an outer
            // `#[cfg(test)]` on one item, and the cause of the single
            // false positive at privacy-pools/contract/src/test.rs:22
            // (leak #11). Skipped for entrypoints and the helper index
            // alike, since none of it is deployable.
            if is_cfg_test(&file.attrs) {
                continue;
            }

            let mut ev = EntrypointVisitor {
                file_path: file_path.clone(),
                in_contractimpl: false,
                entrypoints: Vec::new(),
            };
            ev.visit_file(&file);
            entrypoints.extend(ev.entrypoints);

            let mut fv = FreeFnVisitor {
                index: &mut helper_index,
            };
            fv.visit_file(&file);
        }
    }
    (entrypoints, helper_index, parse_failures)
}

/// Runs the Soroban v0 analysis over every `.rs` file found under
/// `root_path`. Returns findings in the same `RuleDiagnostic` shape the
/// Anchor rule engine uses, so output tooling (JSON/SARIF) doesn't need a
/// separate code path.
pub fn run_soroban_audit(root_path: &str) -> Vec<RuleDiagnostic> {
    audit(root_path).findings
}

/// What the audit saw, not just what it found. A crate whose `lib.rs`
/// fails to parse yields zero findings, and zero findings from zero
/// entrypoints is a blind spot rather than a clean result -- the
/// distinction `count_entrypoints`' own doc comment insists on, which
/// `run_soroban_audit` could not express because it threw
/// `parse_failures` away.
pub struct SorobanReport {
    /// Entrypoints discovered. Zero means nothing was analyzed.
    pub entrypoints: usize,
    /// Paths of `.rs` files that failed to parse.
    pub parse_failures: Vec<String>,
    pub findings: Vec<RuleDiagnostic>,
}

impl SorobanReport {
    /// Was this analysis incomplete? Either something failed to parse, or
    /// nothing was found to analyze at all.
    pub fn is_partial(&self) -> bool {
        !self.parse_failures.is_empty() || self.entrypoints == 0
    }
}

pub fn audit(root_path: &str) -> SorobanReport {
    let (entrypoints, helper_index, parse_failures) = discover(root_path);
    let mut findings = Vec::new();
    for ep in &entrypoints {
        findings.extend(analysis::analyze_entrypoint(ep, &helper_index));
    }
    SorobanReport {
        entrypoints: entrypoints.len(),
        parse_failures,
        findings,
    }
}

/// Reporting-only accessor added for the Round 2 held-out precision run:
/// how many entrypoints were found, and which files (if any) failed to
/// parse. Does not run or change any detection logic -- `run_soroban_audit`
/// is untouched behaviorally, just refactored to share `discover` with
/// this. A 0 here means a blind spot (nothing to analyze was even found),
/// not a verified-clean crate; `run_soroban_audit` returning 0 findings on
/// a crate with >0 entrypoints is the only legitimate "clean."
pub fn count_entrypoints(root_path: &str) -> (usize, Vec<String>) {
    let (entrypoints, _helper_index, parse_failures) = discover(root_path);
    (entrypoints.len(), parse_failures)
}
