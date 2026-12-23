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
//! Entrypoints: `pub fn`s inside a `#[contractimpl]` inherent block, and
//! every fn of a `#[contractimpl] impl Trait for X` block (trait methods
//! are exported without `pub`). Guards:
//! `<addr>.require_auth()` / `.require_auth_for_args(..)`. Sinks:
//! `env.storage().{instance,persistent,temporary}().set/remove(..)` and
//! `.transfer(..)`. One-hop same-crate helper calls are followed; anything
//! deeper is INCONCLUSIVE, never a guess.

mod analysis;
mod cfg_builder;
mod proof;
mod wrong_auth;

use epic_core::findings::RuleDiagnostic;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use syn::visit::Visit;
use walkdir::WalkDir;

/// A `.rs` file that was reached through the module tree but failed to
/// parse, with syn's error. The error is kept, not just the path, so the
/// report can say *why* a file was skipped instead of only that it was
/// (docs/soroban-field-corpus.md, "Parse failures and incomplete runs").
#[derive(Debug, Clone)]
pub struct ParseFailure {
    pub file: String,
    pub error: String,
}

pub struct SorobanEntrypoint {
    pub name: String,
    pub file_path: String,
    pub stmts: Vec<syn::Stmt>,
    /// Parameters typed `Address` or `&Address`: the caller-supplied
    /// addresses EPIC-SOROBAN-002 checks are authorized before they are
    /// stored.
    pub address_params: Vec<String>,
    /// `__constructor` is a soroban-sdk special form: the host invokes it
    /// automatically, exactly once, atomically with contract deployment,
    /// and it is never callable as an ordinary contract function
    /// afterward. The pattern EPIC-SOROBAN-001 targets -- a public
    /// entrypoint anyone can call reaching a write with no auth -- cannot
    /// apply to it, so its sinks are reported as deploy-time
    /// informational rather than as bypasses (leak #15).
    pub is_constructor: bool,
    /// An attribute macro that injects an owner/role `require_auth` the
    /// source never shows -- `#[only_owner]` and friends from OpenZeppelin's
    /// `stellar_macros`. The expansion guards the whole body, so a sink in
    /// it is not a bypass (FP-MACRO, docs/soroban-field-corpus.md).
    pub macro_guarded: bool,
    /// Why this entrypoint is never part of a deployed contract, as the
    /// clause that follows "but `f` " in its INFO message: it needs a
    /// cargo feature the crate does not enable by default (FP-FEATURE),
    /// it is native-only (`cfg(not(target_family = "wasm"))`), or it sits
    /// in a mock, test, bench, example or spike crate (FP-MOCKCRATE,
    /// FP-NOTWASM, FP-EXAMPLE). Its sinks are reported as INFO.
    pub off_by_default: Option<String>,
    /// Some entrypoint of this crate accepts a nomination: it binds a
    /// pending/proposed address with `let` and calls `require_auth()` on
    /// it. Then writing a pending-admin slot is step 1 of a two-step
    /// handover, not a wrong-address role change (EPIC-SOROBAN-002).
    pub accepts_nomination: bool,
}

/// Attribute macros whose expansion authenticates the caller (an owner or a
/// role) at the top of the function. `#[when_not_paused]` and similar
/// non-auth guards are deliberately excluded.
const AUTH_MACROS: &[&str] = &["only_owner", "only_admin", "only_role", "only_authority"];

fn has_auth_macro(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path()
            .segments
            .last()
            .is_some_and(|s| AUTH_MACROS.contains(&s.ident.to_string().as_str()))
    })
}

/// A function body one-hop resolution can follow, with its parameter names
/// in order (`None` for a non-ident pattern) so call-site arguments can be
/// mapped onto them.
pub(crate) struct Helper {
    pub params: Vec<Option<String>>,
    pub stmts: Vec<syn::Stmt>,
}

impl Helper {
    fn new(sig: &syn::Signature, block: &syn::Block) -> Self {
        Helper {
            params: sig
                .inputs
                .iter()
                .filter(|a| matches!(a, syn::FnArg::Typed(_)))
                .map(param_name)
                .collect(),
            stmts: block.stmts.clone(),
        }
    }
}

/// Crate-wide index of functions by bare name, for one-hop helper
/// resolution: one for free (non-`impl`) functions, one for associated
/// functions reached through `Self::f`/`Type::f`. A name seen on 2+
/// functions anywhere in the crate is recorded as ambiguous (`None`) --
/// same ambiguity-refusal convention `callgraph.rs`'s bare-name resolution
/// already uses -- so a call to it is always treated as unresolved
/// (INCONCLUSIVE), never a guess at which one.
#[derive(Default)]
pub(crate) struct HelperIndex {
    by_name: HashMap<String, Option<Helper>>,
    /// `names()`, built on first use. Every entrypoint and helper analysed
    /// asks for it, several times; copying the whole set for each made a
    /// crate with thousands of functions quadratic.
    names: std::cell::OnceCell<std::rc::Rc<HashSet<String>>>,
}

impl HelperIndex {
    fn record(&mut self, name: String, helper: Helper) {
        self.names.take();
        match self.by_name.get(&name) {
            None => {
                self.by_name.insert(name, Some(helper));
            }
            Some(_) => {
                self.by_name.insert(name, None);
            }
        }
    }

    pub(crate) fn resolve(&self, name: &str) -> Option<&Helper> {
        self.by_name.get(name).and_then(|s| s.as_ref())
    }

    pub(crate) fn names(&self) -> std::rc::Rc<HashSet<String>> {
        self.names
            .get_or_init(|| std::rc::Rc::new(self.by_name.keys().cloned().collect()))
            .clone()
    }
}

struct EntrypointVisitor<'a> {
    file_path: String,
    in_contractimpl: bool,
    /// Inside a `#[contractimpl] impl Trait for X` block. Soroban exports
    /// every function of such a block, and trait methods carry no `pub` --
    /// their visibility is inherited -- so the `Visibility::Public` gate
    /// that admits inherent-impl entrypoints would skip all of them. This
    /// was the trait-impl recall gap (docs/soroban-field-corpus.md): the
    /// token interface, `__check_auth`, and whole contracts written as
    /// `impl SomeTrait for Contract` went unanalyzed.
    in_trait_impl: bool,
    entrypoints: Vec<SorobanEntrypoint>,
    assoc_index: &'a mut HelperIndex,
    /// The `impl` block's self type (`Admin` in `impl Admin`), so its fns
    /// can also be indexed as `Admin::f` for exact `Type::f(..)` resolution.
    impl_ty: Option<String>,
    /// The crate's default features, from its Cargo.toml. `None` when that
    /// can't be read: then no feature gate is treated as off.
    defaults: Option<HashSet<String>>,
    /// An enclosing `impl`/`mod` `cfg` that is off in a default build.
    off_by_default: Option<String>,
}

impl<'ast> Visit<'ast> for EntrypointVisitor<'_> {
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        // Test-only impl blocks are not deployable entrypoints.
        if is_cfg_test(&i.attrs) {
            return;
        }
        let is_contractimpl = i.attrs.iter().any(|a| a.path().is_ident("contractimpl"));
        let (outer, outer_trait) = (self.in_contractimpl, self.in_trait_impl);
        let outer_ty = self.impl_ty.take();
        let outer_gate = self.off_by_default.clone();
        if let Some(g) = self.off_default_cfg(&i.attrs) {
            self.off_by_default = Some(g);
        }
        if let syn::Type::Path(t) = &*i.self_ty {
            self.impl_ty = t.path.segments.last().map(|s| s.ident.to_string());
        }
        if is_contractimpl {
            self.in_contractimpl = true;
            self.in_trait_impl = i.trait_.is_some();
        }
        syn::visit::visit_item_impl(self, i);
        self.in_contractimpl = outer;
        self.in_trait_impl = outer_trait;
        self.impl_ty = outer_ty;
        self.off_by_default = outer_gate;
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if is_cfg_test(&i.attrs) {
            return;
        }
        let outer_gate = self.off_by_default.clone();
        if let Some(g) = self.off_default_cfg(&i.attrs) {
            self.off_by_default = Some(g);
        }
        syn::visit::visit_item_mod(self, i);
        self.off_by_default = outer_gate;
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        if !is_cfg_test(&i.attrs) {
            self.assoc_index
                .record(i.sig.ident.to_string(), Helper::new(&i.sig, &i.block));
            // Also as `Type::f`: a bare-name match would be a guess, but the
            // type and fn named together pick out one function. Keys with
            // `::` never collide with the bare names callers look up.
            if let Some(ty) = &self.impl_ty {
                self.assoc_index.record(
                    format!("{ty}::{}", i.sig.ident),
                    Helper::new(&i.sig, &i.block),
                );
            }
        }
        if self.in_contractimpl
            && (self.in_trait_impl || matches!(i.vis, syn::Visibility::Public(_)))
        {
            let address_params = i
                .sig
                .inputs
                .iter()
                .filter(|a| matches!(a, syn::FnArg::Typed(pt) if is_address_type(&pt.ty)))
                .filter_map(param_name)
                .collect();
            let name = i.sig.ident.to_string();
            self.entrypoints.push(SorobanEntrypoint {
                is_constructor: name == "__constructor",
                macro_guarded: has_auth_macro(&i.attrs),
                off_by_default: self
                    .off_default_cfg(&i.attrs)
                    .or_else(|| self.off_by_default.clone()),
                accepts_nomination: false,
                name,
                file_path: self.file_path.clone(),
                stmts: i.block.stmts.clone(),
                address_params,
            });
        }
        syn::visit::visit_impl_item_fn(self, i);
    }
}

impl EntrypointVisitor<'_> {
    fn off_default_cfg(&self, attrs: &[syn::Attribute]) -> Option<String> {
        off_cfg(attrs, self.defaults.as_ref())
    }
}

/// How an `off_by_default` clause for a feature gate says so; matched by
/// `keep_required_features`.
const FEATURE_GATE: &str = "which needs a feature this crate does not enable by default";

/// For the first `cfg(..)` on these attributes that is off in a default,
/// non-test wasm build, why -- as the `off_by_default` clause.
fn off_cfg(attrs: &[syn::Attribute], defaults: Option<&HashSet<String>>) -> Option<String> {
    attrs.iter().find_map(|a| match &a.meta {
        syn::Meta::List(l)
            if a.path().is_ident("cfg")
                && cfg_in_default_build(l.tokens.clone(), defaults) == Some(false) =>
        {
            let cfg = format!("cfg({})", l.tokens);
            Some(if cfg.contains("target_") {
                format!("is only compiled under `{cfg}`, which a wasm build never enables -- not part of a deployed contract, not a bypass there.")
            } else {
                format!("is only compiled under `{cfg}`, {FEATURE_GATE} -- absent from a default build, not a bypass there. Critical in any deployed build that turns the feature on.")
            })
        }
        _ => None,
    })
}

/// Directory names that hold code never deployed as a contract. A crate
/// whose path (from the audited root) has one of these segments, or a
/// segment containing `mock`, is a mock, test, bench, example or spike.
const NON_DEPLOYED_DIRS: &[&str] = &[
    "examples",
    "example",
    "benches",
    "bench",
    "test-utils",
    "test_utils",
    "testutils",
    "test-support",
    "test_support",
    "fuzz",
    "test-harness",
    "test_harness",
    "spikes",
    "spike",
];

/// The `off_by_default` clause for a file in a crate that is never
/// deployed, judged by the crate's path inside its workspace or repo: up
/// to the nearest enclosing `Cargo.toml` with a `[workspace]` table, or the
/// repo root (`.git`) if that comes first, else the audited root's parent.
/// So auditing `examples/hello` on its own still sees `examples`, and
/// nothing above the project counts.
///
/// ponytail: a directory-name convention, not a build model. It can't see
/// that a crate is only ever a dev-dependency, or that an `examples/` crate
/// was deployed anyway; reading `[dev-dependencies]` across the workspace
/// would replace it.
fn non_deployed_crate(file: &Path, root: &Path) -> Option<String> {
    let manifest_dir = file
        .ancestors()
        .skip(1)
        .find(|d| d.join("Cargo.toml").is_file())?;
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (dir, root) = (canon(manifest_dir), canon(root));
    let project = dir.ancestors().skip(1).find(|d| {
        d.join(".git").exists()
            || epic_core::source::read_file(d.join("Cargo.toml"))
                .is_ok_and(|t| t.contains("[workspace]"))
    });
    let base = project.or(root.parent()).unwrap_or(&root);
    let rel = dir.strip_prefix(base).ok()?;
    // A crate sitting directly in a `tests/` directory (`tests/e2e`,
    // `tests/test-harness`) is test support. Only the immediate parent
    // counts: `tests` further up says nothing about this crate (a
    // project that keeps real fixtures under `tests/fixtures/<crate>`).
    let in_tests_dir = rel.components().count() > 1
        && dir
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n.eq_ignore_ascii_case("tests"));
    let hit = in_tests_dir
        || rel.components().any(|c| {
            let seg = c.as_os_str().to_string_lossy().to_lowercase();
            NON_DEPLOYED_DIRS.contains(&seg.as_str()) || seg.contains("mock")
        });
    hit.then(|| {
        format!(
            "is in `{}`, a mock, test, bench, example or spike crate -- never deployed, not a bypass there.",
            rel.display()
        )
    })
}

/// Is this `cfg(..)` predicate on in a default, non-test wasm build of a
/// crate whose default features are `defaults`? A deployed contract is
/// always wasm, so `target_family = "wasm"` and `target_arch = "wasm32"`
/// are on and any other target value is off. `None` when it depends on
/// something else (a custom cfg, or a feature when the defaults could not
/// be read): then it is assumed on.
fn cfg_in_default_build(
    tokens: proc_macro2::TokenStream,
    defaults: Option<&HashSet<String>>,
) -> Option<bool> {
    use proc_macro2::TokenTree as T;
    let tts: Vec<T> = tokens.into_iter().collect();
    match tts.as_slice() {
        [T::Ident(id)] if id == "test" => Some(false),
        [T::Ident(id), T::Punct(eq), T::Literal(lit)] if id == "feature" && eq.as_char() == '=' => {
            defaults.map(|d| d.contains(lit.to_string().trim_matches('"')))
        }
        [T::Ident(id), T::Punct(eq), T::Literal(lit)]
            if (id == "target_family" || id == "target_arch") && eq.as_char() == '=' =>
        {
            let wasm = if id == "target_family" {
                "wasm"
            } else {
                "wasm32"
            };
            Some(lit.to_string().trim_matches('"') == wasm)
        }
        [T::Ident(id), T::Group(g)] if id == "not" => {
            cfg_in_default_build(g.stream(), defaults).map(|b| !b)
        }
        [T::Ident(id), T::Group(g)] if id == "any" || id == "all" => {
            let arms: Vec<Option<bool>> = cfg_arms(g.stream())
                .into_iter()
                .filter(|a| !a.is_empty())
                .map(|a| cfg_in_default_build(a, defaults))
                .collect();
            let decisive = id == "any";
            if arms.contains(&Some(decisive)) {
                Some(decisive)
            } else if arms.iter().all(|a| *a == Some(!decisive)) {
                Some(!decisive)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The default features of the crate `file` belongs to (its nearest
/// Cargo.toml). `None` if there is no readable Cargo.toml.
///
/// ponytail: reads `[features] default = [..]` by hand, enough for the
/// usual one-line or multi-line array; a workspace-inherited or dotted
/// `features.default` key reads as no defaults. Use a TOML parser if one
/// joins the dependency tree.
fn default_features(file: &Path) -> Option<HashSet<String>> {
    let manifest = file
        .ancestors()
        .skip(1)
        .map(|d| d.join("Cargo.toml"))
        .find(|m| m.is_file())?;
    let text = epic_core::source::read_file(manifest).ok()?;
    let mut in_features = false;
    let mut value: Option<String> = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if let Some(v) = value.as_mut() {
            if v.contains(']') {
                break;
            }
            v.push_str(line);
            continue;
        }
        if line.starts_with('[') {
            in_features = line == "[features]";
            continue;
        }
        if let (true, Some((k, v))) = (in_features, line.split_once('=')) {
            if k.trim() == "default" {
                value = Some(v.to_string());
            }
        }
    }
    let value = value.unwrap_or_default();
    let list = value.split(']').next().unwrap_or("");
    Some(
        list.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect(),
    )
}

struct FreeFnVisitor<'a> {
    index: &'a mut HelperIndex,
}

impl<'ast> Visit<'ast> for FreeFnVisitor<'_> {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        if !is_cfg_test(&i.attrs) {
            self.index
                .record(i.sig.ident.to_string(), Helper::new(&i.sig, &i.block));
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
        syn::FnArg::Typed(pt) => pat_ident_name(&pt.pat),
        _ => None,
    }
}

/// `Address` or `&Address` (any path ending in `Address`).
fn is_address_type(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(r) => is_address_type(&r.elem),
        syn::Type::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == "Address"),
        _ => false,
    }
}

/// The bound name of a `let` pattern. A type-annotated binding
/// (`let root_hash: BytesN<32> = ..`) is `Pat::Type` wrapping the
/// `Pat::Ident`, not a bare `Pat::Ident` -- missing that unwrap meant
/// every annotated local was invisible to the proof pass, which is exactly
/// how the storage-read side of a proof comparison went unseen.
pub(crate) fn pat_ident_name(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
        syn::Pat::Type(pt) => pat_ident_name(&pt.pat),
        _ => None,
    }
}

/// The local an expression is just another name for: `x`, `&x`, `(x)`,
/// `x.clone()`. `None` for anything that computes a new value.
pub(crate) fn syn_root_ident(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        syn::Expr::Reference(r) => syn_root_ident(&r.expr),
        syn::Expr::Paren(p) => syn_root_ident(&p.expr),
        syn::Expr::MethodCall(m) if m.method == "clone" && m.args.is_empty() => {
            syn_root_ident(&m.receiver)
        }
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

/// The root file(s) of the crate at `root`: `src/lib.rs`, `src/main.rs`, or
/// a bare `lib.rs`/`main.rs`.
fn crate_roots(root: &Path) -> Vec<PathBuf> {
    ["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"]
        .iter()
        .map(|c| root.join(c))
        .filter(|p| p.is_file())
        .collect()
}

/// The crates to audit under `root`, each on its own: `root` if it is a
/// crate, and every directory below it that has a `Cargo.toml` and a crate
/// root file. A workspace root is therefore audited member by member,
/// with the same result as pointing EPIC at each member in turn: one
/// crate's helpers never resolve calls in another, and a member's `tests/`
/// directory, which is not a module of anything, is never reached. Empty
/// when nothing below `root` is laid out as a crate (a loose directory of
/// sources).
fn audit_units(root: &Path) -> Vec<PathBuf> {
    let mut units: Vec<PathBuf> = WalkDir::new(root)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| !is_build_artifact_dir(e))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_dir() && e.path().join("Cargo.toml").is_file())
        .map(|e| e.into_path())
        .filter(|d| !crate_roots(d).is_empty())
        .collect();
    units.sort();
    if !crate_roots(root).is_empty() {
        units.insert(0, root.to_path_buf());
    }
    units
}

/// The `.rs` files that make up the deployable crate(s) under `root`,
/// found by walking the **module tree** from each crate root rather than
/// every file in the folder. A `#[cfg(test)] mod` (or `feature =
/// "testutils"`) is not followed, an in-crate `tests/` dir is not a module
/// and so is never reached, and a file wired into no `mod` (an orphan or a
/// commented-out WIP) is skipped -- so it can neither add a false positive
/// nor, if it fails to parse, mark the whole run INCOMPLETE. These were the
/// FP-TESTCFG, FP-TESTDIR and spurious-partial gaps in the field corpus
/// (docs/soroban-field-corpus.md).
///
/// A crate root is `src/lib.rs`, `src/main.rs`, or a bare `lib.rs`/`main.rs`
/// directly under `root`. If none is found (a loose directory of sources),
/// falls back to walking every `.rs` file -- the pre-module-tree behavior
/// -- so such layouts still audit. A workspace is split into its member
/// crates before this is called ([`audit_units`]).
fn source_files(root: &Path) -> Vec<(PathBuf, Option<String>)> {
    let roots = crate_roots(root);
    if roots.is_empty() {
        return WalkDir::new(root)
            .into_iter()
            .filter_entry(|e| !is_build_artifact_dir(e))
            .filter_map(|e| e.ok())
            .map(|e| e.into_path())
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .map(|p| (p, None))
            .collect();
    }

    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    // (file, the directory its child `mod`s resolve against, the gate its
    // `mod` declaration chain puts on it).
    let mut stack: Vec<ModFile> = roots
        .into_iter()
        .map(|r| {
            let dir = r.parent().unwrap_or(root).to_path_buf();
            (r, dir, None)
        })
        .collect();

    while let Some((file, mod_dir, gate)) = stack.pop() {
        if !seen.insert(file.clone()) {
            continue;
        }
        // A reachable but unparseable file is a genuine parse failure: keep
        // it so `discover` records it. Child modules can't be read from it.
        let Ok(content) = epic_core::source::read_file(&file) else {
            // There but unreadable (not UTF-8, no permission): `discover`
            // records it, same as a file that does not parse.
            if file.is_file() {
                out.push((file, gate));
            }
            continue;
        };
        let Ok(parsed) = epic_core::source::parse_file(&content) else {
            out.push((file, gate));
            continue;
        };
        // `#![cfg(test)]` at the top of a file gates everything declared
        // in it, its `mod`s included: a test-only crate root (a workspace's
        // integration-test crate) must not hand its harness contracts to
        // the audit as deployable code. `discover` skips the file itself.
        if is_cfg_test(&parsed.attrs) {
            out.push((file, gate));
            continue;
        }
        let defaults = default_features(&file);
        let gate = gate.or_else(|| off_cfg(&parsed.attrs, defaults.as_ref()));
        collect_child_modules(
            &parsed.items,
            &mod_dir,
            &gate,
            defaults.as_ref(),
            &mut stack,
        );
        out.push((file, gate));
    }
    out
}

/// A module file to visit: its path, the directory its own `mod`s resolve
/// against, and the gate inherited from its `mod` declaration chain.
type ModFile = (PathBuf, PathBuf, Option<String>);

/// Pushes the file of every external `mod name;` declaration (not
/// `#[cfg(test)]`/testutils-gated) onto `stack`, descending into inline
/// `mod name { .. }` blocks to reach the file modules nested in them. A
/// `#[path = "..."]` attribute overrides the conventional filename.
fn collect_child_modules(
    items: &[syn::Item],
    mod_dir: &Path,
    gate: &Option<String>,
    defaults: Option<&HashSet<String>>,
    stack: &mut Vec<ModFile>,
) {
    for item in items {
        let syn::Item::Mod(m) = item else { continue };
        if is_cfg_test(&m.attrs) {
            continue;
        }
        let gate = gate.clone().or_else(|| off_cfg(&m.attrs, defaults));
        let name = m.ident.to_string();
        match &m.content {
            // Inline module: its items are in this same file (the entry
            // visitors already descend into it), but a file module nested
            // inside resolves under `mod_dir/name`.
            Some((_, inner)) => {
                collect_child_modules(inner, &mod_dir.join(&name), &gate, defaults, stack)
            }
            // External `mod name;`: `mod_dir/name.rs` or `mod_dir/name/mod.rs`,
            // unless `#[path = "..."]` names the file explicitly. Either way
            // its own children resolve under `mod_dir/name`.
            None => {
                let child_dir = mod_dir.join(&name);
                let target = path_attr(&m.attrs)
                    .map(|p| mod_dir.join(p))
                    .filter(|p| p.is_file())
                    .or_else(|| {
                        let f = mod_dir.join(format!("{name}.rs"));
                        f.is_file().then_some(f)
                    })
                    .or_else(|| {
                        let f = child_dir.join("mod.rs");
                        f.is_file().then_some(f)
                    });
                if let Some(t) = target {
                    stack.push((t, child_dir, gate));
                }
            }
        }
    }
}

/// The string of a `#[path = "foo.rs"]` attribute, if present.
fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("path") {
            return None;
        }
        match &a.meta {
            syn::Meta::NameValue(nv) => match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            },
            _ => None,
        }
    })
}

/// Walks the module tree from each crate root under `root_path`, discovering
/// entrypoints and building the same-crate helper index -- shared by
/// `run_soroban_audit` and `count_entrypoints` so the two can never see a
/// different set of entrypoints from each other. Also returns the path of
/// every reachable `.rs` file that failed to parse, so a 0-entrypoint result
/// can be told apart from a parse failure that hid them.
fn discover(
    root_path: &str,
) -> (
    Vec<SorobanEntrypoint>,
    HelperIndex,
    HelperIndex,
    Vec<ParseFailure>,
) {
    let root = Path::new(root_path);
    let mut entrypoints = Vec::new();
    let mut helper_index = HelperIndex::default();
    let mut assoc_index = HelperIndex::default();
    let mut parse_failures = Vec::new();

    for (path, mod_gate) in source_files(root) {
        let file_path = path.to_string_lossy().into_owned();
        let content = match epic_core::source::read_file(&path) {
            Ok(c) => c,
            Err(e) => {
                // Skipping it silently would let its entrypoints vanish
                // from a run that still reads as complete.
                if path.is_file() {
                    parse_failures.push(ParseFailure {
                        file: file_path,
                        error: format!("could not be read: {e}"),
                    });
                }
                continue;
            }
        };
        let file = match epic_core::source::parse_file(&content) {
            Ok(f) => f,
            Err(e) => {
                // A lexer failure ("cannot parse string into token stream")
                // says nothing useful; name the delimiter like rustc does.
                let lexed = content.parse::<proc_macro2::TokenStream>().is_ok();
                let hint = (!lexed).then(|| delimiter_hint(&content)).flatten();
                parse_failures.push(ParseFailure {
                    file: file_path,
                    error: match (hint, e.span().start()) {
                        (Some(h), _) => h,
                        // Some lexer errors carry no span, so there is no
                        // line to report.
                        (None, lc) if lc.line == 0 => e.to_string(),
                        (None, lc) => format!("line {}:{}: {e}", lc.line, lc.column + 1),
                    },
                });
                continue;
            }
        };

        // A file-level `#![cfg(test)]` inner attribute makes the whole
        // file test-only -- a different construct from an outer
        // `#[cfg(test)]` on one item, and the cause of the single
        // false positive at privacy-pools/contract/src/test.rs:22
        // (leak #11). Skipped for entrypoints and the helper index
        // alike, since none of it is deployable. (The module walk below
        // already drops a file reached only through a `#[cfg(test)] mod`;
        // this still covers a file-level attribute on a reachable file.)
        if is_cfg_test(&file.attrs) {
            continue;
        }

        let defaults = default_features(&path);
        let off_by_default = non_deployed_crate(&path, root)
            .or(mod_gate)
            .or_else(|| off_cfg(&file.attrs, defaults.as_ref()));
        let mut ev = EntrypointVisitor {
            file_path: file_path.clone(),
            in_contractimpl: false,
            in_trait_impl: false,
            impl_ty: None,
            defaults,
            off_by_default,
            entrypoints: Vec::new(),
            assoc_index: &mut assoc_index,
        };
        ev.visit_file(&file);
        entrypoints.extend(ev.entrypoints);

        let mut fv = FreeFnVisitor {
            index: &mut helper_index,
        };
        fv.visit_file(&file);
    }
    keep_required_features(&mut entrypoints);
    mark_nomination_accepts(&mut entrypoints);
    (entrypoints, helper_index, assoc_index, parse_failures)
}

/// The crate directory an entrypoint's file belongs to (its nearest
/// Cargo.toml).
fn crate_of(ep: &SorobanEntrypoint) -> Option<PathBuf> {
    Path::new(&ep.file_path)
        .ancestors()
        .skip(1)
        .find(|d| d.join("Cargo.toml").is_file())
        .map(Path::to_path_buf)
}

/// Sets `accepts_nomination` on every entrypoint of a crate that has an
/// accept step.
fn mark_nomination_accepts(entrypoints: &mut [SorobanEntrypoint]) {
    let accepting: HashSet<Option<PathBuf>> = entrypoints
        .iter()
        .filter(|ep| accepts_nomination(&ep.stmts))
        .map(crate_of)
        .collect();
    for ep in entrypoints.iter_mut() {
        ep.accepts_nomination = accepting.contains(&crate_of(ep));
    }
}

/// Does this body make a nominee authorize itself? A `let` binds the
/// nominee (its initializer names a nomination word, as in
/// `get(&DataKey::PendingAdmin)` or `get_pending_admin(&env)`), and
/// `require_auth()` is called on it, or on an address compared to it with
/// `==`/`!=` (`if new_admin != nominee { return Err(..) }`).
///
/// ponytail: matches names, not the slot read or the branch taken, and only
/// in the entrypoint's own body. An accept step that reads the slot through
/// a helper is missed, and the nomination is reported as before.
fn accepts_nomination(stmts: &[syn::Stmt]) -> bool {
    /// The identifiers and string literals of an expression.
    #[derive(Default)]
    struct Words(Vec<String>);
    impl<'ast> Visit<'ast> for Words {
        fn visit_ident(&mut self, i: &'ast proc_macro2::Ident) {
            self.0.push(i.to_string());
        }
        fn visit_lit_str(&mut self, l: &'ast syn::LitStr) {
            self.0.push(l.value());
        }
    }
    fn words(e: &syn::Expr) -> Vec<String> {
        let mut w = Words::default();
        w.visit_expr(e);
        w.0
    }
    #[derive(Default)]
    struct V {
        nominees: HashSet<String>,
        authorized: HashSet<String>,
        compared: Vec<(Vec<String>, Vec<String>)>,
    }
    impl<'ast> Visit<'ast> for V {
        fn visit_local(&mut self, l: &'ast syn::Local) {
            if let (Some(name), Some(init)) = (pat_ident_name(&l.pat), &l.init) {
                let text = words(&init.expr).join(" ").to_lowercase();
                if wrong_auth::NOMINATION_WORDS
                    .iter()
                    .any(|n| text.contains(n))
                {
                    self.nominees.insert(name);
                }
            }
            syn::visit::visit_local(self, l);
        }
        fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
            if matches!(b.op, syn::BinOp::Eq(_) | syn::BinOp::Ne(_)) {
                self.compared.push((words(&b.left), words(&b.right)));
            }
            syn::visit::visit_expr_binary(self, b);
        }
        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            if m.method == "require_auth" {
                if let Some(r) = syn_root_ident(&m.receiver) {
                    self.authorized.insert(r);
                }
            }
            syn::visit::visit_expr_method_call(self, m);
        }
    }
    let mut v = V::default();
    for s in stmts {
        v.visit_stmt(s);
    }
    let mut accepting = v.nominees.clone();
    for (l, r) in &v.compared {
        let names_nominee = |side: &[String]| side.iter().any(|w| v.nominees.contains(w));
        if names_nominee(l) {
            accepting.extend(r.iter().cloned());
        }
        if names_nominee(r) {
            accepting.extend(l.iter().cloned());
        }
    }
    accepting.iter().any(|n| v.authorized.contains(n))
}

/// A crate with no entrypoint outside a non-default feature has no contract
/// in a default build, so one of those features is how it is deployed
/// (lightecho's oracle builds with `--features use_light` or `use_map`).
/// Its feature gates are not "absent from a deployed build": they are
/// cleared, and its writes are reported as usual.
fn keep_required_features(entrypoints: &mut [SorobanEntrypoint]) {
    let by_feature = |ep: &SorobanEntrypoint| {
        ep.off_by_default
            .as_deref()
            .is_some_and(|w| w.contains(FEATURE_GATE))
    };
    let with_default_build: HashSet<Option<PathBuf>> = entrypoints
        .iter()
        .filter(|ep| !by_feature(ep))
        .map(crate_of)
        .collect();
    for ep in entrypoints.iter_mut() {
        if by_feature(ep) && !with_default_build.contains(&crate_of(ep)) {
            ep.off_by_default = None;
        }
    }
}

/// Why a file failed to lex, the way rustc says it: an unmatched or
/// mismatched closing delimiter, or the outermost delimiter left open --
/// plus, when a `{` is closed by a `}` indented differently from the
/// opener's line, that `{` as the likely culprit (a body missing its `}`
/// swallows the next closer). `None` if the delimiters balance, so the
/// failure is something else.
///
/// ponytail: a delimiter scanner, not a lexer. It skips comments, string,
/// raw-string, byte and char literals, and tells `'{'` from a lifetime; a
/// stray quote it misreads can shift what it reports, never what is
/// analysed (the file failed to parse either way).
fn delimiter_hint(src: &str) -> Option<String> {
    let b = src.as_bytes();
    let indent: Vec<usize> = src
        .lines()
        .map(|l| l.len() - l.trim_start().len())
        .collect();
    let indent_of = |line: usize| indent.get(line - 1).copied().unwrap_or(0);
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let (mut i, mut line, mut col) = (0usize, 1usize, 1usize);
    // (delimiter, line, col)
    let mut stack: Vec<(u8, usize, usize)> = Vec::new();
    let mut suspect: Option<((usize, usize), usize)> = None;
    // Advance past `n` bytes, keeping line/col (col counts chars).
    let step = |i: &mut usize, line: &mut usize, col: &mut usize, n: usize| {
        for &c in &b[*i..(*i + n).min(b.len())] {
            if c == b'\n' {
                *line += 1;
                *col = 1;
            } else if c & 0xC0 != 0x80 {
                *col += 1;
            }
        }
        *i += n;
    };
    while i < b.len() {
        let rest = &b[i..];
        let prev_ident = i > 0 && is_ident(b[i - 1]);
        let n = match rest[0] {
            b'/' if rest.get(1) == Some(&b'/') => {
                rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len())
            }
            b'/' if rest.get(1) == Some(&b'*') => {
                let (mut d, mut j) = (0usize, 0usize);
                while j < rest.len() {
                    if rest[j..].starts_with(b"/*") {
                        d += 1;
                        j += 2;
                    } else if rest[j..].starts_with(b"*/") {
                        d -= 1;
                        j += 2;
                        if d == 0 {
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                if d > 0 {
                    return Some(format!("line {line}:{col}: unterminated block comment"));
                }
                j
            }
            b'"' => {
                let mut j = 1;
                while j < rest.len() && rest[j] != b'"' {
                    j += if rest[j] == b'\\' { 2 } else { 1 };
                }
                if j >= rest.len() {
                    return Some(format!("line {line}:{col}: unterminated string literal"));
                }
                j + 1
            }
            b'r' if !prev_ident
                || (i >= 1
                    && matches!(b[i - 1], b'b' | b'c')
                    && (i < 2 || !is_ident(b[i - 2]))) =>
            {
                let hashes = rest[1..].iter().take_while(|&&c| c == b'#').count();
                if rest.get(1 + hashes) == Some(&b'"') {
                    let close: Vec<u8> = std::iter::once(b'"')
                        .chain(std::iter::repeat_n(b'#', hashes))
                        .collect();
                    let body = &rest[2 + hashes..];
                    2 + hashes
                        + body
                            .windows(close.len())
                            .position(|w| w == close.as_slice())
                            .map_or(body.len(), |p| p + close.len())
                } else {
                    1
                }
            }
            b'\'' => {
                // `'\x'`, `'{'`, `'é'` are chars; `'a` alone is a lifetime.
                if rest.get(1) == Some(&b'\\') {
                    rest[2..]
                        .iter()
                        .position(|&c| c == b'\'')
                        .map_or(1, |p| p + 3)
                } else {
                    let w = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                    if rest.get(1 + w) == Some(&b'\'') {
                        2 + w
                    } else {
                        1
                    }
                }
            }
            c @ (b'{' | b'(' | b'[') => {
                stack.push((c, line, col));
                1
            }
            c @ (b'}' | b')' | b']') => {
                let want = match c {
                    b'}' => b'{',
                    b')' => b'(',
                    _ => b'[',
                };
                match stack.pop() {
                    None => {
                        return Some(format!(
                            "line {line}:{col}: unexpected closing delimiter `{}`",
                            c as char
                        ))
                    }
                    Some((o, ol, oc)) if o != want => {
                        return Some(format!(
                            "line {line}:{col}: mismatched closing delimiter `{}` for the `{}` at line {ol}:{oc}",
                            c as char, o as char
                        ))
                    }
                    Some((_, ol, oc)) => {
                        if c == b'}' && indent_of(ol) != indent_of(line) {
                            suspect = Some(((ol, oc), line));
                        }
                    }
                }
                1
            }
            _ => 1,
        };
        step(&mut i, &mut line, &mut col, n.max(1));
    }
    let &(o, ol, oc) = stack.first()?;
    let mut msg = format!(
        "line {ol}:{oc}: unclosed delimiter `{}`, never closed",
        o as char
    );
    if let Some(((sl, sc), cl)) = suspect {
        msg.push_str(&format!(
            "; the `{{` at line {sl}:{sc} might not be properly closed -- it matches the `}}` at line {cl}, which has different indentation"
        ));
    }
    Some(msg)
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
    /// Reachable `.rs` files that failed to parse, each with syn's error.
    pub parse_failures: Vec<ParseFailure>,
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
    let root = Path::new(root_path);
    let units = audit_units(root);
    if units.is_empty() || (units.len() == 1 && units[0] == root) {
        return audit_crate(root_path);
    }
    let mut report = SorobanReport {
        entrypoints: 0,
        parse_failures: Vec::new(),
        findings: Vec::new(),
    };
    for unit in units {
        let one = audit_crate(&unit.to_string_lossy());
        report.entrypoints += one.entrypoints;
        report.parse_failures.extend(one.parse_failures);
        report.findings.extend(one.findings);
    }
    report
}

/// [`audit`] for one crate (or one loose directory of sources).
fn audit_crate(root_path: &str) -> SorobanReport {
    let (entrypoints, helper_index, assoc_index, mut parse_failures) = discover(root_path);
    let mut findings = Vec::new();
    for ep in &entrypoints {
        // A bug in the analysis of one entrypoint must not take the whole
        // audit down, and must not pass silently either: the entrypoint is
        // listed as not analyzed and the run is partial.
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut found = analysis::analyze_entrypoint(ep, &helper_index, &assoc_index);
            found.extend(wrong_auth::analyze_entrypoint(
                ep,
                &helper_index,
                &assoc_index,
            ));
            found
        }));
        match run {
            Ok(found) => findings.extend(found),
            Err(_) => parse_failures.push(ParseFailure {
                file: ep.file_path.clone(),
                error: format!(
                    "internal error while analyzing `{}`; it was not analyzed (please report it)",
                    ep.name
                ),
            }),
        }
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
pub fn count_entrypoints(root_path: &str) -> (usize, Vec<ParseFailure>) {
    let root = Path::new(root_path);
    let mut units = audit_units(root);
    if units.is_empty() {
        units.push(root.to_path_buf());
    }
    let mut total = 0;
    let mut failures = Vec::new();
    for unit in units {
        let (entrypoints, _, _, parse_failures) = discover(&unit.to_string_lossy());
        total += entrypoints.len();
        failures.extend(parse_failures);
    }
    (total, failures)
}
