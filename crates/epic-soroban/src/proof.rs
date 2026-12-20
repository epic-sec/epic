//! Proof-based authorization (EPIC-SOROBAN-001, Deliverable 1 item (c)).
//!
//! `require_auth` is not the only way a Soroban contract authorizes a
//! write. A Merkle-proof airdrop has no caller to authenticate: anyone may
//! submit a proof, and the authorization *is* the proof — funds only ever
//! move to the address the proof attests to. v0 recognized exactly one
//! mechanism and so reported that correct, common pattern as a bypass
//! (leak #12).
//!
//! A proof check counts as a guard only when it does **both**:
//!
//! 1. **gates** the sink — the comparison's failing branch aborts, so
//!    execution past it implies the proof matched; and
//! 2. **binds** the sink — the sink names a value that fed the attested
//!    leaf.
//!
//! Both are required. A bare `if stored == computed { .. }` that gates but
//! binds nothing would launder an arbitrary transfer, so gating alone is
//! never enough.
//!
//! Everything here reads the raw `syn` tree rather than the converted IR,
//! for the same reason `HelperCallVisitor` does: the leaf is built with a
//! struct literal (`Receiver { address: receiver.clone(), .. }`) and
//! `ExpressionKind` has no representation for one, so the
//! `receiver -> node -> hash` binding is simply not present in the IR.

use crate::pat_ident_name;
use std::collections::{HashMap, HashSet};
use syn::spanned::Spanned;
use syn::visit::Visit;

/// What the raw-syn pass learned about proof-shaped code in one function.
#[derive(Default)]
pub(crate) struct ProofContext {
    /// Locals bound, transitively, from an `env.crypto()` call.
    pub crypto_locals: HashSet<String>,
    /// Locals bound from a `.storage()`-chain read.
    pub storage_read_locals: HashSet<String>,
    /// Identifiers that transitively fed a crypto local *compared in a
    /// proof-gating condition*: the leaf the proof attests to. A value
    /// hashed for any other purpose (an event id, say) attests nothing.
    pub attested: HashSet<String>,
    /// Per sink line, the identifiers of the one argument that has to be
    /// bound to the proof: a `.transfer(from, to, amount)`'s recipient, or
    /// a `.set(key, ..)`/`.remove(key)`'s key -- expanded transitively
    /// through `let` bindings. Deliberately *not* every identifier the
    /// statement mentions: a transfer to an attacker-chosen address whose
    /// `amount` happens to come from the leaf would pass that weaker test.
    pub sink_bindings: HashMap<usize, HashSet<String>>,
    /// Names a top-level `let` shadows (a parameter, or an earlier `let`).
    /// Bindings are tracked by name, so the attested value and its shadow
    /// cannot be told apart: a binding that only goes through one of these
    /// is unanswerable, and the sink is INCONCLUSIVE rather than either
    /// guarded or reported.
    pub shadowed: HashSet<String>,
    /// `attested` was expanded through a shadowed name's `let`, so it may
    /// hold names that never fed the leaf.
    attested_poisoned: bool,
    /// Per sink line: its binding was expanded through a shadowed `let`.
    sink_poisoned: HashSet<usize>,
    /// The body calls a Merkle-proof verifier (`verifier_call`).
    pub has_verifier: bool,
}

/// Whether a proof gate authorizes one sink.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Binding {
    /// The sink names a value that fed the attested leaf.
    Bound,
    /// It names nothing the proof attests.
    Unbound,
    /// Can't tell: nothing attested could be followed, or the only link
    /// goes through a shadowed name.
    Unknown,
}

impl ProofContext {
    /// Is this sink's recipient bound to the attested leaf? A sink whose
    /// binding argument was never recorded counts as unbound, so an
    /// unrecognized sink shape keeps its finding rather than losing it.
    pub(crate) fn binding(&self, sink_line: usize) -> Binding {
        if self.attested.is_empty() {
            return Binding::Unknown;
        }
        let Some(refs) = self.sink_bindings.get(&sink_line) else {
            return Binding::Unbound;
        };
        let common: HashSet<&String> = refs.intersection(&self.attested).collect();
        let poisoned = self.attested_poisoned || self.sink_poisoned.contains(&sink_line);
        if !poisoned && common.iter().any(|n| !self.shadowed.contains(*n)) {
            Binding::Bound
        } else if poisoned || !common.is_empty() {
            Binding::Unknown
        } else {
            Binding::Unbound
        }
    }

    /// Did we find any proof-shaped code at all? With no crypto local and
    /// no verifier call, no condition can be a proof gate.
    pub(crate) fn is_empty(&self) -> bool {
        self.crypto_locals.is_empty() && !self.has_verifier
    }
}

/// Collects single-segment path identifiers from any expression. A generic
/// visitor so struct literals, method chains, closures and index
/// expressions are all covered without enumerating them.
///
/// Only names that can carry caller data count. A multi-segment path
/// (`DataKey::Receipt`) is a constant, variant or function, and a call's
/// callee (`pick(..)`, `DataKey::Claimed(..)`) is a name, not a value:
/// recording either let a leaf and a sink that merely share one look bound.
#[derive(Default)]
struct IdentCollector {
    names: HashSet<String>,
}

impl<'ast> Visit<'ast> for IdentCollector {
    fn visit_expr_path(&mut self, i: &'ast syn::ExprPath) {
        if let Some(id) = i.path.get_ident() {
            self.names.insert(id.to_string());
        }
    }

    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        for a in &i.args {
            self.visit_expr(a);
        }
    }
}

fn idents_of(expr: &syn::Expr) -> HashSet<String> {
    let mut c = IdentCollector::default();
    c.visit_expr(expr);
    c.names
}

/// Does this expression chain contain a `.crypto()` call?
fn mentions_crypto(expr: &syn::Expr) -> bool {
    struct V(bool);
    impl<'ast> Visit<'ast> for V {
        fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
            if i.method == "crypto" {
                self.0 = true;
            }
            syn::visit::visit_expr_method_call(self, i);
        }
    }
    let mut v = V(false);
    v.visit_expr(expr);
    v.0
}

/// Does this expression read storage (`.storage()` .. `.get()`)?
fn is_storage_read(expr: &syn::Expr) -> bool {
    struct V {
        storage: bool,
        get: bool,
    }
    impl<'ast> Visit<'ast> for V {
        fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
            if i.method == "storage" {
                self.storage = true;
            }
            if i.method == "get" {
                self.get = true;
            }
            syn::visit::visit_expr_method_call(self, i);
        }
    }
    let mut v = V {
        storage: false,
        get: false,
    };
    v.visit_expr(expr);
    v.storage && v.get
}

/// The base identifier a method chain hangs off: `env` in
/// `env.storage().instance().get(..)`.
fn chain_root_ident(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(p) => p.path.get_ident().map(|i| i.to_string()),
        syn::Expr::MethodCall(m) => chain_root_ident(&m.receiver),
        syn::Expr::Field(f) => chain_root_ident(&f.base),
        syn::Expr::Reference(r) => chain_root_ident(&r.expr),
        syn::Expr::Unary(u) => chain_root_ident(&u.expr),
        syn::Expr::Try(t) => chain_root_ident(&t.expr),
        syn::Expr::Call(c) => chain_root_ident(&c.func),
        _ => None,
    }
}

/// Ambient handles: the identifiers that `.crypto()` and `.storage()` hang
/// off, i.e. the contract `Env`. These carry no data and must never count
/// as a binding.
///
/// Without this, `env` lands in both `attested` (from a crypto argument
/// like `&leaf.to_xdr(&env)`) and in a sink's binding expansion (any
/// recipient bound from an expression mentioning `env`), so
/// `binds()` returned true for a transfer to an attacker-chosen address --
/// `let dest = pick(&env, &caller)` was reported clean. That defeats the
/// binding requirement entirely.
#[derive(Default)]
struct AmbientCollector {
    names: HashSet<String>,
}

impl<'ast> Visit<'ast> for AmbientCollector {
    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        if i.method == "crypto" || i.method == "storage" {
            if let Some(root) = chain_root_ident(&i.receiver) {
                self.names.insert(root);
            }
        }
        syn::visit::visit_expr_method_call(self, i);
    }
}

/// Walks a function body's top-level statements, collecting what
/// `ProofContext` documents. Only top-level `let`s are tracked for
/// transitive expansion -- a binding introduced inside a branch or loop is
/// not followed, which keeps this conservative rather than guessing.
pub(crate) fn analyze(stmts: &[syn::Stmt]) -> ProofContext {
    let mut ctx = ProofContext::default();

    // top-level `let NAME = <expr>;`, noting any that shadows a name
    // already bound or used (a parameter, or an earlier `let`)
    let mut let_inits: HashMap<String, &syn::Expr> = HashMap::new();
    let mut in_play: HashSet<String> = HashSet::new();
    for stmt in stmts {
        let mut used = IdentCollector::default();
        used.visit_stmt(stmt);
        if let syn::Stmt::Local(local) = stmt {
            if let (Some(name), Some(init)) = (pat_ident_name(&local.pat), &local.init) {
                if in_play.contains(&name) || used.names.contains(&name) {
                    ctx.shadowed.insert(name.clone());
                }
                in_play.insert(name.clone());
                let_inits.insert(name, &init.expr);
            }
        }
        in_play.extend(used.names);
    }

    // crypto-derived and storage-read locals, to a fixpoint so
    // `let a = crypto(..); let b = f(a);` marks both.
    for (name, init) in &let_inits {
        if mentions_crypto(init) {
            ctx.crypto_locals.insert(name.clone());
        }
        if is_storage_read(init) {
            ctx.storage_read_locals.insert(name.clone());
        }
    }
    loop {
        let before = ctx.crypto_locals.len();
        for (name, init) in &let_inits {
            if ctx.crypto_locals.contains(name) {
                continue;
            }
            if !idents_of(init).is_disjoint(&ctx.crypto_locals) {
                ctx.crypto_locals.insert(name.clone());
            }
        }
        if ctx.crypto_locals.len() == before {
            break;
        }
    }

    // the attested leaf: what fed the crypto locals a proof-gating
    // condition compares, expanded back through `let` bindings (this is
    // what reaches `receiver` through the struct literal bound to `node`).
    // The crypto locals themselves are outputs, not attested data.
    let mut conds = IfCondCollector::default();
    for stmt in stmts {
        conds.visit_stmt(stmt);
    }
    let seeds = conds
        .conds
        .iter()
        .filter(|c| cond_is_proof(c, &ctx.crypto_locals, &ctx.storage_read_locals))
        .flat_map(|c| idents_of(c))
        .filter(|n| ctx.crypto_locals.contains(n));
    // A Merkle verifier's arguments are its leaf, root and path: what it
    // attests to (`verify_and_set_claimed(e, leaf, proof)`,
    // `if !merkle_verify(env, &root, &leaf, ..)`).
    let mut verifiers = VerifierCollector::default();
    for stmt in stmts {
        verifiers.visit_stmt(stmt);
    }
    ctx.has_verifier = !verifiers.args.is_empty();
    let seeds: Vec<String> = seeds.chain(verifiers.args).collect();
    let (attested, poisoned) = expand_through_lets(seeds, &let_inits, &ctx.shadowed);
    ctx.attested = attested;
    ctx.attested_poisoned = poisoned;
    for n in &ctx.crypto_locals {
        ctx.attested.remove(n);
    }

    // the one argument each sink has to have bound to the proof
    let mut sinks = SinkBindingCollector::default();
    for stmt in stmts {
        sinks.visit_stmt(stmt);
    }
    for (line, names) in sinks.bindings {
        let (names, poisoned) = expand_through_lets(names, &let_inits, &ctx.shadowed);
        if poisoned {
            ctx.sink_poisoned.insert(line);
        }
        ctx.sink_bindings.entry(line).or_default().extend(names);
    }

    // Ambient handles carry no data: drop them from both sides so a
    // recipient merely derived from `env` cannot pass as bound.
    let mut ambient = AmbientCollector::default();
    for stmt in stmts {
        ambient.visit_stmt(stmt);
    }
    for name in &ambient.names {
        ctx.attested.remove(name);
        for refs in ctx.sink_bindings.values_mut() {
            refs.remove(name);
        }
    }

    ctx
}

/// `seeds` plus every identifier that transitively fed them through a
/// top-level `let`, and whether that went through a shadowed name's `let`
/// that contributed anything: `let_inits` keeps only the last binding of a
/// name, so what such a step adds may belong to the other binding.
fn expand_through_lets(
    seeds: impl IntoIterator<Item = String>,
    let_inits: &HashMap<String, &syn::Expr>,
    shadowed: &HashSet<String>,
) -> (HashSet<String>, bool) {
    let mut seen = HashSet::new();
    let mut poisoned = false;
    let mut work: Vec<String> = seeds.into_iter().collect();
    while let Some(n) = work.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        if let Some(init) = let_inits.get(&n) {
            let fed = idents_of(init);
            poisoned |= shadowed.contains(&n) && !fed.is_empty();
            work.extend(fed);
        }
    }
    (seen, poisoned)
}

/// OZ's Merkle distributor check, which traps on an invalid proof: getting
/// past the call proves the leaf is in the committed tree.
pub(crate) const TRAPPING_VERIFIER: &str = "verify_and_set_claimed";

/// Is this a call to a Merkle-proof verifier? `merkle_verify(..)`,
/// `verify_merkle_proof(..)`, `MerkleTree::verify(..)`, and OZ's
/// `Distributor::verify_and_set_claimed(..)`.
///
/// ponytail: a name match. A verifier under another name is missed (its
/// write keeps its finding); a non-verifier named like one still has to
/// gate *and* bind the write, so it cannot launder an unrelated one.
pub(crate) fn is_verifier_path(path: &syn::Path) -> bool {
    let Some(name) = path.segments.last().map(|s| s.ident.to_string()) else {
        return false;
    };
    let full = path
        .segments
        .iter()
        .map(|s| s.ident.to_string().to_lowercase())
        .collect::<Vec<_>>()
        .join("::");
    name == TRAPPING_VERIFIER
        || (name.contains("verify") && (full.contains("merkle") || full.contains("proof")))
}

fn verifier_call(expr: &syn::Expr) -> Option<&syn::ExprCall> {
    match expr {
        syn::Expr::Call(c) => match &*c.func {
            syn::Expr::Path(p) if is_verifier_path(&p.path) => Some(c),
            _ => None,
        },
        _ => None,
    }
}

/// Does this expression contain a verifier call?
fn contains_verifier_call(expr: &syn::Expr) -> bool {
    let mut v = VerifierCollector::default();
    v.visit_expr(expr);
    v.found
}

/// Every verifier call in a body, at any depth, and the identifiers of
/// its arguments.
#[derive(Default)]
struct VerifierCollector {
    args: Vec<String>,
    found: bool,
}

impl<'ast> Visit<'ast> for VerifierCollector {
    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        if verifier_call(&syn::Expr::Call(i.clone())).is_some() {
            self.found = true;
            for a in &i.args {
                self.args.extend(idents_of(a));
            }
        }
        syn::visit::visit_expr_call(self, i);
    }
}

/// Every `if` condition in the body, at any depth.
#[derive(Default)]
struct IfCondCollector<'ast> {
    conds: Vec<&'ast syn::Expr>,
}

impl<'ast> Visit<'ast> for IfCondCollector<'ast> {
    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        self.conds.push(&i.cond);
        syn::visit::visit_expr_if(self, i);
    }
}

/// For each sink call, the identifiers of the argument that must be bound
/// to the attested leaf, keyed by the call's start line (which is the
/// statement's line for the ordinary case where the call starts it).
///
/// `.transfer(from, to, amount)` binds on `to`; `.set(key, ..)` and
/// `.remove(key)` bind on `key`. Any other sink shape records nothing and
/// is therefore treated as unbound.
#[derive(Default)]
struct SinkBindingCollector {
    bindings: HashMap<usize, HashSet<String>>,
}

impl<'ast> Visit<'ast> for SinkBindingCollector {
    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        let binding_arg = if i.method == "transfer" {
            i.args.iter().nth(1)
        } else if i.method == "set" {
            // A key with no caller data is a fixed slot (`DataKey::Total`):
            // which slot is not up to the caller, so what is written there
            // is what has to be bound.
            i.args
                .first()
                .filter(|k| !idents_of(k).is_empty())
                .or_else(|| i.args.iter().nth(1))
        } else if i.method == "remove" {
            i.args.first()
        } else {
            None
        };
        if let Some(arg) = binding_arg {
            let line = i.span().start().line;
            self.bindings
                .entry(line)
                .or_default()
                .extend(idents_of(arg));
        }
        syn::visit::visit_expr_method_call(self, i);
    }
}

/// Is this `if` condition a proof comparison -- a crypto-derived value
/// checked against a value read from storage? Both sides are required:
/// comparing a hash against a caller-supplied argument proves nothing.
pub(crate) fn cond_is_proof(
    cond: &syn::Expr,
    crypto_locals: &HashSet<String>,
    storage_read_locals: &HashSet<String>,
) -> bool {
    let names = idents_of(cond);
    (!names.is_disjoint(crypto_locals) && !names.is_disjoint(storage_read_locals))
        || contains_verifier_call(cond)
}

/// Does a true `cond` mean the proof *matched* (`Some(true)`: `a == b`,
/// `a.eq(b)`) or *mismatched* (`Some(false)`: `a != b`, `!a.eq(b)`)?
/// `None` for any other shape. A gate is only a gate when its mismatch
/// branch aborts: `if h == used { panic!() }` aborts on a match, so getting
/// past it proves the opposite of what a proof gate needs.
pub(crate) fn cond_means_match(cond: &syn::Expr) -> Option<bool> {
    match cond {
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            cond_means_match(&u.expr).map(|m| !m)
        }
        syn::Expr::Paren(p) => cond_means_match(&p.expr),
        syn::Expr::Binary(b) => match b.op {
            syn::BinOp::Eq(_) => Some(true),
            syn::BinOp::Ne(_) => Some(false),
            _ => None,
        },
        syn::Expr::MethodCall(m) if m.method == "eq" => Some(true),
        // `verify(..)` returning true means the proof matched.
        syn::Expr::Call(_) if verifier_call(cond).is_some() => Some(true),
        syn::Expr::MethodCall(m) if m.method == "ne" => Some(false),
        _ => None,
    }
}
