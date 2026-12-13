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
    /// Identifiers that transitively fed a crypto call's arguments: the
    /// leaf the proof attests to.
    pub attested: HashSet<String>,
    /// Per sink line, the identifiers of the one argument that has to be
    /// bound to the proof: a `.transfer(from, to, amount)`'s recipient, or
    /// a `.set(key, ..)`/`.remove(key)`'s key -- expanded transitively
    /// through `let` bindings. Deliberately *not* every identifier the
    /// statement mentions: a transfer to an attacker-chosen address whose
    /// `amount` happens to come from the leaf would pass that weaker test.
    pub sink_bindings: HashMap<usize, HashSet<String>>,
    /// A crypto call was found whose arguments could not be followed to any
    /// identifier. The binding question is then unanswerable, and a sink it
    /// gates is INCONCLUSIVE rather than either guarded or reported.
    pub unfollowable: bool,
}

impl ProofContext {
    /// Is this sink's recipient bound to the attested leaf? A sink whose
    /// binding argument was never recorded counts as unbound, so an
    /// unrecognized sink shape keeps its finding rather than losing it.
    pub(crate) fn binds(&self, sink_line: usize) -> bool {
        self.sink_bindings
            .get(&sink_line)
            .is_some_and(|refs| !refs.is_disjoint(&self.attested))
    }

    /// Did we find any proof-shaped code at all? Cheap early-out so
    /// ordinary contracts pay nothing for this analysis.
    pub(crate) fn is_empty(&self) -> bool {
        self.crypto_locals.is_empty() && !self.unfollowable
    }
}

/// Collects single-segment path identifiers from any expression. A generic
/// visitor so struct literals, method chains, closures and index
/// expressions are all covered without enumerating them.
#[derive(Default)]
struct IdentCollector {
    names: HashSet<String>,
}

impl<'ast> Visit<'ast> for IdentCollector {
    fn visit_expr_path(&mut self, i: &'ast syn::ExprPath) {
        if let Some(id) = i.path.get_ident() {
            self.names.insert(id.to_string());
        } else if let Some(last) = i.path.segments.last() {
            // `DataKey::Claimed(index)` -- keep the last segment too, so an
            // enum variant name does not hide the idents in its arguments.
            self.names.insert(last.ident.to_string());
        }
        syn::visit::visit_expr_path(self, i);
    }
}

/// The bound name of a `let` pattern. A type-annotated binding
/// (`let root_hash: BytesN<32> = ..`) is `Pat::Type` wrapping the
/// `Pat::Ident`, not a bare `Pat::Ident` -- missing that unwrap meant
/// every annotated local was invisible here, which is exactly how the
/// storage-read side of a proof comparison went unseen.
fn pat_ident_name(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
        syn::Pat::Type(pt) => pat_ident_name(&pt.pat),
        _ => None,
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

/// Every `env.crypto().f(args)` call's arguments, so the attested leaf can
/// be traced back from them.
#[derive(Default)]
struct CryptoArgCollector<'ast> {
    args: Vec<&'ast syn::Expr>,
}

impl<'ast> Visit<'ast> for CryptoArgCollector<'ast> {
    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        // Deliberately does *not* flag a zero-arg call as unfollowable.
        // `.to_bytes()`, `.to_array()` and `.clone()` chained onto a hash
        // all have a receiver mentioning `.crypto()` and take no
        // arguments; treating each as unfollowable downgraded every proof
        // gate in the function to INCONCLUSIVE because one incidental
        // accessor appeared. Unfollowability is decided once, below, from
        // whether *any* crypto call yielded arguments at all.
        if mentions_crypto(&i.receiver) {
            for a in &i.args {
                self.args.push(a);
            }
        }
        syn::visit::visit_expr_method_call(self, i);
    }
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

    // top-level `let NAME = <expr>;`
    let mut let_inits: HashMap<String, &syn::Expr> = HashMap::new();
    for stmt in stmts {
        if let syn::Stmt::Local(local) = stmt {
            if let (Some(name), Some(init)) = (pat_ident_name(&local.pat), &local.init) {
                let_inits.insert(name, &init.expr);
            }
        }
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

    // the attested leaf: idents feeding any crypto call, expanded back
    // through `let` bindings (this is what reaches `receiver` through the
    // struct literal bound to `node`).
    let mut collector = CryptoArgCollector::default();
    for stmt in stmts {
        collector.visit_stmt(stmt);
    }
    let mut ambient = AmbientCollector::default();
    for stmt in stmts {
        ambient.visit_stmt(stmt);
    }
    let mut frontier: Vec<String> = Vec::new();
    for arg in &collector.args {
        for n in idents_of(arg) {
            frontier.push(n);
        }
    }
    if collector.args.is_empty() && mentions_any_crypto(stmts) {
        // a crypto call we saw but could not take arguments from
        ctx.unfollowable = true;
    }
    while let Some(n) = frontier.pop() {
        if !ctx.attested.insert(n.clone()) {
            continue;
        }
        if let Some(init) = let_inits.get(&n) {
            for m in idents_of(init) {
                frontier.push(m);
            }
        }
    }

    // the one argument each sink has to have bound to the proof
    let mut sinks = SinkBindingCollector::default();
    for stmt in stmts {
        sinks.visit_stmt(stmt);
    }
    for (line, names) in sinks.bindings {
        let mut seen: HashSet<String> = HashSet::new();
        let mut work: Vec<String> = names.into_iter().collect();
        while let Some(n) = work.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            if let Some(init) = let_inits.get(&n) {
                for m in idents_of(init) {
                    work.push(m);
                }
            }
        }
        ctx.sink_bindings.entry(line).or_default().extend(seen);
    }

    // Ambient handles carry no data: drop them from both sides so a
    // recipient merely derived from `env` cannot pass as bound.
    for name in &ambient.names {
        ctx.attested.remove(name);
        for refs in ctx.sink_bindings.values_mut() {
            refs.remove(name);
        }
    }

    ctx
}

fn mentions_any_crypto(stmts: &[syn::Stmt]) -> bool {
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
    for s in stmts {
        v.visit_stmt(s);
    }
    v.0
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
        } else if i.method == "set" || i.method == "remove" {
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
    !names.is_disjoint(crypto_locals) && !names.is_disjoint(storage_read_locals)
}
