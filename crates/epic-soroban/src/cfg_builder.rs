//! A small, Soroban-only CFG builder. Reuses `epic_core::cfg`'s data types
//! (`ControlFlowGraph`/`CFGNode`/`CFGEdge`) and `cfg::builder`'s syn->IR
//! statement/expression converters, but is its own construction logic --
//! **not** `CFGBuilder`, and `CFGBuilder` is not modified by anything here.
//!
//! Two real gaps in reusing the shared `CFGBuilder` as-is, found while
//! building this (see `docs/soroban-core-leaks.md`):
//! - `CFGBuilder` treats `match` as an opaque boundary (records a warning,
//!   never descends into arms) -- fine for Anchor, where `match` is
//!   comparatively rare, but Soroban dispatches via `match` constantly
//!   (error handling, action enums). This builder descends into every arm.
//! - `CFGBuilder::is_terminating_stmt` recognizes `panic!`/`unreachable!`
//!   but not Soroban's own `panic_with_error!` macro. This builder treats
//!   all three as aborts.
//!
//! Loops are still treated as an opaque boundary (not entered) -- same
//! choice `CFGBuilder` makes, kept for v0 scope; logged as a limitation,
//! not silently different from the documented behavior elsewhere.

use epic_core::ast::StatementNode;
use epic_core::cfg::builder::{convert_expr, convert_stmt};
use epic_core::cfg::{CFGEdge, CFGNode, ControlFlowGraph};
use std::collections::HashSet;
use syn::spanned::Spanned;
use syn::visit::Visit;

#[derive(Clone)]
pub(crate) struct HelperCallSite {
    pub node: usize,
    /// The callee's last path segment.
    pub name: String,
    pub line: usize,
    /// The call may not run even when its node does: it sits right of
    /// `&&`/`||`, inside a closure, an `if`/`match` arm or a loop body.
    /// Its sinks are still exposed, but it can never confirm auth.
    pub conditional: bool,
    /// How the callee was named, which decides the index it resolves in.
    pub path: CallPath,
    /// For `Type::f(..)`, `Type` (the segment before `f`).
    pub qualifier: Option<String>,
    /// Per argument, the local it is just another name for (`&x`,
    /// `x.clone()`), if any.
    pub args: Vec<Option<String>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CallPath {
    /// `f(..)` / `module::f(..)`: a free fn.
    Free,
    /// `Self::f(..)`: an associated fn of this contract.
    SelfAssoc,
    /// `Type::f(..)`: an associated fn of some type, often external.
    TypeAssoc,
}

pub(crate) struct SorobanCfgBuilder {
    pub graph: ControlFlowGraph,
    /// Exit nodes that terminated via `panic!`/`unreachable!`/
    /// `panic_with_error!` -- the invocation never completes, so these are
    /// never "normal returns" for the auth-bypass check.
    pub abort_nodes: HashSet<usize>,
    /// `(node, callee_name, line)` for every plain function call found
    /// (anywhere: leaf statements, if-conditions, match scrutinees) whose
    /// callee matches a name in the one-hop helper index. `ExpressionKind`
    /// has no representation for a plain `syn::Expr::Call` at all (only
    /// method calls) -- confirmed earlier this session investigating why
    /// orca-whirlpools' free-function delegation was invisible to the
    /// shared IR -- so this can only be found by scanning raw syn, not by
    /// walking the converted `CFGNode.statements`.
    pub helper_call_sites: Vec<HelperCallSite>,
    /// Every function-shaped call (callee's last segment is snake_case, so
    /// not a tuple-struct or variant constructor), helper or not, with its
    /// arguments. EPIC-SOROBAN-002 needs to know where an address is
    /// handed to code that might authorize or store it.
    pub calls: Vec<HelperCallSite>,
    helper_names: HashSet<String>,
    /// CFG nodes holding an `if` whose condition is a cryptographic proof
    /// comparison and at least one of whose branches aborts -- so passing
    /// the node implies the proof matched. Fed into the same
    /// avoid-set dominance check `require_auth` uses (item (c)).
    pub proof_gate_sites: Vec<usize>,
    /// `(crypto-derived locals, storage-read locals)`, when proof-shaped
    /// code was found in this body. `None` means ordinary code, and the
    /// gate check is skipped entirely.
    proof_locals: Option<(HashSet<String>, HashSet<String>)>,
    next_id: usize,
}

impl SorobanCfgBuilder {
    pub fn new(helper_names: HashSet<String>) -> Self {
        let mut graph = ControlFlowGraph::default();
        graph.nodes.insert(
            0,
            CFGNode {
                id: 0,
                statements: Vec::new(),
                ir_instructions: Vec::new(),
            },
        );
        graph.entry_node = 0;
        Self {
            graph,
            abort_nodes: HashSet::new(),
            helper_call_sites: Vec::new(),
            calls: Vec::new(),
            helper_names,
            proof_gate_sites: Vec::new(),
            proof_locals: None,
            next_id: 1,
        }
    }

    pub fn set_proof_locals(&mut self, crypto: HashSet<String>, storage_read: HashSet<String>) {
        self.proof_locals = Some((crypto, storage_read));
    }

    fn scan_helper_calls(&mut self, node: usize, expr: &syn::Expr) {
        let mut visitor = HelperCallVisitor {
            node,
            helper_names: &self.helper_names,
            helper_sites: &mut self.helper_call_sites,
            calls: &mut self.calls,
            conditional: 0,
        };
        visitor.visit_expr(expr);
    }

    /// Helper calls also appear in statement positions `scan_helper_calls`
    /// was never reached from: a `let` initializer (`syn::Stmt::Local`) and
    /// a `return`/tail expression. Review finding #1 -- an auth helper bound
    /// with `let` was invisible, so the handler read as unauthenticated and
    /// produced a false positive, while a sink *inside* a `let`-bound helper
    /// was missed entirely. A call in a branch of the initializer
    /// (`let x = if .. { f() } else { .. }`) is marked conditional by the
    /// visitor, so it never confirms auth for the whole node.
    fn scan_stmt_helper_calls(&mut self, node: usize, stmt: &syn::Stmt) {
        match stmt {
            syn::Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.scan_helper_calls(node, &init.expr);
                }
            }
            syn::Stmt::Expr(e, _) => self.scan_helper_calls(node, e),
            _ => {}
        }
    }

    fn new_node(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        self.graph.nodes.insert(
            id,
            CFGNode {
                id,
                statements: Vec::new(),
                ir_instructions: Vec::new(),
            },
        );
        id
    }

    fn add_edge(&mut self, from: usize, to: usize) {
        self.graph.edges.push(CFGEdge {
            from,
            to,
            condition: None,
            ir_condition: None,
            is_early_return: false,
            line: None,
        });
    }

    fn push_stmt(&mut self, node: usize, converted: StatementNode) {
        self.graph
            .nodes
            .get_mut(&node)
            .unwrap()
            .statements
            .push(converted);
    }

    fn mark_exit(&mut self, node: usize, is_abort: bool) {
        if !self.graph.exit_nodes.contains(&node) {
            self.graph.exit_nodes.push(node);
        }
        if is_abort {
            self.abort_nodes.insert(node);
        }
    }

    /// Compiles `stmts` starting at `current`, returning the node execution
    /// ends at if it falls off the end of the block normally (the caller
    /// decides whether that's reachable further, same convention
    /// `CFGBuilder` uses).
    pub fn compile(&mut self, stmts: &[syn::Stmt], mut current: usize) -> usize {
        for stmt in stmts {
            if let Some(is_abort) = terminal_kind(stmt) {
                self.scan_stmt_helper_calls(current, stmt);
                // `return a.require_auth();` / `return f(..);`: the returned
                // expression runs first. The IR has no `return`, so record it
                // as its own statement or the auth and sinks in it are lost.
                if let syn::Stmt::Expr(syn::Expr::Return(r), _) = stmt {
                    if let Some(value) = r.expr.as_deref().filter(|e| !is_err_call(e)) {
                        let value = syn::Stmt::Expr(value.clone(), Some(Default::default()));
                        self.push_stmt(current, convert_stmt(&value));
                    }
                }
                let converted = convert_stmt(stmt);
                self.push_stmt(current, converted);
                self.mark_exit(current, is_abort);
                return current;
            }

            match stmt {
                syn::Stmt::Expr(syn::Expr::If(expr_if), _) => {
                    current = self.compile_if(expr_if, current);
                }
                syn::Stmt::Expr(syn::Expr::Match(expr_match), _) => {
                    current = self.compile_match(expr_match, current);
                }
                syn::Stmt::Expr(syn::Expr::ForLoop(f), _) => {
                    current = self.compile_loop(Some(&f.expr), &f.body.stmts, current, false);
                }
                syn::Stmt::Expr(syn::Expr::While(w), _) => {
                    current = self.compile_loop(Some(&w.cond), &w.body.stmts, current, false);
                }
                syn::Stmt::Expr(syn::Expr::Loop(l), _) => {
                    current = self.compile_loop(None, &l.body.stmts, current, true);
                }
                _ => {
                    self.scan_stmt_helper_calls(current, stmt);
                    let converted = convert_stmt(stmt);
                    self.push_stmt(current, converted);
                }
            }
        }
        current
    }

    fn compile_if(&mut self, expr_if: &syn::ExprIf, current: usize) -> usize {
        let then_id = self.new_node();
        let else_id = self.new_node();
        let merge_id = self.new_node();

        self.scan_helper_calls(current, &expr_if.cond);
        // `if true` / `if false`: the dead branch is still compiled (so what
        // it contains stays visible) but gets no edge, so nothing in it can
        // count as having run.
        let literal = match &*expr_if.cond {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Bool(b),
                ..
            }) => Some(b.value),
            _ => None,
        };
        if literal != Some(false) {
            let cond = convert_expr(&expr_if.cond);
            self.graph.edges.push(CFGEdge {
                from: current,
                to: then_id,
                condition: Some(cond),
                ir_condition: None,
                is_early_return: false,
                line: None,
            });
        }
        if literal != Some(true) {
            self.add_edge(current, else_id);
        }

        let then_end = self.compile(&expr_if.then_branch.stmts, then_id);
        let else_end = match &expr_if.else_branch {
            None => else_id,
            Some((_, else_expr)) => match &**else_expr {
                syn::Expr::Block(b) => self.compile(&b.block.stmts, else_id),
                // else-if chain: recurse as a single-statement block.
                other => {
                    let wrapped = vec![syn::Stmt::Expr(other.clone(), None)];
                    self.compile(&wrapped, else_id)
                }
            },
        };

        let mut any_branch_continues = false;
        if !self.graph.exit_nodes.contains(&then_end) {
            self.add_edge(then_end, merge_id);
            any_branch_continues = true;
        }
        if !self.graph.exit_nodes.contains(&else_end) {
            self.add_edge(else_end, merge_id);
            any_branch_continues = true;
        }
        // A proof comparison whose *mismatch* branch aborts gates everything
        // after it: execution only continues when the proof matched.
        if let Some((crypto, storage_read)) = &self.proof_locals {
            let mismatch_aborts = match crate::proof::cond_means_match(&expr_if.cond) {
                Some(true) => self.abort_nodes.contains(&else_end),
                Some(false) => self.abort_nodes.contains(&then_end),
                None => false,
            };
            if mismatch_aborts && crate::proof::cond_is_proof(&expr_if.cond, crypto, storage_read) {
                self.proof_gate_sites.push(current);
            }
        }

        if !any_branch_continues {
            // Both branches already exited, so nothing links to merge_id.
            // Left unmarked it is a predecessor-less node that
            // `analyze_helper` then adopts as a *normal* exit, where no
            // auth node can dominate it -- which misclassified an
            // always-authenticating helper as `NotAGuard`. Same handling
            // `compile_match` already applies when every arm aborts.
            self.mark_exit(merge_id, true);
        }
        merge_id
    }

    /// A loop as one pass of its body. `for`/`while` may run it zero times,
    /// so the loop's exit is reachable around the body; `loop` runs it at
    /// least once. The header (`for`'s iterator, `while`'s condition) runs
    /// first, at `current`.
    ///
    /// ponytail: one pass, no back edge, and `break`/`continue` are not
    /// split out: the body's end always reaches the exit. Enough to see the
    /// sinks and auth a body holds and whether they always run; a fact that
    /// needs a second iteration (an auth on pass 2 covering a write on pass
    /// 1) is not modeled.
    fn compile_loop(
        &mut self,
        header: Option<&syn::Expr>,
        body: &[syn::Stmt],
        current: usize,
        runs_once: bool,
    ) -> usize {
        if let Some(h) = header {
            self.scan_helper_calls(current, h);
            let h = syn::Stmt::Expr(h.clone(), Some(Default::default()));
            self.push_stmt(current, convert_stmt(&h));
        }
        let body_id = self.new_node();
        let exit_id = self.new_node();
        self.add_edge(current, body_id);
        if !runs_once {
            self.add_edge(current, exit_id);
        }
        let body_end = self.compile(body, body_id);
        if !self.graph.exit_nodes.contains(&body_end) {
            self.add_edge(body_end, exit_id);
        } else if runs_once {
            // The body always leaves the function: nothing follows the loop.
            self.mark_exit(exit_id, true);
        }
        exit_id
    }

    fn compile_match(&mut self, expr_match: &syn::ExprMatch, current: usize) -> usize {
        self.scan_helper_calls(current, &expr_match.expr);
        let merge_id = self.new_node();
        let mut any_arm_continues = false;

        for arm in &expr_match.arms {
            let arm_id = self.new_node();
            self.add_edge(current, arm_id);
            let body_stmts: Vec<syn::Stmt> = match &*arm.body {
                syn::Expr::Block(b) => b.block.stmts.clone(),
                other => vec![syn::Stmt::Expr(other.clone(), None)],
            };
            let arm_end = self.compile(&body_stmts, arm_id);
            if !self.graph.exit_nodes.contains(&arm_end) {
                self.add_edge(arm_end, merge_id);
                any_arm_continues = true;
            }
        }

        if any_arm_continues {
            merge_id
        } else {
            // every arm aborted or returned -- nothing falls through.
            // merge_id stays an isolated, unreachable node; mark it an exit
            // so callers don't accidentally treat it as live.
            self.mark_exit(merge_id, true);
            merge_id
        }
    }
}

/// Is this call path one that could name a free function in this crate?
///
/// `HelperIndex` only ever contains `syn::ItemFn` -- free functions. An
/// inherent associated fn is an `ImplItemFn` and is never indexed, so
/// matching on the last segment alone let `Self::check(..)` or
/// `Counter::check(..)` bind to an unrelated free `fn check` that happens
/// to call `require_auth`, reporting a genuinely unguarded write as clean.
/// That is a false negative on the exact pattern this rule exists to
/// catch, so the leading segment must look like a module, not a type:
/// `check(..)` and `utils::check(..)` are accepted, `Self::check(..)` and
/// `Counter::check(..)` are not.
///
/// Rejecting is the safe direction: an unmatched call contributes no
/// confirmed auth, so the sink keeps its finding.
fn is_free_fn_path(path: &syn::Path) -> bool {
    let Some(first) = path.segments.first() else {
        return false;
    };
    if path.segments.len() == 1 {
        return true;
    }
    let head = first.ident.to_string();
    // `Self::f` / `Type::f` name an associated fn; module paths are
    // snake_case by convention, types are CamelCase.
    head != "Self" && !head.starts_with(|c: char| c.is_uppercase())
}

/// `Some(is_abort)` when this statement unconditionally stops execution in
/// this block -- `Some(true)` for panic!/unreachable!/panic_with_error!,
/// `Some(false)` for an explicit `return`. `None` for anything else
/// (including a fallible `?` call -- not modeled as early-return here, see
/// docs/soroban-core-leaks.md).
fn terminal_kind(stmt: &syn::Stmt) -> Option<bool> {
    let (expr, semi) = match stmt {
        syn::Stmt::Macro(m) => {
            return if is_abort_macro(&m.mac) {
                Some(true)
            } else {
                None
            };
        }
        syn::Stmt::Expr(e, semi) => (e, semi),
        _ => return None,
    };
    match expr {
        // `return Err(..)` aborts the whole invocation (storage writes made
        // before it are rolled back -- verified empirically, see
        // docs/soroban-core-leaks.md #14); `return Ok(x)` / `return x` is an
        // ordinary normal-return exit.
        syn::Expr::Return(r) => {
            if r.expr.as_deref().is_some_and(is_err_call) {
                Some(true)
            } else {
                Some(false)
            }
        }
        syn::Expr::Macro(m) if is_abort_macro(&m.mac) => Some(true),
        // A semicolon-less `Err(..)` is the block's own tail value (Rust's
        // grammar requires a non-unit expression with no semicolon to be in
        // tail position), i.e. this function's return value -- same abort
        // semantics as an explicit `return Err(..)`.
        e if semi.is_none() && is_err_call(e) => Some(true),
        _ => None,
    }
}

/// `Err(..)` or `SomePath::Err(..)` -- matched by the call's last path
/// segment, same bare-name convention used elsewhere in this module.
fn is_err_call(expr: &syn::Expr) -> bool {
    let syn::Expr::Call(call) = expr else {
        return false;
    };
    let syn::Expr::Path(p) = &*call.func else {
        return false;
    };
    p.path.segments.last().is_some_and(|s| s.ident == "Err")
}

fn is_abort_macro(mac: &syn::Macro) -> bool {
    let Some(name) = mac.path.segments.last().map(|s| s.ident.to_string()) else {
        return false;
    };
    name == "panic" || name == "unreachable" || name == "panic_with_error"
}

/// Collects every `syn::ExprCall` whose callee is a bare path matching a
/// name in `helper_names`, anywhere in the visited subtree (`Visit`
/// recurses through `?`, references, parens, nested calls, etc. for free).
struct HelperCallVisitor<'a> {
    node: usize,
    helper_names: &'a HashSet<String>,
    helper_sites: &'a mut Vec<HelperCallSite>,
    calls: &'a mut Vec<HelperCallSite>,
    /// Depth of enclosing positions that may not run: the right side of
    /// `&&`/`||`, a closure body, an `if`/`match` arm, a loop body.
    conditional: usize,
}

impl HelperCallVisitor<'_> {
    fn conditionally(&mut self, f: impl FnOnce(&mut Self)) {
        self.conditional += 1;
        f(self);
        self.conditional -= 1;
    }
}

impl<'ast> Visit<'ast> for HelperCallVisitor<'_> {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        // Match by the path's *last* segment, not `get_ident()` (single
        // segment only) -- a same-crate helper is routinely called through
        // a module-qualified path (`utils::increment(..)`), confirmed
        // against a real scout-soroban fixture that uses exactly this
        // shape. `is_free_fn_path` keeps that from reaching across into
        // associated functions, which `HelperIndex` does not contain.
        if let syn::Expr::Path(p) = &*call.func {
            if let Some(name) = p.path.segments.last().map(|s| s.ident.to_string()) {
                let path = if is_free_fn_path(&p.path) {
                    CallPath::Free
                } else if p.path.segments.first().is_some_and(|s| s.ident == "Self") {
                    CallPath::SelfAssoc
                } else {
                    CallPath::TypeAssoc
                };
                let site = HelperCallSite {
                    node: self.node,
                    line: call.span().start().line,
                    conditional: self.conditional > 0,
                    path,
                    qualifier: p
                        .path
                        .segments
                        .iter()
                        .rev()
                        .nth(1)
                        .map(|s| s.ident.to_string()),
                    args: call.args.iter().map(crate::syn_root_ident).collect(),
                    name,
                };
                if path == CallPath::Free && self.helper_names.contains(&site.name) {
                    self.helper_sites.push(site.clone());
                }
                if !site.name.starts_with(|c: char| c.is_uppercase()) {
                    self.calls.push(site);
                }
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
        if matches!(b.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) {
            self.visit_expr(&b.left);
            self.conditionally(|v| v.visit_expr(&b.right));
        } else {
            syn::visit::visit_expr_binary(self, b);
        }
    }

    fn visit_expr_closure(&mut self, c: &'ast syn::ExprClosure) {
        self.conditionally(|v| syn::visit::visit_expr_closure(v, c));
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        self.visit_expr(&i.cond);
        self.conditionally(|v| {
            v.visit_block(&i.then_branch);
            if let Some((_, e)) = &i.else_branch {
                v.visit_expr(e);
            }
        });
    }

    fn visit_expr_match(&mut self, m: &'ast syn::ExprMatch) {
        self.visit_expr(&m.expr);
        self.conditionally(|v| {
            for arm in &m.arms {
                v.visit_arm(arm);
            }
        });
    }

    fn visit_expr_while(&mut self, w: &'ast syn::ExprWhile) {
        self.visit_expr(&w.cond);
        self.conditionally(|v| v.visit_block(&w.body));
    }

    fn visit_expr_for_loop(&mut self, f: &'ast syn::ExprForLoop) {
        self.visit_expr(&f.expr);
        self.conditionally(|v| v.visit_block(&f.body));
    }

    fn visit_expr_loop(&mut self, l: &'ast syn::ExprLoop) {
        self.conditionally(|v| syn::visit::visit_expr_loop(v, l));
    }
}
