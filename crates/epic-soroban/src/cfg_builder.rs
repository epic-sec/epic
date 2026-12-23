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
//! Control flow is compiled wherever it appears, not only as a statement
//! of its own: `let x = if ..`, `let .. else`, a closure passed to a
//! method, a block in an argument. Loops are one pass of their body with
//! `break`/`continue` edges, no back edge.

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
    /// `&&`/`||`. Its sinks are still exposed, but it can never confirm
    /// auth. (Branches, loops and closures get nodes of their own.)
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
    helper_names: std::rc::Rc<HashSet<String>>,
    /// CFG nodes holding an `if` whose condition is a cryptographic proof
    /// comparison and at least one of whose branches aborts -- so passing
    /// the node implies the proof matched. Fed into the same
    /// avoid-set dominance check `require_auth` uses (item (c)).
    pub proof_gate_sites: Vec<usize>,
    /// `(crypto-derived locals, storage-read locals)`, when proof-shaped
    /// code was found in this body. `None` means ordinary code, and the
    /// gate check is skipped entirely.
    proof_locals: Option<(HashSet<String>, HashSet<String>)>,
    /// Nodes that end in `break`/`continue`, or a `return` inside a closure:
    /// control leaves the block there, but not the function.
    jumped: HashSet<usize>,
    /// `graph.exit_nodes` and the targets of `graph.edges`, as sets. The
    /// builder asks "is this node an exit?" and "does anything reach this
    /// node?" once per block; scanning the lists each time made a function
    /// with thousands of early returns or loops quadratic.
    exits: HashSet<usize>,
    reached: HashSet<usize>,
    /// Enclosing `break` targets, innermost last.
    scopes: Vec<Scope>,
    /// Where a `return` inside each enclosing closure body lands.
    closure_after: Vec<usize>,
    /// Code that may not run when the code around it does (see `may_run`).
    pub may_run_regions: Vec<MayRun>,
    next_id: usize,
}

/// A closure body, a macro's arguments, or the right side of `&&`/`||`.
pub(crate) struct MayRun {
    /// The node on the path that goes around the body.
    pub skip: usize,
    /// The body's nodes: ids `first..end`.
    pub first: usize,
    pub end: usize,
    /// Known not to run every time: an `Option`/`Result`/iterator
    /// combinator's closure, or the right side of `&&`/`||`. Otherwise
    /// whether it runs is unknown (a callback handed to some function).
    pub conditional: bool,
}

impl MayRun {
    pub fn holds(&self, node: usize) -> bool {
        (self.first..self.end).contains(&node)
    }
}

/// Something `break` can leave: a loop, or a labeled block.
struct Scope {
    label: Option<String>,
    /// The node execution continues at after a `break` (and, for a loop in
    /// this one-pass model, after a `continue`: both end the current pass).
    target: usize,
    is_loop: bool,
}

impl SorobanCfgBuilder {
    pub fn new(helper_names: std::rc::Rc<HashSet<String>>) -> Self {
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
            jumped: HashSet::new(),
            exits: HashSet::new(),
            reached: HashSet::new(),
            scopes: Vec::new(),
            closure_after: Vec::new(),
            may_run_regions: Vec::new(),
            next_id: 1,
        }
    }

    pub fn set_proof_locals(&mut self, crypto: HashSet<String>, storage_read: HashSet<String>) {
        self.proof_locals = Some((crypto, storage_read));
    }

    /// Is `node` inside code known to run only sometimes (a combinator's
    /// closure, the right side of `&&`/`||`)? A call there can never be
    /// what guards the function.
    pub fn runs_sometimes(&self, node: usize) -> bool {
        self.may_run_regions
            .iter()
            .any(|r| r.conditional && r.holds(node))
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
        self.reached.insert(to);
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

    pub(crate) fn mark_exit(&mut self, node: usize, is_abort: bool) {
        if self.exits.insert(node) {
            self.graph.exit_nodes.push(node);
        }
        if is_abort {
            self.abort_nodes.insert(node);
        }
    }

    /// Has execution already left this block at `node` (function exit,
    /// abort, `break`/`continue`)? Nothing falls through from such a node.
    pub fn is_closed(&self, node: usize) -> bool {
        self.exits.contains(&node) || self.jumped.contains(&node)
    }

    /// A node nothing reaches, for code written after a block that never
    /// falls through. Keeps that dead code off the live exit node.
    fn dead_node(&mut self) -> usize {
        let id = self.new_node();
        self.mark_exit(id, true);
        id
    }

    /// Compiles `stmts` starting at `current`, returning the node execution
    /// ends at if it falls off the end of the block normally (the caller
    /// decides whether that's reachable further, same convention
    /// `CFGBuilder` uses).
    pub fn compile(&mut self, stmts: &[syn::Stmt], mut current: usize) -> usize {
        let in_closure = !self.closure_after.is_empty();
        for stmt in stmts {
            // `break` / `continue`: leave the enclosing loop or labeled
            // block. Without this edge an auth placed after an early `break`
            // read as covering the path that skipped it.
            if let syn::Stmt::Expr(e @ (syn::Expr::Break(_) | syn::Expr::Continue(_)), _) = stmt {
                if let syn::Expr::Break(syn::ExprBreak { expr: Some(v), .. }) = e {
                    current = self.operand(v, current);
                }
                if let Some(target) = self.jump_target(e) {
                    self.add_edge(current, target);
                }
                self.jumped.insert(current);
                return current;
            }

            if let Some(is_abort) = terminal_kind(stmt, in_closure) {
                // `return a.require_auth();` / `return f(..);`: the returned
                // expression runs first. The IR has no `return`, so record it
                // as its own statement or the auth and sinks in it are lost.
                if let syn::Stmt::Expr(syn::Expr::Return(r), _) = stmt {
                    if let Some(value) = r.expr.as_deref() {
                        if in_closure || !is_err_call(value) {
                            current = self.operand(value, current);
                        } else {
                            current = self.hoist(value, current);
                            self.scan_helper_calls(current, value);
                        }
                    }
                    // Inside a closure, `return` only leaves the closure.
                    if let Some(&after) = self.closure_after.last() {
                        self.add_edge(current, after);
                        self.jumped.insert(current);
                        return current;
                    }
                }
                let converted = convert_stmt(stmt);
                self.push_stmt(current, converted);
                self.mark_exit(current, is_abort);
                return current;
            }

            current = self.leaf(stmt, current);
            if self.is_closed(current) {
                current = self.dead_node();
            }
        }
        current
    }

    /// Where a `break`/`continue` goes: the labeled scope, or the innermost
    /// loop. `None` when no enclosing scope is known.
    fn jump_target(&self, e: &syn::Expr) -> Option<usize> {
        let label = match e {
            syn::Expr::Break(b) => b.label.as_ref(),
            syn::Expr::Continue(c) => c.label.as_ref(),
            _ => None,
        }
        .map(|l| l.ident.to_string());
        self.scopes
            .iter()
            .rev()
            .find(|s| match &label {
                Some(l) => s.label.as_deref() == Some(l.as_str()),
                None => s.is_loop,
            })
            .map(|s| s.target)
    }

    /// One statement that is not itself a terminator. Control flow nested
    /// inside it (`let x = if ..`, a closure argument, a `let .. else`) is
    /// compiled into the graph first, so the sinks and auth it holds sit on
    /// the paths they really run on. Before this, such a statement was one
    /// opaque leaf: a write inside it was never seen at all.
    fn leaf(&mut self, stmt: &syn::Stmt, mut current: usize) -> usize {
        match stmt {
            syn::Stmt::Local(local) => {
                let Some(init) = &local.init else {
                    self.push_stmt(current, convert_stmt(stmt));
                    return current;
                };
                current = self.hoist(&init.expr, current);
                self.scan_helper_calls(current, &init.expr);
                self.push_stmt(current, convert_stmt(stmt));
                if let Some((_, diverge)) = &init.diverge {
                    // `let PAT = x else { .. };` -- the else block runs when
                    // the pattern does not match, and never falls through.
                    let else_id = self.new_node();
                    let cont = self.new_node();
                    self.add_edge(current, else_id);
                    self.add_edge(current, cont);
                    let wrapped = vec![syn::Stmt::Expr((**diverge).clone(), None)];
                    let end = self.compile(&wrapped, else_id);
                    if !self.is_closed(end) {
                        self.add_edge(end, cont);
                    }
                    current = cont;
                }
                current
            }
            syn::Stmt::Expr(e, _) => {
                current = self.hoist(e, current);
                if !is_region(e) {
                    self.scan_helper_calls(current, e);
                    self.push_stmt(current, convert_stmt(stmt));
                }
                current
            }
            syn::Stmt::Macro(m) => {
                current = self.hoist_macro(&m.mac, current);
                self.push_stmt(current, convert_stmt(stmt));
                current
            }
            _ => {
                self.push_stmt(current, convert_stmt(stmt));
                current
            }
        }
    }

    /// An operand the IR statement around it does not carry (an `if`
    /// condition, a `match` scrutinee, a `return` value, the inside of
    /// parentheses, a tuple or a struct literal): compile what it nests,
    /// then record it as a statement of its own so its calls are seen.
    fn operand(&mut self, e: &syn::Expr, current: usize) -> usize {
        let current = self.hoist(e, current);
        if !is_region(e) {
            self.scan_helper_calls(current, e);
            self.surface(e, current);
        }
        current
    }

    /// Like `operand`, for a piece of a statement the helper-call scan has
    /// already walked (it descends through parentheses, tuples and casts).
    fn hidden(&mut self, e: &syn::Expr, current: usize) -> usize {
        let current = self.hoist(e, current);
        if !is_region(e) {
            self.surface(e, current);
        }
        current
    }

    fn surface(&mut self, e: &syn::Expr, current: usize) {
        use epic_core::ast::ExpressionKind as K;
        let converted = convert_expr(e);
        if matches!(
            converted.kind,
            K::Identifier(_) | K::Literal(_) | K::Unresolved | K::FieldAccess { .. }
        ) {
            return;
        }
        let as_stmt = syn::Stmt::Expr(e.clone(), Some(Default::default()));
        self.push_stmt(current, convert_stmt(&as_stmt));
    }

    /// Walks `e` in evaluation order and compiles every piece of control
    /// flow nested in it, returning the node execution continues at.
    /// Method-call chains, call arguments, references and `?` are carried
    /// by the IR statement itself, so they are only looked through; an
    /// operand the IR drops is recorded with `hidden`.
    fn hoist(&mut self, e: &syn::Expr, mut cur: usize) -> usize {
        use syn::Expr as E;
        match e {
            E::If(i) => self.compile_if(i, cur),
            E::Match(m) => self.compile_match(m, cur),
            E::ForLoop(f) => {
                self.compile_loop(Some(&f.expr), &f.body.stmts, cur, false, f.label.as_ref())
            }
            E::While(w) => {
                self.compile_loop(Some(&w.cond), &w.body.stmts, cur, false, w.label.as_ref())
            }
            E::Loop(l) => self.compile_loop(None, &l.body.stmts, cur, true, l.label.as_ref()),
            E::Block(b) => match &b.label {
                None => self.compile(&b.block.stmts, cur),
                Some(label) => {
                    // `'a: { .. break 'a; .. }`
                    let after = self.new_node();
                    self.scopes.push(Scope {
                        label: Some(label.name.ident.to_string()),
                        target: after,
                        is_loop: false,
                    });
                    let end = self.compile(&b.block.stmts, cur);
                    self.scopes.pop();
                    if !self.is_closed(end) {
                        self.add_edge(end, after);
                    }
                    after
                }
            },
            E::Unsafe(u) => self.compile(&u.block.stmts, cur),
            E::Const(c) => self.compile(&c.block.stmts, cur),
            E::Closure(c) => self.closure(c, cur, Runs::Unknown),
            E::Macro(m) => self.hoist_macro(&m.mac, cur),

            E::MethodCall(m) => {
                cur = self.hoist(&m.receiver, cur);
                let runs = if CONDITIONAL_COMBINATORS.iter().any(|c| m.method == c) {
                    Runs::Sometimes
                } else {
                    Runs::Unknown
                };
                for a in &m.args {
                    cur = match a {
                        E::Closure(c) => self.closure(c, cur, runs),
                        _ => self.hoist(a, cur),
                    };
                }
                cur
            }
            E::Call(c) => {
                for a in &c.args {
                    cur = self.hoist(a, cur);
                }
                // `(|| { .. })()`: called on the spot, so the body always runs.
                let mut func = &*c.func;
                while let E::Paren(p) = func {
                    func = &p.expr;
                }
                if let E::Closure(closure) = func {
                    let stmts = closure_stmts(closure);
                    let after = self.new_node();
                    let saved = std::mem::take(&mut self.scopes);
                    self.closure_after.push(after);
                    let end = self.compile(&stmts, cur);
                    self.closure_after.pop();
                    self.scopes = saved;
                    if !self.is_closed(end) {
                        self.add_edge(end, after);
                    }
                    return after;
                }
                self.hoist(&c.func, cur)
            }
            E::Binary(b) => {
                cur = self.hoist(&b.left, cur);
                if matches!(b.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) {
                    // The right side may not run.
                    if has_region(&b.right) {
                        cur = self.may_run(cur, false, Runs::Sometimes, |s, node| {
                            s.hoist(&b.right, node)
                        });
                    }
                    cur
                } else {
                    self.hoist(&b.right, cur)
                }
            }
            E::Assign(a) => {
                cur = self.hoist(&a.left, cur);
                self.hoist(&a.right, cur)
            }
            E::Field(f) => self.hoist(&f.base, cur),
            E::Reference(r) => self.hoist(&r.expr, cur),
            E::Try(t) => self.hoist(&t.expr, cur),
            E::Unary(u) => self.hoist(&u.expr, cur),
            E::Array(a) => {
                for el in &a.elems {
                    cur = self.hoist(el, cur);
                }
                cur
            }
            E::Index(i) => {
                cur = self.hoist(&i.expr, cur);
                self.hidden(&i.index, cur)
            }

            E::Paren(p) => self.hidden(&p.expr, cur),
            E::Group(g) => self.hidden(&g.expr, cur),
            E::Cast(c) => self.hidden(&c.expr, cur),
            E::Await(a) => self.hidden(&a.base, cur),
            E::Let(l) => self.hidden(&l.expr, cur),
            E::Repeat(r) => self.hidden(&r.expr, cur),
            E::Tuple(t) => {
                for el in &t.elems {
                    cur = self.hidden(el, cur);
                }
                cur
            }
            E::Struct(s) => {
                for f in &s.fields {
                    cur = self.hidden(&f.expr, cur);
                }
                match &s.rest {
                    Some(rest) => self.hidden(rest, cur),
                    None => cur,
                }
            }
            E::Range(r) => {
                if let Some(start) = &r.start {
                    cur = self.hidden(start, cur);
                }
                match &r.end {
                    Some(end) => self.hidden(end, cur),
                    None => cur,
                }
            }
            _ => cur,
        }
    }

    fn closure(&mut self, c: &syn::ExprClosure, cur: usize, runs: Runs) -> usize {
        if !has_site(&c.body) {
            return cur;
        }
        let stmts = closure_stmts(c);
        self.may_run(cur, true, runs, |b, node| b.compile(&stmts, node))
    }

    /// Code that may or may not run when its node does: a closure body, a
    /// macro's arguments, the right side of `&&`/`||`. Compiled as a branch
    /// the path can also go around (through a `skip` node), so a write in it
    /// is seen and an auth in it never confirms what follows. The analysis
    /// treats "the body did not run" as unknown, not as a proven bypass.
    fn may_run(
        &mut self,
        cur: usize,
        is_closure: bool,
        kind: Runs,
        body: impl FnOnce(&mut Self, usize) -> usize,
    ) -> usize {
        let skip = self.new_node();
        let after = self.new_node();
        let body_id = self.new_node();
        self.add_edge(cur, body_id);
        self.add_edge(cur, skip);
        self.add_edge(skip, after);
        // A closure is its own function: `break` cannot leave it, and
        // `return` only ends the closure.
        let saved = is_closure.then(|| std::mem::take(&mut self.scopes));
        if is_closure {
            self.closure_after.push(after);
        }
        let end = body(self, body_id);
        if is_closure {
            self.closure_after.pop();
        }
        if let Some(saved) = saved {
            self.scopes = saved;
        }
        self.may_run_regions.push(MayRun {
            skip,
            first: body_id,
            end: self.next_id,
            conditional: kind == Runs::Sometimes,
        });
        if !self.is_closed(end) {
            self.add_edge(end, after);
        }
        after
    }

    /// A macro's arguments, when they parse as expressions and hold a call
    /// that matters (`assert!(token.transfer(..))`). A macro need not
    /// evaluate its arguments, so they are a may-run branch.
    fn hoist_macro(&mut self, mac: &syn::Macro, cur: usize) -> usize {
        if is_abort_macro(mac) {
            return cur;
        }
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        let Ok(args) = mac.parse_body_with(parser) else {
            return cur;
        };
        if !args.iter().any(has_site) {
            return cur;
        }
        self.may_run(cur, false, Runs::Unknown, |b, mut node| {
            for a in &args {
                node = b.operand(a, node);
            }
            node
        })
    }

    fn compile_if(&mut self, expr_if: &syn::ExprIf, current: usize) -> usize {
        // The condition runs first, whichever branch is taken.
        let current = self.operand(&expr_if.cond, current);
        let then_id = self.new_node();
        let else_id = self.new_node();
        let merge_id = self.new_node();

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
            self.reached.insert(then_id);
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
                // else-if chain: the nested `if` as a one-statement block.
                // Compiled in place -- cloning it into a block copied the
                // whole rest of the chain at every link, which made a long
                // chain quadratic in time and memory.
                syn::Expr::If(nested) => {
                    let end = self.compile_if(nested, else_id);
                    if self.is_closed(end) {
                        self.dead_node()
                    } else {
                        end
                    }
                }
                other => {
                    let wrapped = vec![syn::Stmt::Expr(other.clone(), None)];
                    self.compile(&wrapped, else_id)
                }
            },
        };

        let mut any_branch_continues = false;
        if !self.is_closed(then_end) {
            self.add_edge(then_end, merge_id);
            any_branch_continues = true;
        }
        if !self.is_closed(else_end) {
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
    /// ponytail: one pass, no back edge. `break` and `continue` both end
    /// the pass and go to the loop's exit. Enough to see the sinks and auth
    /// a body holds and whether they always run; a fact that needs a second
    /// iteration (an auth on pass 2 covering a write on pass 1) is not
    /// modeled.
    fn compile_loop(
        &mut self,
        header: Option<&syn::Expr>,
        body: &[syn::Stmt],
        current: usize,
        runs_once: bool,
        label: Option<&syn::Label>,
    ) -> usize {
        let current = match header {
            Some(h) => {
                let current = self.hoist(h, current);
                if !is_region(h) {
                    self.scan_helper_calls(current, h);
                    let h = syn::Stmt::Expr(h.clone(), Some(Default::default()));
                    self.push_stmt(current, convert_stmt(&h));
                }
                current
            }
            None => current,
        };
        let body_id = self.new_node();
        let exit_id = self.new_node();
        self.add_edge(current, body_id);
        if !runs_once {
            self.add_edge(current, exit_id);
        }
        self.scopes.push(Scope {
            label: label.map(|l| l.name.ident.to_string()),
            target: exit_id,
            is_loop: true,
        });
        let body_end = self.compile(body, body_id);
        self.scopes.pop();
        if !self.is_closed(body_end) {
            self.add_edge(body_end, exit_id);
        } else if !self.reached.contains(&exit_id) {
            // The body always leaves the function and nothing breaks out:
            // nothing follows the loop.
            self.mark_exit(exit_id, true);
        }
        exit_id
    }

    fn compile_match(&mut self, expr_match: &syn::ExprMatch, current: usize) -> usize {
        let current = self.operand(&expr_match.expr, current);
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
            if !self.is_closed(arm_end) {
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
fn terminal_kind(stmt: &syn::Stmt, in_closure: bool) -> Option<bool> {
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
        // In a closure it is only the closure's value.
        e if semi.is_none() && !in_closure && is_err_call(e) => Some(true),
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// Runs on some executions and not others.
    Sometimes,
    /// EPIC cannot tell whether it runs.
    Unknown,
}

/// `Option`/`Result`/iterator methods whose closure runs only for some
/// values (`None`, `Err`, an empty iterator skip it).
const CONDITIONAL_COMBINATORS: &[&str] = &[
    "map",
    "map_err",
    "and_then",
    "or_else",
    "unwrap_or_else",
    "map_or",
    "map_or_else",
    "ok_or_else",
    "then",
    "filter",
    "filter_map",
    "for_each",
    "try_for_each",
    "any",
    "all",
    "find",
    "inspect",
    "is_some_and",
    "is_ok_and",
];

fn closure_stmts(c: &syn::ExprClosure) -> Vec<syn::Stmt> {
    match &*c.body {
        syn::Expr::Block(b) if b.label.is_none() => b.block.stmts.clone(),
        other => vec![syn::Stmt::Expr(other.clone(), None)],
    }
}

/// Control flow `hoist` compiles into the graph, so the statement holding
/// it must not also be recorded as a leaf.
fn is_region(e: &syn::Expr) -> bool {
    use syn::Expr as E;
    matches!(
        e,
        E::If(_)
            | E::Match(_)
            | E::ForLoop(_)
            | E::While(_)
            | E::Loop(_)
            | E::Block(_)
            | E::Unsafe(_)
            | E::Const(_)
    )
}

/// Method names the analysis reads as an authorization or a sink.
const SITE_METHODS: &[&str] = &[
    "require_auth",
    "require_auth_for_args",
    "ed25519_verify",
    "secp256r1_verify",
    "secp256k1_verify",
    "set",
    "remove",
    "update",
    "try_update",
    "transfer",
    "transfer_from",
    "burn",
    "burn_from",
    "approve",
    "mint",
];

/// Could this expression hold an authorization, a sink, or a call that
/// leads to one? Closures and macro arguments without any are left alone
/// (`.map(|x| x + 1)`, `unwrap_or_else(|| panic!())`), so they add no nodes.
fn has_site(e: &syn::Expr) -> bool {
    struct V(bool);
    impl<'ast> Visit<'ast> for V {
        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            if SITE_METHODS.iter().any(|s| m.method == s) {
                self.0 = true;
            }
            syn::visit::visit_expr_method_call(self, m);
        }
        fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
            if let syn::Expr::Path(p) = &*c.func {
                if p.path.segments.last().is_some_and(|s| {
                    !s.ident
                        .to_string()
                        .starts_with(|ch: char| ch.is_uppercase())
                }) {
                    self.0 = true;
                }
            }
            syn::visit::visit_expr_call(self, c);
        }
    }
    let mut v = V(false);
    v.visit_expr(e);
    v.0
}

/// Does `e` nest control flow or a closure `hoist` would compile?
fn has_region(e: &syn::Expr) -> bool {
    struct V(bool);
    impl<'ast> Visit<'ast> for V {
        fn visit_expr(&mut self, e: &'ast syn::Expr) {
            if is_region(e) || matches!(e, syn::Expr::Closure(_)) {
                self.0 = true;
            } else {
                syn::visit::visit_expr(self, e);
            }
        }
    }
    let mut v = V(false);
    v.visit_expr(e);
    v.0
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
    /// `&&`/`||`.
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

    // Control flow and closures are compiled into the graph by `hoist`,
    // and their calls are scanned there, on the node they run on.
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_expr_if(&mut self, _: &'ast syn::ExprIf) {}
    fn visit_expr_match(&mut self, _: &'ast syn::ExprMatch) {}
    fn visit_expr_while(&mut self, _: &'ast syn::ExprWhile) {}
    fn visit_expr_for_loop(&mut self, _: &'ast syn::ExprForLoop) {}
    fn visit_expr_loop(&mut self, _: &'ast syn::ExprLoop) {}
    fn visit_expr_block(&mut self, _: &'ast syn::ExprBlock) {}
    fn visit_expr_unsafe(&mut self, _: &'ast syn::ExprUnsafe) {}
    fn visit_expr_const(&mut self, _: &'ast syn::ExprConst) {}
}
