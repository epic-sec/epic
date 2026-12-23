//! Per-entrypoint analysis: finds `require_auth`/`require_auth_for_args`
//! calls (guards), `storage().{instance,persistent,temporary}().set/remove`
//! and `.transfer(..)` calls (sinks), and reports a finding when a sink is
//! reachable, on some completing execution, through a path that avoids
//! every guard. Reuses `GuardFact`/`GuardTarget`/`DominanceChecker`/
//! `RuleDiagnostic`/`Witness` from the shared rule-output model; does not
//! reuse `CFGBuilder` (see `cfg_builder.rs` for why) or touch any existing
//! rule.

use super::cfg_builder::{CallPath, HelperCallSite, SorobanCfgBuilder};
use super::{Helper, HelperIndex, SorobanEntrypoint};
use crate::proof::Binding;
use epic_core::ast::{ExpressionKind, ExpressionNode, StatementKind, StatementNode};
use epic_core::cfg::{ControlFlowGraph, FactConfidence, SymbolId};
use epic_core::dominance::DominanceChecker;
use epic_core::findings::{
    FindingLocation, RuleDiagnostic, RuleSeverity, Witness, WitnessCheck, WitnessStep,
};
use std::collections::{HashMap, HashSet, VecDeque};

pub(crate) const RULE_ID: &str = "EPIC-SOROBAN-001";

/// Host signature-verification calls that trap on an invalid signature
/// (`env.crypto().<m>(..)`). Reaching code past one proves a signature over
/// the message was valid -- an authorization, like `require_auth`.
const SIG_VERIFY_METHODS: &[&str] = &["ed25519_verify", "secp256r1_verify", "secp256k1_verify"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SinkKind {
    StorageSet,
    StorageRemove,
    /// `storage.update(key, |old| new)` / `try_update`: a read-modify-write.
    StorageUpdate,
    Transfer,
    /// `token.transfer_from(&contract, &from, ..)`: this contract spends an
    /// allowance someone granted it.
    TransferFrom,
    /// `token.burn(&contract, ..)` / `burn_from(&contract, ..)`: this
    /// contract destroys tokens on its own authority.
    Burn,
    /// `token.approve(&contract, &spender, ..)`: this contract lets
    /// someone else spend its balance.
    Approve,
    /// `token.mint(&to, &amount)`: new supply, on the token admin's
    /// authority -- which is this contract's whenever it is the admin.
    Mint,
    /// A call into another crate, handed `env` and named like a write
    /// (`soroban_kit::storage::set(&env, ..)`): EPIC cannot see into it, so
    /// it may write storage. Never Asserted.
    ExternalWrite,
}

impl SinkKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            SinkKind::StorageSet => "storage write (.set)",
            SinkKind::StorageRemove => "storage write (.remove)",
            SinkKind::StorageUpdate => "storage write (.update)",
            SinkKind::Transfer => "token transfer (.transfer)",
            SinkKind::TransferFrom => "allowance spend (.transfer_from)",
            SinkKind::Burn => "token burn (.burn)",
            SinkKind::Approve => "token approval (.approve)",
            SinkKind::Mint => "token mint (.mint)",
            SinkKind::ExternalWrite => "possible storage write via another crate",
        }
    }
}

pub(crate) struct Sink {
    pub node: usize,
    pub line: usize,
    pub kind: SinkKind,
    /// For a `.set(key, value)`, the local `value` is just another name
    /// for, if any -- what EPIC-SOROBAN-002 checks was authorized.
    pub value: Option<String>,
    /// For a `.set(key, ..)`, the key expression -- which slot is written.
    pub key: Option<ExpressionNode>,
    /// For an `ExternalWrite`, the call as written (`storage::set`).
    pub via: Option<String>,
}

pub(crate) struct AuthCall {
    pub node: usize,
    pub line: usize,
    /// The local the authorized address is just another name for
    /// (`admin`, `&admin`, `admin.clone()`), if any. EPIC-SOROBAN-001 only
    /// asks whether *some* `require_auth` is on the path; 002 asks which
    /// address it was.
    pub subject: Option<String>,
    pub address_text: String,
}

/// One hop's worth of resolution for a helper call site: whether calling it
/// is a guaranteed `require_auth`, confidently not one, or genuinely
/// unknown because it itself calls something we don't follow a second hop
/// into.
enum HelperAuthResult {
    AlwaysGuards,
    NotAGuard,
    Uncertain { reason: String },
}

pub(crate) fn analyze_entrypoint(
    ep: &SorobanEntrypoint,
    helper_index: &HelperIndex,
    assoc_index: &HelperIndex,
) -> Vec<RuleDiagnostic> {
    // An `#[only_owner]`-style attribute injects an owner/role auth check
    // over the whole body (FP-MACRO): nothing in it is a bypass.
    if ep.macro_guarded {
        return Vec::new();
    }
    let helper_names = helper_index.names();

    // Item (c): proof-based authorization. Read from raw syn, since the
    // leaf is built with a struct literal the IR cannot represent.
    let proof_ctx = crate::proof::analyze(&ep.stmts);

    let mut builder = SorobanCfgBuilder::new(helper_names.clone());
    if !proof_ctx.is_empty() {
        builder.set_proof_locals(
            proof_ctx.crypto_locals.clone(),
            proof_ctx.storage_read_locals.clone(),
        );
    }
    finish(&mut builder, &ep.stmts);
    let graph = &builder.graph;

    let (auth_calls, mut sinks) = scan_nodes(graph);
    let mut confirmed_auth: HashSet<usize> = auth_calls.iter().map(|a| a.node).collect();
    let mut uncertain: HashSet<usize> = HashSet::new();
    let mut uncertain_reasons: HashMap<usize, String> = HashMap::new();

    // Calls that may be guards: free-fn helpers, `Self::f` (the
    // associated-fn index EPIC-SOROBAN-002 already uses, FP-ASSOC), and
    // `Type::f` resolved exactly as `Type::f` in this crate (FP-DEEP).
    for (site, resolved) in guard_sites(&builder, helper_index, assoc_index) {
        let (node, name, line) = (&site.node, &site.name, &site.line);
        match resolved {
            // A call that may not run neither confirms auth nor blocks a
            // bypass path; only its sinks matter.
            Resolved::Ambiguous | Resolved::OpaqueAuth if site.conditional => {}
            Resolved::Ambiguous => {
                uncertain.insert(*node);
                uncertain_reasons.insert(
                    *node,
                    format!(
                        "call to `{name}` could not be uniquely resolved in this crate (not found, or ambiguous with another function of the same name) -- cannot confirm whether it authenticates"
                    ),
                );
            }
            Resolved::OpaqueAuth => {
                uncertain.insert(*node);
                uncertain_reasons.insert(*node, opaque_auth_reason(site));
            }
            Resolved::Helper(helper) => {
                let report = analyze_helper(&helper.stmts, helper_index, assoc_index, 1);
                match report.result {
                    _ if site.conditional => {}
                    HelperAuthResult::AlwaysGuards => {
                        confirmed_auth.insert(*node);
                    }
                    HelperAuthResult::NotAGuard => {
                        // Confirmed not a guard -- contributes nothing, same
                        // as an ordinary call with no auth effect.
                    }
                    HelperAuthResult::Uncertain { reason } => {
                        uncertain.insert(*node);
                        uncertain_reasons.insert(*node, format!("`{name}`: {reason}"));
                    }
                }
                if let Some(reason) = report.exposed_uncertain {
                    uncertain.insert(*node);
                    uncertain_reasons
                        .entry(*node)
                        .or_insert_with(|| format!("`{name}`: {reason}"));
                }
                // The whole handler can be delegated to a one-hop helper,
                // not just the auth check -- confirmed against two real
                // scout-soroban fixtures (set-contract-storage-4,
                // unprotected-mapping-operation-2) where the entrypoint's
                // own body is just `utils::f(..)` and the actual storage
                // write lives inside `f`. A sink inside the helper that
                // isn't dominated by the helper's *own* auth calls is
                // exposed at the call site exactly as if it were written
                // there directly.
                for kind in report.exposed_sinks {
                    sinks.push(Sink {
                        node: *node,
                        line: *line,
                        kind,
                        value: None,
                        key: None,
                        via: None,
                    });
                }
            }
        }
    }

    // An authorization inside a closure (or a macro's arguments) runs only
    // if that code does, which EPIC cannot tell: a route around it is
    // unknown, neither a confirmed bypass nor a guard.
    for region in builder.may_run_regions.iter().filter(|r| !r.conditional) {
        if let Some(a) = confirmed_auth
            .iter()
            .copied()
            .filter(|&n| region.holds(n))
            .min()
        {
            uncertain.insert(region.skip);
            uncertain_reasons.insert(region.skip, may_run_reason(graph, a));
        }
    }

    // (d) A storage wrapper from another crate is unknown, not "no writes".
    for c in &builder.calls {
        let in_crate = match c.path {
            CallPath::Free => helper_names.contains(&c.name),
            CallPath::SelfAssoc => true,
            CallPath::TypeAssoc => assoc_index.names().contains(&format!(
                "{}::{}",
                c.qualifier.as_deref().unwrap_or(""),
                c.name
            )),
        };
        let handed_env = c.args.iter().flatten().any(|a| a == "env" || a == "e");
        // `Base::set_fee(e, ..)` inside `set_fee`: the entrypoint hands its
        // whole job to a library implementation of itself, which owns its
        // auth too (reflector's PriceOracleContractBase) -- not a storage
        // wrapper, and nothing EPIC can say either way.
        let delegates_itself = c.name == ep.name;
        if !in_crate && handed_env && looks_like_write(&c.name) && !delegates_itself {
            sinks.push(Sink {
                node: c.node,
                line: c.line,
                kind: SinkKind::ExternalWrite,
                value: None,
                key: None,
                via: Some(match &c.qualifier {
                    Some(q) => format!("{q}::{}", c.name),
                    None => c.name.clone(),
                }),
            });
        }
    }

    let normal_exits = normal_exits(&builder);
    let gates = proof_gates(&builder);

    let mut diagnostics = Vec::new();
    for sink in &sinks {
        // A proof gate authorizes this sink only if it also *binds* it --
        // the sink must name a value that fed the attested leaf. Gating
        // alone would let `if stored == computed` launder an arbitrary
        // transfer, so a gate that binds nothing is deliberately left out
        // of the guard set and the finding still stands.
        //
        // ponytail: clones the guard sets per sink. Both are a handful of
        // node ids; switch to a per-sink overlay if a function ever has
        // enough sinks for this to matter.
        let mut confirmed = confirmed_auth.clone();
        let mut sink_uncertain = uncertain.clone();
        let mut sink_reasons = uncertain_reasons.clone();
        if !gates.is_empty() {
            match proof_ctx.binding(sink.line) {
                // The gate exists but what it attests to could not be
                // followed. Never a guess in either direction.
                Binding::Unknown => {
                    for &gate in &gates {
                        sink_uncertain.insert(gate);
                        sink_reasons.insert(gate, UNFOLLOWABLE_PROOF.to_string());
                    }
                }
                Binding::Bound => confirmed.extend(gates.iter().copied()),
                Binding::Unbound => {}
            }
        }

        if let Some(diag) = check_sink(
            ep,
            graph,
            sink,
            &auth_calls,
            &confirmed,
            &sink_uncertain,
            &sink_reasons,
            &normal_exits,
        ) {
            diagnostics.push(diag);
        }
    }

    // (d) Dedupe by rule + function + location. `rule_id` is constant here
    // and the function name is in the message, so the message+location key
    // is that tuple.
    //
    // After the #3 line fix there are no duplicates left on the eval
    // corpus: the seven "duplicate" groups recorded in leak #13 were
    // distinct sinks collapsed onto one line, not repeated diagnostics. So
    // this is a guard, and it still has one real case to catch -- a helper
    // with several unguarded sinks of the same kind, whose `exposed_sinks`
    // all surface at the same call-site line and are genuinely
    // indistinguishable to a reader.
    let mut seen: HashSet<(String, usize, String)> = HashSet::new();
    diagnostics
        .retain(|d| seen.insert((d.location.file.clone(), d.location.line, d.message.clone())));
    diagnostics
}

#[allow(clippy::too_many_arguments)]
fn check_sink(
    ep: &SorobanEntrypoint,
    graph: &ControlFlowGraph,
    sink: &Sink,
    auth_calls: &[AuthCall],
    confirmed_auth: &HashSet<usize>,
    uncertain: &HashSet<usize>,
    uncertain_reasons: &HashMap<usize, String>,
    normal_exits: &[usize],
) -> Option<RuleDiagnostic> {
    // Does entry -> sink -> some normal exit exist avoiding confirmed auth
    // entirely? If not, every completing execution that reaches this sink
    // also passes through a confirmed require_auth somewhere -- safe,
    // because Soroban reverts the whole invocation (including any earlier
    // write) if that auth check fails.
    let entry_to_sink = find_bypassing_path_avoiding_set(graph, confirmed_auth, sink.node)?;
    let sink_to_exit = reach_any_avoiding(graph, confirmed_auth, sink.node, normal_exits)?;

    // A path avoiding confirmed auth exists. Does one still exist that
    // *also* avoids every uncertain (unresolved / 2nd-hop) call? If so,
    // it's a confirmed finding -- no guard of any kind, confirmed or not,
    // blocks it. If not, the only bypass routes all go through something
    // we can't vouch for either way: INCONCLUSIVE, not a guess.
    let avoid_all: HashSet<usize> = confirmed_auth.union(uncertain).copied().collect();
    let confirmed_bypass = find_bypassing_path_avoiding_set(graph, &avoid_all, sink.node)
        .filter(|_| reach_any_avoiding(graph, &avoid_all, sink.node, normal_exits).is_some());

    let (confidence, message_suffix, witness_path) = match (confirmed_bypass, &sink.via) {
        (Some(_), Some(via)) => (
            FactConfidence::Inconclusive,
            format!(" INCONCLUSIVE: `{via}` is defined in another crate, which EPIC does not read; it is handed `env` and named like a write, so it may write storage."),
            None,
        ),
        (Some(path), None) => (
            FactConfidence::Asserted,
            String::new(),
            Some((path, sink_to_exit)),
        ),
        (None, _) => {
            // Find which uncertain node the entry->sink->exit route had to
            // pass through, to name it in the message.
            let blocking: Vec<&str> = entry_to_sink
                .iter()
                .chain(sink_to_exit.iter())
                .filter_map(|n| uncertain_reasons.get(n).map(|s| s.as_str()))
                .collect();
            let reason = blocking
                .first()
                .copied()
                .unwrap_or("a one-hop helper call's auth status could not be confirmed either way");
            (
                FactConfidence::Inconclusive,
                format!(" INCONCLUSIVE: {reason}."),
                None,
            )
        }
    };

    let nearest_auth = auth_calls.iter().min_by_key(|a| a.line.abs_diff(sink.line));
    let auth_desc = nearest_auth
        .map(|a| {
            format!(
                " (nearest `require_auth` in this function: `{}` at line {})",
                a.address_text, a.line
            )
        })
        .unwrap_or_default();

    // `Witness.check` is "the non-dominating check that was found". A
    // `require_auth` that exists but sits off the bypassing path is exactly
    // that; leaving it `None` told readers no check existed at all.
    let witness = witness_path.map(|(entry_path, exit_path)| Witness {
        check: nearest_auth.map(|a| WitnessCheck {
            line: a.line,
            text: format!(
                "require_auth at line {} does not guard this write on every path",
                a.line
            ),
        }),
        ..witness(graph, &entry_path, &exit_path)
    });

    // A `__constructor` sink is not a bypass: the host runs it once at
    // deployment and it is never callable afterward (leak #15). Reported,
    // but as deploy-time informational, so it neither counts as a finding
    // nor drives the exit code.
    let (severity, message) = if ep.is_constructor {
        (
            RuleSeverity::Info,
            format!(
                "{} in `__constructor` has no `require_auth`, but `__constructor` is invoked once by the host at deployment and is never callable afterward -- deploy-time only, not a bypass. Worth review if it moves funds or trusts a caller-supplied address.",
                sink.kind.label()
            ),
        )
    } else if let Some(why) = &ep.off_by_default {
        (
            RuleSeverity::Info,
            format!(
                "{} in `{}` has no `require_auth`, but `{}` {why}",
                sink.kind.label(),
                ep.name,
                ep.name
            ),
        )
    } else {
        (
            RuleSeverity::Critical,
            format!(
                "{} in `{}` is reachable on a path that never calls `require_auth`/`require_auth_for_args`.{}{}",
                sink.kind.label(),
                ep.name,
                auth_desc,
                message_suffix
            ),
        )
    };

    Some(RuleDiagnostic {
        rule_id: RULE_ID.to_string(),
        severity,
        message,
        location: FindingLocation {
            file: ep.file_path.clone(),
            line: sink.line,
            column: 0,
            node_id: sink.node,
            statement_index: None,
        },
        confidence,
        target_symbol: SymbolId(0),
        witness,
    })
}

pub(crate) fn may_run_reason(graph: &ControlFlowGraph, auth_node: usize) -> String {
    let at = node_line(graph, auth_node)
        .map(|l| format!(" (line {l})"))
        .unwrap_or_default();
    format!(
        "an authorization sits inside a closure or macro argument{at}, and whether that code always runs cannot be confirmed"
    )
}

/// The most steps a witness keeps of either leg of its route (entry to
/// sink, sink to exit). The longest route in soroban-examples is 7 steps.
const MAX_WITNESS_LEG: usize = 64;

/// The concrete entry -> sink -> normal-exit route, one step per CFG node.
///
/// A leg longer than [`MAX_WITNESS_LEG`] keeps its two ends and says how
/// many steps it left out. Every finding carries its own route, so in a
/// generated function with thousands of unguarded writes the routes used
/// to add up to gigabytes: thousands of findings, each thousands of steps
/// long.
pub(crate) fn witness(
    graph: &ControlFlowGraph,
    entry_path: &[usize],
    exit_path: &[usize],
) -> Witness {
    let step = |&n: &usize| WitnessStep {
        line: node_line(graph, n).unwrap_or(0),
        label: format!("node {n}"),
    };
    let mut path = Vec::new();
    // The sink ends the first leg and starts the second: listed once.
    for leg in [entry_path, exit_path.get(1..).unwrap_or_default()] {
        if leg.len() <= MAX_WITNESS_LEG {
            path.extend(leg.iter().map(step));
        } else {
            let half = MAX_WITNESS_LEG / 2;
            path.extend(leg[..half].iter().map(step));
            path.push(WitnessStep {
                line: 0,
                label: format!("... {} steps omitted ...", leg.len() - 2 * half),
            });
            path.extend(leg[leg.len() - half..].iter().map(step));
        }
    }
    Witness { check: None, path }
}

/// Compiles a body and registers its fall-through end as an exit.
pub(crate) fn finish(builder: &mut SorobanCfgBuilder, stmts: &[syn::Stmt]) {
    let end = builder.compile(stmts, 0);
    if !builder.is_closed(end) {
        builder.mark_exit(end, false);
    }
}

/// Exits that complete the invocation (not a panic or `Err` return).
pub(crate) fn normal_exits(builder: &SorobanCfgBuilder) -> Vec<usize> {
    builder
        .graph
        .exit_nodes
        .iter()
        .copied()
        .filter(|n| !builder.abort_nodes.contains(n))
        .collect()
}

fn node_line(graph: &ControlFlowGraph, node: usize) -> Option<usize> {
    graph
        .nodes
        .get(&node)
        .and_then(|n| n.statements.first())
        .map(|s| s.line_number)
}

/// What a possibly-guarding call resolves to.
enum Resolved<'a> {
    /// A function in this crate, found unambiguously.
    Helper(&'a Helper),
    /// Its name is in this crate's index, but on 2+ functions.
    Ambiguous,
    /// Not defined in this crate (another crate, or a macro's expansion),
    /// and named like an authorization check (`Admin::require_exist_auth`).
    /// EPIC can't see it, so it can't be read as "no auth" either.
    OpaqueAuth,
}

/// The calls in a compiled body that may be guards, each with what it
/// resolves to. Shared by entrypoints and helpers so both resolve calls
/// the same way.
fn guard_sites<'a>(
    builder: &'a SorobanCfgBuilder,
    free: &'a HelperIndex,
    assoc: &'a HelperIndex,
) -> Vec<(&'a HelperCallSite, Resolved<'a>)> {
    let by = |index: &'a HelperIndex, key: &str| match index.resolve(key) {
        Some(h) => Resolved::Helper(h),
        None => Resolved::Ambiguous,
    };
    let assoc_names = assoc.names();
    // `helper_call_sites` are the free calls whose name is in `free`.
    let mut out: Vec<_> = builder
        .helper_call_sites
        .iter()
        .map(|s| (s, by(free, &s.name)))
        .collect();
    for c in &builder.calls {
        let resolved = match c.path {
            CallPath::Free => {
                if free.names().contains(&c.name) || !looks_like_auth(&c.name) {
                    continue;
                }
                Resolved::OpaqueAuth
            }
            CallPath::SelfAssoc if assoc_names.contains(&c.name) => by(assoc, &c.name),
            CallPath::SelfAssoc => continue,
            CallPath::TypeAssoc => {
                let key = format!("{}::{}", c.qualifier.as_deref().unwrap_or(""), c.name);
                if assoc_names.contains(&key) {
                    by(assoc, &key)
                } else if looks_like_auth(&c.name) {
                    Resolved::OpaqueAuth
                } else {
                    continue;
                }
            }
        };
        out.push((c, resolved));
    }
    out
}

/// Is this the name of a call that writes? `set`, `remove`, `save_x`,
/// `write_x`, ..
///
/// ponytail: a name heuristic for calls into crates EPIC does not read,
/// and only at the entrypoint's own level (not inside helpers). It never
/// produces an Asserted finding. Indexing path-dependency crates would
/// replace it.
fn looks_like_write(name: &str) -> bool {
    const VERBS: &[&str] = &[
        "set", "remove", "delete", "write", "save", "store", "put", "insert",
    ];
    VERBS
        .iter()
        .any(|v| name == *v || name.starts_with(&format!("{v}_")))
}

/// ponytail: a name heuristic, used only for calls EPIC cannot see into.
/// It never clears a finding, only downgrades it to INCONCLUSIVE. Indexing
/// path-dependency crates would replace it.
fn looks_like_auth(name: &str) -> bool {
    name.contains("auth")
}

fn opaque_auth_reason(site: &HelperCallSite) -> String {
    let callee = match &site.qualifier {
        Some(q) if site.path == CallPath::TypeAssoc => format!("{q}::{}", site.name),
        _ => site.name.clone(),
    };
    format!(
        "`{callee}` is not defined in this crate and is named like an authorization check -- cannot confirm whether it authenticates"
    )
}

/// How deep `analyze_helper` goes: the entrypoint's helper is depth 1,
/// the functions it calls depth 2. Calls made at depth 2 are not followed.
const MAX_HELPER_DEPTH: usize = 2;

/// Does `require_auth`/`require_auth_for_args` -- or a call that always
/// guards -- dominate *every* normal-return exit of this function body?
/// A further call is followed one level (to depth 2) for its guard status
/// only. A call that can't be followed (ambiguous, past the depth cap, or
/// opaque but auth-named) makes an incompletely covered body `Uncertain`,
/// not a guess either way (FP-DEEP: a guard two calls down read as absent).
struct HelperReport {
    result: HelperAuthResult,
    /// Sinks inside the helper's own body that aren't dominated by any of
    /// the helper's own guards -- exposed at whatever call site invokes it,
    /// same as if written there directly.
    exposed_sinks: Vec<SinkKind>,
    /// Some exposed sink is gated by a proof check whose binding to it
    /// could not be followed: the call site is INCONCLUSIVE.
    exposed_uncertain: Option<String>,
}

const UNFOLLOWABLE_PROOF: &str = "a cryptographic proof check gates this write, but the value it attests to could not be followed to the write's own arguments -- cannot confirm the write is bound to the proof";

/// Nodes past which a proof is known valid: an `if` on a proof check whose
/// mismatch branch aborts, and a verifier call that traps on a bad proof.
fn proof_gates(builder: &SorobanCfgBuilder) -> Vec<usize> {
    let trapping = builder
        .calls
        .iter()
        .filter(|c| !c.conditional && c.name == crate::proof::TRAPPING_VERIFIER)
        .map(|c| c.node);
    builder
        .proof_gate_sites
        .iter()
        .copied()
        .chain(trapping)
        .collect()
}

fn analyze_helper(
    stmts: &[syn::Stmt],
    free: &HelperIndex,
    assoc: &HelperIndex,
    depth: usize,
) -> HelperReport {
    // The real helper-name set (not an empty one) is what lets
    // `helper_call_sites` detect a further same-crate call -- fixture (i):
    // with an empty set, a helper whose only auth lives deeper always read
    // as confidently NotAGuard instead of Uncertain.
    let proof_ctx = crate::proof::analyze(stmts);
    let mut builder = SorobanCfgBuilder::new(free.names());
    if !proof_ctx.is_empty() {
        builder.set_proof_locals(
            proof_ctx.crypto_locals.clone(),
            proof_ctx.storage_read_locals.clone(),
        );
    }
    finish(&mut builder, stmts);
    let graph = &builder.graph;
    let (auth_calls, sinks) = scan_nodes(graph);
    let mut guards: HashSet<usize> = auth_calls.iter().map(|a| a.node).collect();
    let normal_exits = normal_exits(&builder);

    if normal_exits.is_empty() {
        // Never completes normally -- vacuously not a guard, and nothing
        // meaningfully "exposes" a sink through a call that never returns.
        return HelperReport {
            result: HelperAuthResult::NotAGuard,
            exposed_sinks: Vec::new(),
            exposed_uncertain: None,
        };
    }

    let mut unknown: Option<String> = None;
    for (site, resolved) in guard_sites(&builder, free, assoc) {
        if site.conditional || builder.runs_sometimes(site.node) {
            continue;
        }
        let name = &site.name;
        let reason = match resolved {
            Resolved::Helper(h) if depth < MAX_HELPER_DEPTH => {
                match analyze_helper(&h.stmts, free, assoc, depth + 1).result {
                    HelperAuthResult::AlwaysGuards => {
                        guards.insert(site.node);
                        continue;
                    }
                    HelperAuthResult::NotAGuard => continue,
                    HelperAuthResult::Uncertain { reason } => format!("`{name}`: {reason}"),
                }
            }
            Resolved::Helper(_) => format!(
                "its own auth coverage is incomplete and it calls `{name}`, more than two calls below the entrypoint, which was not followed"
            ),
            Resolved::Ambiguous => format!(
                "it calls `{name}`, which could not be uniquely resolved in this crate"
            ),
            Resolved::OpaqueAuth => opaque_auth_reason(site),
        };
        unknown.get_or_insert(reason);
    }

    for region in builder.may_run_regions.iter().filter(|r| !r.conditional) {
        if let Some(a) = guards.iter().copied().filter(|&n| region.holds(n)).min() {
            unknown.get_or_insert_with(|| may_run_reason(graph, a));
        }
    }

    let dom = DominanceChecker::new(graph);
    let fully_covered = normal_exits
        .iter()
        .all(|&e| guards.iter().any(|&a| dom.dominates_node(a, e)));

    let result = if fully_covered {
        HelperAuthResult::AlwaysGuards
    } else if let Some(reason) = unknown {
        HelperAuthResult::Uncertain { reason }
    } else {
        HelperAuthResult::NotAGuard
    };

    // A proof gate (FP-PROOF) covers a sink it dominates and is bound to,
    // the same gate-and-bind test the entrypoint applies.
    let gates = proof_gates(&builder);
    let mut exposed_sinks = Vec::new();
    let mut exposed_uncertain = None;
    for s in &sinks {
        if guards.iter().any(|&a| dom.dominates_node(a, s.node)) {
            continue;
        }
        if gates.iter().any(|&g| dom.dominates_node(g, s.node)) {
            match proof_ctx.binding(s.line) {
                Binding::Bound => continue,
                Binding::Unknown => {
                    exposed_uncertain.get_or_insert_with(|| UNFOLLOWABLE_PROOF.to_string());
                }
                Binding::Unbound => {}
            }
        }
        exposed_sinks.push(s.kind);
    }

    HelperReport {
        result,
        exposed_sinks,
        exposed_uncertain,
    }
}

pub(crate) fn scan_nodes(graph: &ControlFlowGraph) -> (Vec<AuthCall>, Vec<Sink>) {
    let mut auth_calls = Vec::new();
    let mut sinks = Vec::new();

    let mut node_ids: Vec<&usize> = graph.nodes.keys().collect();
    node_ids.sort_unstable();

    // First pass: `let storage = env.storage().instance();` is the idiom
    // every CoinFabrik scout-soroban `set-contract-storage` fixture uses
    // (confirmed empirically, not assumed) -- the sink-detecting chain
    // walk below only follows method-call/field-access/reference chains,
    // so without tracking this specific alias, `storage.set(..)` on the
    // *local* would never be recognized as a storage sink at all. Not
    // general alias analysis -- just this one idiom, to the depth it was
    // observed. Only a *handle* registers: `let m = env.storage()
    // .instance().get(..)` binds a value read out of storage, and treating
    // it as an alias reported the in-memory `m.set(..)` as a storage write
    // (review finding #4).
    let mut aliases = Aliases::default();
    for &node_id in &node_ids {
        let node = &graph.nodes[node_id];
        let mut stmts = Vec::new();
        flatten_blocks(&node.statements, &mut stmts);
        for stmt in stmts {
            if let StatementKind::Let {
                name, initializer, ..
            } = &stmt.kind
            {
                if is_storage_handle(initializer, &aliases.storage) {
                    aliases.storage.insert(name.clone());
                }
                // `let this = env.current_contract_address();` -- the same
                // one idiom, for the token sinks that ask whose authority
                // a call spends.
                if is_contract_address(initializer, &aliases.contract) {
                    aliases.contract.insert(name.clone());
                }
            }
        }
    }

    for &node_id in &node_ids {
        let node = &graph.nodes[node_id];
        let mut stmts = Vec::new();
        flatten_blocks(&node.statements, &mut stmts);
        for stmt in stmts {
            let expr = match &stmt.kind {
                StatementKind::Let { initializer, .. } => initializer,
                StatementKind::Expr(e) | StatementKind::Semi(e) => e,
                StatementKind::MacroCall { .. } | StatementKind::Block(_) => continue,
            };
            walk_expr_for_sites(
                expr,
                *node_id,
                stmt.line_number,
                &aliases,
                &mut auth_calls,
                &mut sinks,
            );
        }
    }
    (auth_calls, sinks)
}

/// Locals that stand for something the sink walk asks about: a storage
/// handle, or this contract's own address.
#[derive(Default)]
struct Aliases {
    storage: HashSet<String>,
    contract: HashSet<String>,
}

/// Is `expr` this contract's own address -- `env.current_contract_address()`
/// or a local bound to it, behind any `&` / `.clone()`?
fn is_contract_address(expr: &ExpressionNode, aliases: &HashSet<String>) -> bool {
    match &expr.kind {
        ExpressionKind::Identifier(n) => aliases.contains(n),
        ExpressionKind::Reference { expression, .. } | ExpressionKind::Dereference(expression) => {
            is_contract_address(expression, aliases)
        }
        ExpressionKind::MethodCall {
            object,
            method,
            arguments,
        } => {
            (method == "current_contract_address" && arguments.is_empty())
                || (method == "clone"
                    && arguments.is_empty()
                    && is_contract_address(object, aliases))
        }
        _ => false,
    }
}

/// The SEP-41 calls, other than `transfer`, that move value on *this
/// contract's* authority. The token itself runs `require_auth` on the
/// address in the first argument (`from` for `burn`/`approve`, `spender`
/// for `transfer_from`/`burn_from`), so the call is a sink only when that
/// address is the contract: nobody signs for it, and the entrypoint's own
/// check is all that stands between a caller and the funds. With a user
/// address there the token enforces that user's signature, and it is not
/// reported. `mint(&to, &amount)` names no authorizer -- the token admin
/// signs, which is this contract wherever it issues the token -- so every
/// two-argument `.mint` is a sink.
fn token_sink(method: &str, arguments: &[ExpressionNode], aliases: &Aliases) -> Option<SinkKind> {
    let (kind, arity) = match method {
        "transfer_from" => (SinkKind::TransferFrom, 4),
        "burn" => (SinkKind::Burn, 2),
        "burn_from" => (SinkKind::Burn, 3),
        "approve" => (SinkKind::Approve, 4),
        "mint" => (SinkKind::Mint, 2),
        _ => return None,
    };
    if arguments.len() != arity {
        return None;
    }
    if kind != SinkKind::Mint && !is_contract_address(&arguments[0], &aliases.contract) {
        return None;
    }
    Some(kind)
}

fn walk_expr_for_sites(
    expr: &ExpressionNode,
    node: usize,
    line: usize,
    aliases: &Aliases,
    auth_calls: &mut Vec<AuthCall>,
    sinks: &mut Vec<Sink>,
) {
    if let ExpressionKind::MethodCall {
        object,
        method,
        arguments,
    } = &expr.kind
    {
        if method == "require_auth" || method == "require_auth_for_args" {
            auth_calls.push(AuthCall {
                node,
                line,
                subject: root_ident(object),
                address_text: render(object),
            });
        } else if SIG_VERIFY_METHODS.contains(&method.as_str()) {
            // A host signature check -- `env.crypto().ed25519_verify(key,
            // msg, sig)`, `secp256r1_verify` (WebAuthn P-256),
            // `secp256k1_verify` -- traps on an invalid signature, so
            // reaching a later write proves the key holder signed the
            // message. It authorizes no named `Address` (subject is the
            // public key, not a caller), so it guards for rule 001 without
            // standing in for a specific address in rule 002 (FP-PROOF,
            // docs/soroban-field-corpus.md).
            auth_calls.push(AuthCall {
                node,
                line,
                subject: None,
                address_text: method.clone(),
            });
        } else if method == "set" || method == "remove" {
            if is_storage_handle(object, &aliases.storage) {
                let kind = if method == "set" {
                    SinkKind::StorageSet
                } else {
                    SinkKind::StorageRemove
                };
                let (value, key) = if kind == SinkKind::StorageSet {
                    (
                        arguments.get(1).and_then(root_ident),
                        arguments.first().cloned(),
                    )
                } else {
                    (None, None)
                };
                sinks.push(Sink {
                    node,
                    line,
                    kind,
                    value,
                    key,
                    via: None,
                });
            }
        } else if (method == "update" || method == "try_update")
            && is_storage_handle(object, &aliases.storage)
        {
            sinks.push(Sink {
                node,
                line,
                kind: SinkKind::StorageUpdate,
                value: None,
                key: None,
                via: None,
            });
        } else if method == "transfer" {
            sinks.push(Sink {
                node,
                line,
                kind: SinkKind::Transfer,
                value: None,
                key: None,
                via: None,
            });
        } else if let Some(kind) = token_sink(method, arguments, aliases) {
            sinks.push(Sink {
                node,
                line,
                kind,
                value: None,
                key: None,
                via: None,
            });
        }
        walk_expr_for_sites(object, node, line, aliases, auth_calls, sinks);
        for a in arguments {
            walk_expr_for_sites(a, node, line, aliases, auth_calls, sinks);
        }
        return;
    }
    match &expr.kind {
        ExpressionKind::FieldAccess { object, .. } => {
            walk_expr_for_sites(object, node, line, aliases, auth_calls, sinks)
        }
        ExpressionKind::BinaryOp { op, lhs, rhs } => {
            walk_expr_for_sites(lhs, node, line, aliases, auth_calls, sinks);
            if op == "&&" || op == "||" {
                // The right side may not run: a sink there is still a
                // sink, but an authorization there guards nothing.
                let mut skipped = Vec::new();
                walk_expr_for_sites(rhs, node, line, aliases, &mut skipped, sinks);
            } else {
                walk_expr_for_sites(rhs, node, line, aliases, auth_calls, sinks);
            }
        }
        ExpressionKind::Assign { left, right } => {
            walk_expr_for_sites(left, node, line, aliases, auth_calls, sinks);
            walk_expr_for_sites(right, node, line, aliases, auth_calls, sinks);
        }
        ExpressionKind::Reference { expression, .. }
        | ExpressionKind::Dereference(expression)
        | ExpressionKind::Try(expression) => {
            walk_expr_for_sites(expression, node, line, aliases, auth_calls, sinks)
        }
        _ => {}
    }
}

/// Is `expr` a storage handle itself -- `env.storage()`, `.instance()`/
/// `.persistent()`/`.temporary()` on one, or a local bound to one -- as
/// opposed to any chain that merely *passes through* `.storage()`?
/// `env.storage().instance().get(..)` mentions storage but is a value read
/// out of it, and a `.set(..)` on that value is in memory only.
fn is_storage_handle(expr: &ExpressionNode, aliases: &HashSet<String>) -> bool {
    match &expr.kind {
        ExpressionKind::Identifier(name) => aliases.contains(name),
        ExpressionKind::MethodCall { object, method, .. } => match method.as_str() {
            "storage" => true,
            "instance" | "persistent" | "temporary" => is_storage_handle(object, aliases),
            _ => false,
        },
        ExpressionKind::Reference {
            expression: inner, ..
        } => is_storage_handle(inner, aliases),
        _ => false,
    }
}

/// Collects the whole `StatementNode`, not just its `kind`: the sink's
/// reported line comes from `StatementNode.line_number`, and discarding it
/// here was why every sink in a node reported the node's first line.
fn flatten_blocks<'a>(stmts: &'a [StatementNode], out: &mut Vec<&'a StatementNode>) {
    for s in stmts {
        match &s.kind {
            StatementKind::Block(inner) => flatten_blocks(inner, out),
            _ => out.push(s),
        }
    }
}

/// The local an IR expression is just another name for: `x`, `&x`, `*x`,
/// `x.clone()`. Mirrors `crate::syn_root_ident` on the raw tree.
fn root_ident(expr: &ExpressionNode) -> Option<String> {
    match &expr.kind {
        ExpressionKind::Identifier(n) => Some(n.clone()),
        ExpressionKind::Reference { expression, .. } | ExpressionKind::Dereference(expression) => {
            root_ident(expression)
        }
        ExpressionKind::MethodCall {
            object,
            method,
            arguments,
        } if method == "clone" && arguments.is_empty() => root_ident(object),
        _ => None,
    }
}

fn render(expr: &ExpressionNode) -> String {
    match &expr.kind {
        ExpressionKind::Identifier(n) => n.clone(),
        ExpressionKind::Literal(l) => l.clone(),
        ExpressionKind::FieldAccess { object, field } => format!("{}.{}", render(object), field),
        ExpressionKind::MethodCall {
            object,
            method,
            arguments,
        } => {
            let args: Vec<String> = arguments.iter().map(render).collect();
            format!("{}.{}({})", render(object), method, args.join(", "))
        }
        ExpressionKind::Reference { expression, .. } => format!("&{}", render(expression)),
        ExpressionKind::Dereference(i) => format!("*{}", render(i)),
        ExpressionKind::Try(i) => format!("{}?", render(i)),
        _ => "<expr>".to_string(),
    }
}

/// Set-avoiding variant of `rules::dominance::find_bypassing_path` -- that
/// function is untouched; this is its own BFS, local to the Soroban
/// module, that avoids an entire *set* of nodes instead of one.
pub(crate) fn find_bypassing_path_avoiding_set(
    cfg: &ControlFlowGraph,
    avoid_nodes: &HashSet<usize>,
    target_node: usize,
) -> Option<Vec<usize>> {
    let entry = cfg.entry_node;
    if avoid_nodes.contains(&entry) {
        return None;
    }
    bfs(cfg, avoid_nodes, entry, |n| n == target_node)
}

/// Is any of `targets` reachable from `start`, avoiding `avoid_nodes`?
/// Returns the path if so (used for the sink -> normal-exit leg).
pub(crate) fn reach_any_avoiding(
    cfg: &ControlFlowGraph,
    avoid_nodes: &HashSet<usize>,
    start: usize,
    targets: &[usize],
) -> Option<Vec<usize>> {
    if avoid_nodes.contains(&start) {
        return None;
    }
    let target_set: HashSet<usize> = targets.iter().copied().collect();
    bfs(cfg, avoid_nodes, start, |n| target_set.contains(&n))
}

fn bfs(
    cfg: &ControlFlowGraph,
    avoid_nodes: &HashSet<usize>,
    start: usize,
    is_target: impl Fn(usize) -> bool,
) -> Option<Vec<usize>> {
    // Tables indexed by node id (the builder numbers nodes 0, 1, 2, ..),
    // and each node's successors laid out in edge order: the search
    // visits nodes in the order a scan of `cfg.edges` per node would, and
    // so finds the same path, without the scan. That scan made every
    // search quadratic, and a function with a few thousand branches took
    // minutes.
    const NONE: usize = usize::MAX;
    let size = cfg
        .edges
        .iter()
        .map(|e| e.from.max(e.to))
        .max()
        .unwrap_or(0)
        .max(start)
        + 1;
    let mut first = vec![0usize; size + 1];
    for edge in &cfg.edges {
        first[edge.from + 1] += 1;
    }
    for node in 0..size {
        first[node + 1] += first[node];
    }
    let mut successors = vec![0usize; cfg.edges.len()];
    let mut fill = first.clone();
    for edge in &cfg.edges {
        successors[fill[edge.from]] = edge.to;
        fill[edge.from] += 1;
    }
    let mut blocked = vec![false; size];
    for &node in avoid_nodes {
        if node < size {
            blocked[node] = true;
        }
    }

    let mut came_from = vec![NONE; size];
    let mut visited = vec![false; size];
    let mut queue: VecDeque<usize> = VecDeque::new();
    visited[start] = true;
    queue.push_back(start);

    while let Some(node) = queue.pop_front() {
        if is_target(node) {
            let mut path = vec![node];
            let mut cur = node;
            while came_from[cur] != NONE {
                cur = came_from[cur];
                path.push(cur);
            }
            path.reverse();
            return Some(path);
        }
        for &next in &successors[first[node]..first[node + 1]] {
            if !blocked[next] && !visited[next] {
                visited[next] = true;
                came_from[next] = node;
                queue.push_back(next);
            }
        }
    }
    None
}
