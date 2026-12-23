//! EPIC-SOROBAN-002: authorization on the wrong address.
//!
//! EPIC-SOROBAN-001 asks whether *any* `require_auth` guards a write. This
//! asks whether the *right* one does. A caller-supplied `Address` stored
//! into contract state must itself authorize, or the role it is installed
//! into changes hands without its holder ever proving control of it. The
//! canonical shape is `set_admin` authorizing the outgoing admin but never
//! `new_admin` (scout-audit's `missing-new-admin-auth`): one typo or one
//! wrong paste and admin control is gone for good.
//!
//! Scope, deliberately narrow:
//! - the address is an entrypoint parameter typed `Address`/`&Address`,
//!   stored as the *value* of a storage `.set`. A key alone is not a role
//!   assignment: crediting `to`'s balance needs no consent from `to`.
//! - the slot written is an admin slot: its key name has a token that is
//!   exactly `admin`, `owner`, `gov`, `governor`, `governance` or
//!   `authority`, with only a neutral qualifier (`new`, `pending`,
//!   `contract`, ..) in front (`DataKey::Admin`, `DataKey::NewOwner`,
//!   `CONTRACT_OWNER`). `MintAuthority` or `FeeOwner` name a sub-role and
//!   are not admin slots. A third-party role grant -- the admin
//!   installing a minter -- changes someone else's role, not the
//!   authorizer's, and is not reported. A key that cannot be read makes the
//!   finding INCONCLUSIVE.
//! - followed through `let` aliases (`let c: Address = new_admin.clone()`)
//!   and one hop into a same-crate helper (free fn or `Self::f`) that
//!   stores or authorizes the parameter it was handed.
//! - reported only when *some* other authorization guards the write. With
//!   none at all it is 001's finding, and is not reported twice.
//!
//! An authorization of the address that the CFG cannot place -- inside a
//! closure or loop body, or in a call that could not be followed -- makes
//! the finding INCONCLUSIVE, never a guess in either direction.

use crate::analysis::{
    find_bypassing_path_avoiding_set, finish, normal_exits, reach_any_avoiding, scan_nodes,
    witness, AuthCall, SinkKind,
};
use crate::cfg_builder::{CallPath, HelperCallSite, SorobanCfgBuilder};
use crate::{pat_ident_name, syn_root_ident, Helper, HelperIndex, SorobanEntrypoint};
use epic_core::ast::{ExpressionKind, ExpressionNode};
use epic_core::cfg::{ControlFlowGraph, FactConfidence, SymbolId};
use epic_core::findings::{FindingLocation, RuleDiagnostic, RuleSeverity, Witness, WitnessCheck};
use std::collections::{BTreeMap, HashMap, HashSet};
use syn::visit::Visit;

pub(crate) const RULE_ID: &str = "EPIC-SOROBAN-002";

/// `let` aliases, each resolved to the name at the end of its chain:
/// `let a = b.clone(); let c = &a;` maps both `a` and `c` to `b`.
///
/// ponytail: flow-insensitive and name-keyed, so a later shadowing `let`
/// rebinds the name for the whole body. Upgrade to per-statement scopes if
/// shadowed address parameters turn up in practice.
fn alias_roots(stmts: &[syn::Stmt]) -> HashMap<String, String> {
    struct V(HashMap<String, String>);
    impl<'ast> Visit<'ast> for V {
        fn visit_local(&mut self, l: &'ast syn::Local) {
            if let (Some(name), Some(init)) = (pat_ident_name(&l.pat), &l.init) {
                if let Some(src) = syn_root_ident(&init.expr) {
                    let root = self.0.get(&src).cloned().unwrap_or(src);
                    if root != name {
                        self.0.insert(name, root);
                    }
                }
            }
            syn::visit::visit_local(self, l);
        }
    }
    let mut v = V(HashMap::new());
    for s in stmts {
        v.visit_stmt(s);
    }
    v.0
}

fn root<'a>(aliases: &'a HashMap<String, String>, name: &'a str) -> &'a str {
    aliases.get(name).map_or(name, String::as_str)
}

/// Every `x.require_auth()`/`.require_auth_for_args(..)` in the raw body,
/// counted per root name -- closures and loop bodies included, which the
/// CFG scan does not see. More here than in the CFG means an authorization
/// exists somewhere its reachability cannot be judged.
fn raw_auth_counts(
    stmts: &[syn::Stmt],
    aliases: &HashMap<String, String>,
) -> HashMap<String, usize> {
    struct V<'a> {
        aliases: &'a HashMap<String, String>,
        counts: HashMap<String, usize>,
    }
    impl<'ast> Visit<'ast> for V<'_> {
        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            if m.method == "require_auth" || m.method == "require_auth_for_args" {
                if let Some(r) = syn_root_ident(&m.receiver) {
                    *self
                        .counts
                        .entry(root(self.aliases, &r).to_string())
                        .or_default() += 1;
                }
            }
            syn::visit::visit_expr_method_call(self, m);
        }
    }
    let mut v = V {
        aliases,
        counts: HashMap::new(),
    };
    for s in stmts {
        v.visit_stmt(s);
    }
    v.counts
}

/// How many `require_auth` calls the CFG scan placed on `who`.
fn auth_count_for(auths: &[AuthCall], aliases: &HashMap<String, String>, who: &str) -> usize {
    auths
        .iter()
        .filter(|a| a.subject.as_deref().map(|s| root(aliases, s)) == Some(who))
        .count()
}

/// Is some authorization of `who` inside code that may not run (a closure
/// body, a macro's arguments)?
fn in_may_run(
    b: &SorobanCfgBuilder,
    auths: &[AuthCall],
    aliases: &HashMap<String, String>,
    who: &str,
) -> bool {
    auth_nodes_for(auths, aliases, who)
        .iter()
        .any(|&n| b.may_run_regions.iter().any(|r| r.holds(n)))
}

fn auth_nodes_for(
    auths: &[AuthCall],
    aliases: &HashMap<String, String>,
    who: &str,
) -> HashSet<usize> {
    auths
        .iter()
        .filter(|a| a.subject.as_deref().map(|s| root(aliases, s)) == Some(who))
        .map(|a| a.node)
        .collect()
}

/// Is there an entry -> `sink` -> normal-exit route avoiding `avoid`?
fn bypass(
    graph: &ControlFlowGraph,
    avoid: &HashSet<usize>,
    sink: usize,
    exits: &[usize],
) -> Option<(Vec<usize>, Vec<usize>)> {
    let to_sink = find_bypassing_path_avoiding_set(graph, avoid, sink)?;
    let to_exit = reach_any_avoiding(graph, avoid, sink, exits)?;
    Some((to_sink, to_exit))
}

/// A token transfer or mint: the recipient never signs, under SEP-41 and
/// every Soroban NFT standard, so storing them unauthorized is the design,
/// not a role handoff. `Owner` in such a contract is the holder slot
/// (FP-002-HOLDER, docs/soroban-field-corpus.md). Exact names, so an
/// admin handoff like `transfer_ownership` is still checked.
///
/// ponytail: matched on the entrypoint name; a token interface under other
/// names is still checked. Detect a token contract (`balance`/`owner_of`
/// entrypoints) if that turns up.
fn moves_a_token(name: &str) -> bool {
    matches!(name, "transfer" | "transfer_from" | "mint") || name.starts_with("mint_")
}

/// Which kind of slot a storage key names.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KeyRole {
    /// Some other slot: a balance, a minter, a config.
    Other,
    /// Not readable here (an inline macro, a tuple key, ..).
    Unknown,
    /// A pending admin/owner slot (`PendingAdmin`): step 1 of a two-step
    /// handover, whose nominee authorizes only when it accepts.
    Nomination,
    /// An admin/owner slot.
    Role,
}

/// Tokens that name an admin slot.
const ROLE_WORDS: &[&str] = &[
    "admin",
    "owner",
    "gov",
    "governor",
    "governance",
    "authority",
];

/// Qualifiers that may stand in front of a role token without turning it
/// into a sub-role: `NewOwner`, `PendingAdmin`, `CONTRACT_OWNER`. Any other
/// token in front scopes the role to something else -- `MintAuthority`,
/// `FeeOwner`, `PoolAdmin` -- and the key is not the contract's admin slot.
const NEUTRAL_QUALIFIERS: &[&str] = &[
    "new",
    "pending",
    "proposed",
    "nominated",
    "nominee",
    "candidate",
    "current",
    "contract",
];

/// Qualifiers that make an admin slot a nomination: the address is held
/// until it accepts, so storing it is not yet a role change.
pub(crate) const NOMINATION_WORDS: &[&str] =
    &["pending", "proposed", "nominated", "nominee", "candidate"];

/// `names_role`, telling a nomination slot (`PendingAdmin`) from the
/// admin slot itself.
fn slot_role(name: &str) -> KeyRole {
    if !names_role(name) {
        return KeyRole::Other;
    }
    let nominated = name_tokens(name)
        .iter()
        .take_while(|t| !ROLE_WORDS.contains(&t.as_str()))
        .any(|t| NOMINATION_WORDS.contains(&t.as_str()));
    if nominated {
        KeyRole::Nomination
    } else {
        KeyRole::Role
    }
}

/// Splits a key name into lowercase tokens on `_`, `::`, any other
/// non-alphanumeric, and CamelCase boundaries (`MintAuthority` -> `mint`,
/// `authority`; `XMLAdmin` -> `xml`, `admin`; `CONTRACT_OWNER` ->
/// `contract`, `owner`).
fn name_tokens(name: &str) -> Vec<String> {
    let chars: Vec<char> = name.chars().collect();
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if c.is_uppercase() && !cur.is_empty() {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_lower) {
                tokens.push(std::mem::take(&mut cur));
            }
        }
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Does this key name the contract's admin slot? A token must be exactly a
/// `ROLE_WORDS` entry, with only `NEUTRAL_QUALIFIERS` in front of it.
///
/// ponytail: a name match on the key, not a model of which slot holds
/// whose authority. It is what separates `set_admin` from `set_minter`
/// when the outgoing holder is read through a helper (`read_administrator`)
/// and written through another (`write_administrator`). A role named
/// outside `ROLE_WORDS`, or behind an unlisted neutral qualifier, is
/// missed; upgrade to tracking the key the authorizer was read from if
/// that turns up in practice.
fn names_role(name: &str) -> bool {
    let tokens = name_tokens(name);
    let Some(i) = tokens.iter().position(|t| ROLE_WORDS.contains(&t.as_str())) else {
        return false;
    };
    tokens[..i]
        .iter()
        .all(|t| NEUTRAL_QUALIFIERS.contains(&t.as_str()))
}

/// Classifies a key: its own path's last segment (`DataKey::Admin`,
/// `OWNER`), a variant constructor (`DataKey::Owner(x)`, by the variant,
/// not its argument), a string literal argument (`Symbol::new(&env,
/// "admin")`), or -- for a local -- what it was bound to.
fn key_role(key: &ExpressionNode, key_lets: &HashMap<String, &syn::Expr>) -> KeyRole {
    match &key.kind {
        ExpressionKind::Reference { expression, .. } | ExpressionKind::Dereference(expression) => {
            key_role(expression, key_lets)
        }
        ExpressionKind::Identifier(name) => match key_lets.get(name) {
            Some(init) => syn_key_role(init),
            None => slot_role(name.rsplit("::").next().unwrap_or(name)),
        },
        ExpressionKind::Literal(l) => slot_role(l),
        ExpressionKind::MethodCall {
            method, arguments, ..
        } => std::iter::once(slot_role(method.rsplit("::").next().unwrap_or(method)))
            .chain(arguments.iter().map(|a| match &a.kind {
                ExpressionKind::Literal(l) => slot_role(l),
                _ => KeyRole::Other,
            }))
            .max()
            .unwrap_or(KeyRole::Other),
        _ => KeyRole::Unknown,
    }
}

/// `key_role` on the raw tree, for a key bound to a local.
fn syn_key_role(expr: &syn::Expr) -> KeyRole {
    let last = |p: &syn::Path| {
        p.segments
            .last()
            .map_or(KeyRole::Other, |s| slot_role(&s.ident.to_string()))
    };
    let lit = |e: &syn::Expr| match e {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) => slot_role(&s.value()),
        _ => KeyRole::Other,
    };
    match expr {
        syn::Expr::Reference(r) => syn_key_role(&r.expr),
        syn::Expr::Paren(p) => syn_key_role(&p.expr),
        syn::Expr::Path(p) => last(&p.path),
        syn::Expr::Lit(_) => lit(expr),
        syn::Expr::Call(c) => {
            let func = match &*c.func {
                syn::Expr::Path(p) => last(&p.path),
                _ => KeyRole::Other,
            };
            c.args
                .iter()
                .map(lit)
                .chain([func])
                .max()
                .unwrap_or(KeyRole::Other)
        }
        syn::Expr::Macro(m) => slot_role(&m.mac.tokens.to_string()),
        _ => KeyRole::Unknown,
    }
}

/// Top-level `let NAME = <init>;` in a body, for resolving a local key.
fn let_inits(stmts: &[syn::Stmt]) -> HashMap<String, &syn::Expr> {
    stmts
        .iter()
        .filter_map(|s| match s {
            syn::Stmt::Local(l) => Some((pat_ident_name(&l.pat)?, &*l.init.as_ref()?.expr)),
            _ => None,
        })
        .collect()
}

/// What a one-hop helper does with each of its parameters.
struct Summary {
    /// Every completing path through it authorizes something.
    guards: bool,
    /// Per parameter: every completing path authorizes it.
    authorizes: Vec<bool>,
    /// Per parameter: some completing path stores it unauthorized, and the
    /// most role-like slot it lands in.
    writes: Vec<Option<KeyRole>>,
    /// Per parameter: its authorization cannot be judged here -- it is
    /// handed one hop further, or authorized where the CFG cannot place it.
    uncertain: Vec<bool>,
}

fn summarize(h: &Helper, free_names: &std::rc::Rc<HashSet<String>>) -> Summary {
    let mut b = SorobanCfgBuilder::new(free_names.clone());
    finish(&mut b, &h.stmts);
    let graph = &b.graph;
    let exits = normal_exits(&b);
    let aliases = alias_roots(&h.stmts);
    let raw = raw_auth_counts(&h.stmts, &aliases);
    let (auths, sinks) = scan_nodes(graph);
    let key_lets = let_inits(&h.stmts);
    // A helper that never completes authorizes nothing and exposes nothing.
    let always = |avoid: &HashSet<usize>| {
        !exits.is_empty() && reach_any_avoiding(graph, avoid, graph.entry_node, &exits).is_none()
    };

    let all_auth: HashSet<usize> = auths.iter().map(|a| a.node).collect();
    let mut s = Summary {
        guards: always(&all_auth),
        authorizes: Vec::new(),
        writes: Vec::new(),
        uncertain: Vec::new(),
    };
    for p in &h.params {
        let Some(p) = p.as_deref() else {
            s.authorizes.push(false);
            s.writes.push(None);
            s.uncertain.push(false);
            continue;
        };
        let p_auth = auth_nodes_for(&auths, &aliases, p);
        s.authorizes.push(always(&p_auth));
        s.writes.push(
            sinks
                .iter()
                .filter(|k| {
                    k.kind == SinkKind::StorageSet
                        && k.value.as_deref().map(|v| root(&aliases, v)) == Some(p)
                        && bypass(graph, &p_auth, k.node, &exits).is_some()
                })
                .map(|k| {
                    k.key
                        .as_ref()
                        .map_or(KeyRole::Unknown, |key| key_role(key, &key_lets))
                })
                .max(),
        );
        let passed_on = b
            .calls
            .iter()
            .any(|c| c.args.iter().flatten().any(|a| root(&aliases, a) == p));
        let unplaced = raw.get(p).copied().unwrap_or(0) > auth_count_for(&auths, &aliases, p)
            || in_may_run(&b, &auths, &aliases, p);
        s.uncertain.push(passed_on || unplaced);
    }
    s
}

/// A storage write of an address parameter, direct or through a helper.
struct Write<'a> {
    node: usize,
    line: usize,
    param: &'a str,
    kind: SinkKind,
    role: KeyRole,
    via: Option<String>,
}

pub(crate) fn analyze_entrypoint(
    ep: &SorobanEntrypoint,
    free: &HelperIndex,
    assoc: &HelperIndex,
) -> Vec<RuleDiagnostic> {
    // `__constructor` runs once at deployment (leak #15); its writes are
    // 001's deploy-time INFO, not a role change anyone can trigger later.
    // `#[only_owner]` and friends inject an owner/role auth the source never
    // shows, so EPIC cannot reason about which address they authorize
    // (FP-MACRO); don't guess a wrong-address finding against an invisible
    // check.
    if ep.is_constructor
        || ep.off_by_default.is_some()
        || ep.macro_guarded
        || ep.address_params.is_empty()
        || moves_a_token(&ep.name)
    {
        return Vec::new();
    }
    let free_names = free.names();
    let assoc_names = assoc.names();
    let mut b = SorobanCfgBuilder::new(free_names.clone());
    finish(&mut b, &ep.stmts);
    let graph = &b.graph;
    let exits = normal_exits(&b);
    let aliases = alias_roots(&ep.stmts);
    let raw = raw_auth_counts(&ep.stmts, &aliases);
    let (auths, sinks) = scan_nodes(graph);
    let key_lets = let_inits(&ep.stmts);
    let param_of = |name: &str| -> Option<&str> {
        let r = root(&aliases, name);
        ep.address_params
            .iter()
            .find(|p| *p == r)
            .map(String::as_str)
    };

    let mut any_auth: HashSet<usize> = auths.iter().map(|a| a.node).collect();
    let mut p_auth: HashMap<&str, HashSet<usize>> = HashMap::new();
    let mut uncertain: HashMap<&str, BTreeMap<usize, String>> = HashMap::new();
    let mut writes: Vec<Write> = sinks
        .iter()
        .filter(|s| s.kind == SinkKind::StorageSet)
        .filter_map(|s| {
            Some(Write {
                node: s.node,
                line: s.line,
                param: param_of(s.value.as_deref()?)?,
                kind: s.kind,
                role: s
                    .key
                    .as_ref()
                    .map_or(KeyRole::Unknown, |k| key_role(k, &key_lets)),
                via: None,
            })
        })
        .collect();

    let mut summaries: HashMap<(CallPath, &str), Option<Summary>> = HashMap::new();
    for site in &b.calls {
        let HelperCallSite {
            node,
            line,
            name,
            path,
            conditional,
            args,
            ..
        } = site;
        let helper = match path {
            CallPath::Free => free.resolve(name),
            CallPath::SelfAssoc => assoc.resolve(name),
            // `Type::f` names some type; binding it to a same-named fn of
            // this contract by bare name would be a guess.
            CallPath::TypeAssoc => None,
        };
        let summary = summaries
            .entry((*path, name.as_str()))
            .or_insert_with(|| helper.map(|h| summarize(h, &free_names)))
            .as_ref();
        if !conditional && summary.is_some_and(|s| s.guards) {
            any_auth.insert(*node);
        }
        for (i, arg) in args.iter().enumerate() {
            let Some(param) = arg.as_deref().and_then(param_of) else {
                continue;
            };
            let could_authorize = match summary {
                Some(s) => {
                    if let Some(Some(role)) = s.writes.get(i) {
                        writes.push(Write {
                            node: *node,
                            line: *line,
                            param,
                            kind: SinkKind::StorageSet,
                            role: *role,
                            via: Some(name.clone()),
                        });
                    }
                    if s.authorizes.get(i) == Some(&true) && !conditional {
                        p_auth.entry(param).or_default().insert(*node);
                        any_auth.insert(*node);
                        false
                    } else {
                        s.authorizes.get(i) == Some(&true) || s.uncertain.get(i) == Some(&true)
                    }
                }
                None => match path {
                    CallPath::Free | CallPath::SelfAssoc => true,
                    // Only worth doubting if this crate has an associated
                    // fn of that name at all.
                    CallPath::TypeAssoc => assoc_names.contains(name),
                },
            };
            if could_authorize {
                uncertain.entry(param).or_default().insert(
                    *node,
                    format!("`{param}` is passed to `{name}` at line {line}, which could not be followed to confirm whether it always authorizes it"),
                );
            }
        }
    }

    let mut seen: HashSet<(usize, &str)> = HashSet::new();
    let mut diagnostics = Vec::new();
    for w in &writes {
        // A third-party grant: the authorizer's own slot is untouched. A
        // nomination, in a crate where the nominee later authorizes its own
        // acceptance, is step 1 of a two-step handover (FP-TWOSTEP).
        let handover = w.role == KeyRole::Nomination && ep.accepts_nomination;
        if w.role == KeyRole::Other || handover || !seen.insert((w.line, w.param)) {
            continue;
        }
        // No authorization of anyone on some route: 001's finding.
        if bypass(graph, &any_auth, w.node, &exits).is_some() {
            continue;
        }
        let mut own = auth_nodes_for(&auths, &aliases, w.param);
        own.extend(p_auth.get(w.param).into_iter().flatten());
        if bypass(graph, &own, w.node, &exits).is_none() {
            continue;
        }
        let doubts = uncertain.get(w.param);
        let mut avoid = own.clone();
        avoid.extend(doubts.into_iter().flat_map(|d| d.keys()));
        let strict = bypass(graph, &avoid, w.node, &exits);
        let unplaced = raw.get(w.param).copied().unwrap_or(0)
            > auth_count_for(&auths, &aliases, w.param)
            || in_may_run(&b, &auths, &aliases, w.param);

        let reason = if w.role == KeyRole::Unknown {
            Some(format!("the storage key `{}` is written to could not be read, so whether this replaces an admin/owner slot or grants a third-party role cannot be told", w.param))
        } else if unplaced {
            Some(format!("`{}.require_auth()` sits inside a closure or macro argument, so whether it always runs cannot be confirmed", w.param))
        } else if strict.is_none() {
            doubts.and_then(|d| d.values().next().cloned())
        } else {
            None
        };
        let nearest_other = auths
            .iter()
            .filter(|a| a.subject.as_deref().map(|s| root(&aliases, s)) != Some(w.param))
            .min_by_key(|a| a.line.abs_diff(w.line));
        // The check that was found, and why it does not count: it
        // authorizes someone else.
        let check = WitnessCheck {
            line: nearest_other.map_or(w.line, |a| a.line),
            text: match nearest_other {
                Some(a) if !a.address_text.contains("<expr>") => format!(
                    "require_auth at line {} is on `{}`, not on `{}`",
                    a.line, a.address_text, w.param
                ),
                Some(a) => format!(
                    "require_auth at line {} is on a different address, not on `{}`",
                    a.line, w.param
                ),
                None => format!(
                    "the authorization on this path is of a different address, not `{}`",
                    w.param
                ),
            },
        };
        let (confidence, witness): (FactConfidence, Option<Witness>) = match (&reason, strict) {
            (None, Some((to_sink, to_exit))) => (
                FactConfidence::Asserted,
                Some(Witness {
                    check: Some(check),
                    ..witness(graph, &to_sink, &to_exit)
                }),
            ),
            _ => (FactConfidence::Inconclusive, None),
        };

        let other = nearest_other
            .map(|a| {
                // The IR has no form for a plain call, so an authorizer
                // like `Self::admin(env)` renders with `<expr>` in it.
                if a.address_text.contains("<expr>") {
                    format!(
                        "the `require_auth` guarding it (line {}) is on a different address",
                        a.line
                    )
                } else {
                    format!(
                        "the `require_auth` guarding it is on `{}` (line {})",
                        a.address_text, a.line
                    )
                }
            })
            .unwrap_or_else(|| {
                "the only authorization guarding it is of a different address".to_string()
            });
        let via = w
            .via
            .as_ref()
            .map(|h| format!(" through `{h}`"))
            .unwrap_or_default();
        let suffix = reason
            .map(|r| format!(" INCONCLUSIVE: {r}."))
            .unwrap_or_default();
        diagnostics.push(RuleDiagnostic {
            rule_id: RULE_ID.to_string(),
            severity: RuleSeverity::Medium,
            message: format!(
                "{} in `{}` stores caller-supplied address `{}`{via}, but `{}` never authorizes on this path: {other}. The role or record it lands in changes hands without the new holder proving control of it.{suffix}",
                w.kind.label(),
                ep.name,
                w.param,
                w.param,
            ),
            location: FindingLocation {
                file: ep.file_path.clone(),
                line: w.line,
                column: 0,
                node_id: w.node,
                statement_index: None,
            },
            confidence,
            target_symbol: SymbolId(0),
            witness,
        });
    }
    diagnostics
}

#[cfg(test)]
mod tests {
    use super::{names_role, slot_role, KeyRole};

    #[test]
    fn admin_slot_names() {
        for yes in [
            "Admin",
            "admin",
            "OWNER",
            "Owner",
            "NewOwner",
            "PendingAdmin",
            "CONTRACT_OWNER",
            "Gov",
            "GOVERNOR",
            "Governance",
            "Authority",
            "\"admin\"",
            "AdminList",
        ] {
            assert!(names_role(yes), "{yes} should be an admin slot");
        }
        for no in [
            "MintAuthority",
            "FeeOwner",
            "PoolAdmin",
            "Minter",
            "Administrator",
            "Governed",
            "Balance",
            "key",
            "XMLAdmin",
        ] {
            assert!(!names_role(no), "{no} should not be an admin slot");
        }
        for nom in [
            "PendingAdmin",
            "PROPOSED_OWNER",
            "NomineeGov",
            "candidate_admin",
        ] {
            assert!(
                slot_role(nom) == KeyRole::Nomination,
                "{nom} is a nomination"
            );
        }
        for role in ["Admin", "NewOwner", "CurrentAdmin", "AdminPending"] {
            assert!(
                slot_role(role) == KeyRole::Role,
                "{role} is the slot itself"
            );
        }
    }
}
