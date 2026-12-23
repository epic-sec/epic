//! A mutator that edits Rust source as a token tree.
//!
//! Byte-level mutation of source text mostly produces files that do not
//! lex, which exercises the error path and nothing else. Here a mutant is
//! built from whole tokens and balanced groups -- statements deleted,
//! duplicated, moved, wrapped in control flow, spliced in from elsewhere,
//! identifiers swapped for the ones the analysis gives meaning to -- so
//! it usually still parses and reaches the CFG builder and the rules.
//! One mutation in five is left to libFuzzer's byte mutator, to keep the
//! malformed-input path covered too.

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};

/// xorshift64*; libFuzzer hands over a 32-bit seed per mutation.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u32) -> Self {
        Rng((seed as u64) << 1 | 1).warm()
    }
    fn warm(mut self) -> Self {
        for _ in 0..4 {
            self.next();
        }
        self
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

#[derive(Clone)]
enum Node {
    Leaf(TokenTree),
    Group(Delimiter, Vec<Node>),
}

fn to_nodes(ts: TokenStream) -> Vec<Node> {
    ts.into_iter()
        .map(|tt| match tt {
            TokenTree::Group(g) => Node::Group(g.delimiter(), to_nodes(g.stream())),
            other => Node::Leaf(other),
        })
        .collect()
}

fn parse(src: &str) -> Option<Vec<Node>> {
    src.parse::<TokenStream>().ok().map(to_nodes)
}

fn must_parse(src: &str) -> Vec<Node> {
    parse(src).unwrap_or_else(|| panic!("built-in snippet does not lex: {src}"))
}

/// Prints the tree back as source, one statement per line so that line
/// numbers in findings and witnesses stay meaningful.
fn render(nodes: &[Node], out: &mut String) {
    for node in nodes {
        match node {
            Node::Leaf(TokenTree::Punct(p)) => {
                out.push(p.as_char());
                if p.as_char() == ';' {
                    out.push('\n');
                } else if p.spacing() == Spacing::Alone {
                    out.push(' ');
                }
            }
            Node::Leaf(tt) => {
                out.push_str(&tt.to_string());
                out.push(' ');
            }
            Node::Group(delim, inner) => {
                let (open, close) = match delim {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::Brace => ("{\n", "}\n"),
                    Delimiter::None => ("", ""),
                };
                out.push_str(open);
                render(inner, out);
                out.push_str(close);
            }
        }
    }
}

fn to_source(nodes: &[Node]) -> String {
    let mut out = String::new();
    render(nodes, &mut out);
    out
}

/// The path (child indexes) of every token sequence in the tree: the root
/// and the inside of each group.
fn sequences(nodes: &[Node], here: &mut Vec<usize>, braces_only: bool, out: &mut Vec<Vec<usize>>) {
    for (i, node) in nodes.iter().enumerate() {
        if let Node::Group(delim, inner) = node {
            here.push(i);
            if !braces_only || *delim == Delimiter::Brace {
                out.push(here.clone());
            }
            sequences(inner, here, braces_only, out);
            here.pop();
        }
    }
}

fn seq_at<'a>(root: &'a mut Vec<Node>, path: &[usize]) -> &'a mut Vec<Node> {
    let mut cur = root;
    for &i in path {
        cur = match &mut cur[i] {
            Node::Group(_, inner) => inner,
            Node::Leaf(_) => unreachable!("path leads through a group"),
        };
    }
    cur
}

/// A random sequence, three times in four a `{ .. }` body.
fn pick_seq(root: &[Node], rng: &mut Rng) -> Vec<usize> {
    let mut paths = vec![Vec::new()];
    sequences(root, &mut Vec::new(), rng.below(4) != 0, &mut paths);
    rng.pick(&paths).clone()
}

/// Where a statement can start or end: both ends, after each `;`, and
/// after each `{ .. }`.
fn boundaries(seq: &[Node]) -> Vec<usize> {
    let mut at = vec![0];
    for (i, node) in seq.iter().enumerate() {
        let ends = match node {
            Node::Leaf(TokenTree::Punct(p)) => p.as_char() == ';' || p.as_char() == ',',
            Node::Group(delim, _) => *delim == Delimiter::Brace,
            _ => false,
        };
        if ends && i + 1 != seq.len() {
            at.push(i + 1);
        }
    }
    at.push(seq.len());
    at.dedup();
    at
}

/// A run of whole statements in `seq`, as a half-open range.
fn stmt_range(seq: &[Node], rng: &mut Rng) -> (usize, usize) {
    let at = boundaries(seq);
    let a = rng.below(at.len());
    let b = (a + 1 + rng.below(3)).min(at.len() - 1);
    (at[a.min(b)], at[b.max(a)])
}

const IDENTS: &[&str] = &[
    "env",
    "e",
    "Env",
    "storage",
    "instance",
    "persistent",
    "temporary",
    "set",
    "get",
    "remove",
    "update",
    "try_update",
    "has",
    "extend_ttl",
    "require_auth",
    "require_auth_for_args",
    "transfer",
    "transfer_from",
    "burn",
    "burn_from",
    "approve",
    "mint",
    "Address",
    "admin",
    "new_admin",
    "owner",
    "pending_admin",
    "nominee",
    "Self",
    "self",
    "current_contract_address",
    "token",
    "Client",
    "TokenClient",
    "DataKey",
    "Admin",
    "PendingAdmin",
    "Owner",
    "Minter",
    "unwrap",
    "unwrap_or_else",
    "map",
    "and_then",
    "ok_or",
    "for_each",
    "iter",
    "clone",
    "into",
    "contractimpl",
    "contract",
    "contracttype",
    "cfg",
    "test",
    "feature",
    "not",
    "any",
    "all",
    "target_family",
    "target_arch",
    "verify",
    "ed25519_verify",
    "crypto",
    "sha256",
    "root",
    "proof",
    "__constructor",
    "__check_auth",
    "only_owner",
    "only_admin",
    "when_not_paused",
    "helper",
    "require_admin",
    "write_admin",
    "pub",
    "fn",
    "impl",
    "mod",
    "let",
    "mut",
    "if",
    "else",
    "match",
    "loop",
    "while",
    "for",
    "in",
    "return",
    "break",
    "continue",
    "Ok",
    "Err",
    "Some",
    "None",
    "true",
    "false",
    "move",
    "async",
    "unsafe",
    "trait",
    "use",
    "crate",
    "super",
    "path",
    "testutils",
    "on",
    "off",
];

const LITERALS: &[&str] = &[
    "0",
    "1",
    "u32::MAX",
    "\"admin\"",
    "\"pending_admin\"",
    "\"testutils\"",
    "\"on\"",
    "\"off\"",
    "\"wasm\"",
    "\"wasm32\"",
    "\"\"",
    "'a'",
    "b\"x\"",
    "1.5",
    "0x10",
    "r#\"}\"#",
    "\"{\"",
    "\"lib.rs\"",
    "\"../src/lib.rs\"",
    "\"é\"",
];

const STMTS: &[&str] = &[
    "admin.require_auth();",
    "env.storage().instance().set(&DataKey::Admin, &new_admin);",
    "env.storage().persistent().remove(&key);",
    "env.storage().temporary().update(&key, |v| v.unwrap_or(0) + 1);",
    "let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();",
    "let s = env.storage().persistent(); s.set(&key, &value);",
    "token::Client::new(&env, &token).transfer(&env.current_contract_address(), &to, &amount);",
    "client.transfer_from(&env.current_contract_address(), &from, &to, &amount);",
    "client.mint(&to, &amount);",
    "client.burn(&env.current_contract_address(), &amount);",
    "client.approve(&env.current_contract_address(), &spender, &amount, &ttl);",
    "if amount > 0 { return; }",
    "if x { panic!(\"no\"); } else { }",
    "if a { } else if b { } else if c { } else { }",
    "let v = if c { a } else { b };",
    "let Some(x) = opt else { return; };",
    "let Ok(x) = res else { panic!() };",
    "match k { A => {} B => return, _ => panic!() }",
    "let r = match k { A => 1, B => { admin.require_auth(); 2 } _ => 3 };",
    "loop { break; }",
    "'outer: loop { loop { continue 'outer; } }",
    "while let Some(x) = it.next() { }",
    "for s in signers.iter() { s.require_auth(); }",
    "helper(&env);",
    "Self::helper(&env, &admin);",
    "require_admin(&env);",
    "let ok = require_admin(&env);",
    "return Err(Error::NotAuthorized);",
    "let f = |a: Address| { a.require_auth(); };",
    "(|| { admin.require_auth(); })();",
    "opt.map(|a| a.require_auth());",
    "items.iter().for_each(|i| { env.storage().instance().set(&i, &1); });",
    "admin.require_auth_for_args((amount,).into_val(&env));",
    "x?;",
    "let pending: Address = env.storage().instance().get(&DataKey::PendingAdmin).unwrap(); pending.require_auth();",
    "if new_admin != pending { return; }",
    "if a == b && { admin.require_auth(); true } { }",
    "if admin.require_auth() == () || c { }",
    "env.crypto().ed25519_verify(&pk, &msg, &sig);",
    "if !verify(&proof, &root) { panic!(); }",
    "let root: BytesN<32> = env.storage().instance().get(&DataKey::Root).unwrap(); if computed != root { panic!() }",
    "unsafe { }",
    "x = y;",
    "let _ = [0u8; 32];",
    "assert!(a == b);",
    "panic_with_error!(&env, Error::X);",
    "return;",
    "break;",
    "continue;",
    "break 'a value;",
    "let a = admin.clone(); a.require_auth();",
    "let (a, b) = (x, y);",
    "std::mem::drop(x);",
    "todo!();",
];

const ITEMS: &[&str] = &[
    "fn helper(env: &Env) { env.storage().instance().set(&1, &2); }",
    "fn require_admin(env: &Env) { let a: Address = env.storage().instance().get(&DataKey::Admin).unwrap(); a.require_auth(); }",
    "fn write_admin(env: &Env, who: &Address) { env.storage().instance().set(&DataKey::Admin, who); }",
    "#[contractimpl] impl C { pub fn f(env: Env, a: Address) { a.require_auth(); } }",
    "#[contractimpl] impl T for C { fn g(env: Env, new_admin: Address) { write_admin(&env, &new_admin); } }",
    "#[cfg(test)] mod t { fn helper() {} }",
    "#[cfg(feature = \"off\")]",
    "#[cfg(feature = \"on\")]",
    "#[cfg(all(test, not(any())))]",
    "#[cfg(not(target_family = \"wasm\"))]",
    "#[cfg(any(test, feature = \"testutils\"))]",
    "#[only_owner]",
    "mod m { pub fn h(env: &Env) { helper(env); } }",
    "impl C { fn helper(e: &Env) { Self::helper(e); } }",
    "pub fn __constructor(env: Env, admin: Address) { env.storage().instance().set(&DataKey::Admin, &admin); }",
    "pub fn __check_auth(env: Env) { }",
    "#![cfg(test)]",
    "#[path = \"lib.rs\"] mod again;",
    "mod other;",
    "pub fn accept(env: Env) { let pending: Address = env.storage().instance().get(&DataKey::PendingAdmin).unwrap(); pending.require_auth(); }",
];

/// `__R__` is replaced by the wrapped statements.
const WRAPS: &[&str] = &[
    "if cond { __R__ }",
    "if cond { __R__ } else { __R__ }",
    "if a { } else if b { __R__ }",
    "loop { __R__ }",
    "while c { __R__ }",
    "for i in 0..n { __R__ }",
    "match x { A => { __R__ } _ => { __R__ } }",
    "{ __R__ }",
    "(|| { __R__ })();",
    "opt.map(|v| { __R__ });",
    "let v = { __R__ };",
    "'l: { __R__ }",
    "unsafe { __R__ }",
    "if let Some(v) = o { __R__ }",
    "let Some(v) = o else { __R__ };",
    "fn inner(env: &Env) { __R__ }",
    "x.unwrap_or_else(|| { __R__ });",
    "#[contractimpl] impl W { pub fn w(env: Env, a: Address) { __R__ } }",
    "mod w { __R__ }",
    "let v = if c { __R__ } else { 0 };",
];

fn substitute(template: Vec<Node>, body: &[Node]) -> Vec<Node> {
    let mut out = Vec::new();
    for node in template {
        match node {
            Node::Leaf(TokenTree::Ident(id)) if id == "__R__" => out.extend(body.iter().cloned()),
            Node::Group(d, inner) => out.push(Node::Group(d, substitute(inner, body))),
            leaf => out.push(leaf),
        }
    }
    out
}

fn ident(name: &str) -> Vec<Node> {
    // Keywords and plain names alike: a failed lex just means no change.
    parse(name).unwrap_or_default()
}

/// The identifiers already in the file, so that a swap can aim a call at
/// one of the file's own functions or locals.
fn own_idents(nodes: &[Node], out: &mut Vec<String>) {
    for node in nodes {
        match node {
            Node::Leaf(TokenTree::Ident(id)) => out.push(id.to_string()),
            Node::Group(_, inner) => own_idents(inner, out),
            _ => {}
        }
    }
}

fn mutate_once(root: &mut Vec<Node>, rng: &mut Rng) {
    let path = pick_seq(root, rng);
    match rng.below(12) {
        // Delete statements.
        0 => {
            let seq = seq_at(root, &path);
            let (a, b) = stmt_range(seq, rng);
            seq.drain(a..b);
        }
        // Duplicate statements in place.
        1 => {
            let seq = seq_at(root, &path);
            let (a, b) = stmt_range(seq, rng);
            let copy: Vec<Node> = seq[a..b].to_vec();
            seq.splice(b..b, copy);
        }
        // Move statements elsewhere in the same body.
        2 => {
            let seq = seq_at(root, &path);
            let (a, b) = stmt_range(seq, rng);
            let moved: Vec<Node> = seq.drain(a..b).collect();
            let at = *rng.pick(&boundaries(seq));
            seq.splice(at..at, moved);
        }
        // Swap an identifier for a meaningful one, or one of the file's own.
        3 | 4 => {
            let mut own = Vec::new();
            own_idents(root, &mut own);
            let new = if !own.is_empty() && rng.below(2) == 0 {
                ident(rng.pick(&own))
            } else {
                ident(rng.pick(IDENTS))
            };
            let seq = seq_at(root, &path);
            let spots: Vec<usize> = (0..seq.len())
                .filter(|&i| matches!(seq[i], Node::Leaf(TokenTree::Ident(_))))
                .collect();
            if !spots.is_empty() {
                let at = *rng.pick(&spots);
                seq.splice(at..=at, new);
            }
        }
        // Insert a statement or an item.
        5 | 6 => {
            let text = if path.is_empty() || rng.below(4) == 0 {
                rng.pick(ITEMS)
            } else {
                rng.pick(STMTS)
            };
            let new = must_parse(text);
            let seq = seq_at(root, &path);
            let at = *rng.pick(&boundaries(seq));
            seq.splice(at..at, new);
        }
        // Wrap statements in control flow.
        7 | 8 => {
            let template = must_parse(rng.pick(WRAPS));
            let seq = seq_at(root, &path);
            let (a, b) = stmt_range(seq, rng);
            let body: Vec<Node> = seq[a..b].to_vec();
            seq.splice(a..b, substitute(template, &body));
        }
        // Copy statements from anywhere else in the file to here.
        9 => {
            let from = pick_seq(root, rng);
            let donor = seq_at(root, &from);
            let (a, b) = stmt_range(donor, rng);
            let copy: Vec<Node> = donor[a..b].to_vec();
            let seq = seq_at(root, &path);
            let at = *rng.pick(&boundaries(seq));
            seq.splice(at..at, copy);
        }
        // Swap a literal.
        10 => {
            let new = must_parse(rng.pick(LITERALS));
            let seq = seq_at(root, &path);
            let spots: Vec<usize> = (0..seq.len())
                .filter(|&i| matches!(seq[i], Node::Leaf(TokenTree::Literal(_))))
                .collect();
            if !spots.is_empty() {
                let at = *rng.pick(&spots);
                seq.splice(at..=at, new);
            }
        }
        // Drop or duplicate a single token: `!`, `?`, `&`, `else`, a `;`.
        _ => {
            let seq = seq_at(root, &path);
            if !seq.is_empty() {
                let at = rng.below(seq.len());
                if rng.below(2) == 0 {
                    seq.remove(at);
                } else {
                    let copy = seq[at].clone();
                    seq.insert(at, copy);
                }
            }
        }
    }
}

fn mutate_text(src: &str, rng: &mut Rng) -> Option<String> {
    let mut root = parse(src)?;
    for _ in 0..1 + rng.below(3) {
        mutate_once(&mut root, rng);
    }
    let text = to_source(&root);
    drop(root);
    forget_spans();
    Some(text)
}

/// proc-macro2 keeps the text of everything lexed on this thread, to
/// answer line-number queries. Over millions of mutations that is the
/// whole memory budget, so it is dropped once a mutant is back to text.
/// (Under `--cfg fuzzing` proc-macro2 keeps nothing.)
fn forget_spans() {
    #[cfg(not(fuzzing))]
    proc_macro2::extra::invalidate_current_thread_spans();
}

fn store(text: &str, data: &mut [u8], max_size: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    (bytes.len() <= max_size.min(data.len())).then(|| {
        data[..bytes.len()].copy_from_slice(bytes);
        bytes.len()
    })
}

/// The custom mutator for a single-file target. `fallback` is libFuzzer's
/// own byte mutator.
pub fn mutate(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    seed: u32,
    fallback: fn(&mut [u8], usize, usize) -> usize,
) -> usize {
    let mut rng = Rng::new(seed);
    if rng.below(5) != 0 {
        let mutant = std::str::from_utf8(&data[..size])
            .ok()
            .and_then(|src| mutate_text(src, &mut rng));
        if let Some(n) = mutant.and_then(|m| store(&m, data, max_size)) {
            return n;
        }
    }
    fallback(data, size, max_size)
}

const FILE_MARK: &str = "//@ ";

const PATHS: &[&str] = &[
    "src/lib.rs",
    "src/main.rs",
    "lib.rs",
    "src/other.rs",
    "src/other/mod.rs",
    "src/m.rs",
    "src/m/other.rs",
    "src/t.rs",
    "src/again.rs",
    "src/w.rs",
    "Cargo.toml",
    "src/Cargo.toml",
    "examples/x/src/lib.rs",
    "examples/x/Cargo.toml",
    "mock/src/lib.rs",
    "target/CACHEDIR.TAG",
    "target/package/c/src/lib.rs",
    ".hidden/src/lib.rs",
    "tests/it.rs",
    "src/target/mod.rs",
];

const MANIFESTS: &[&str] = &[
    "[package]\nname = \"c\"\n",
    "[package]\nname = \"c\"\n\n[features]\ndefault = [\"on\"]\non = []\noff = []\n",
    "[features]\ndefault = [\n  \"on\",\n  \"off\"\n]\n",
    "[features]\ndefault = [",
    "[workspace]\nmembers = [\"examples/x\"]\n",
    "[features]\ndefault = \"on\n",
];

/// The custom mutator for the multi-file target: mutate one file's source,
/// or add, drop, rename or re-manifest a file.
pub fn mutate_crate(
    data: &mut [u8],
    size: usize,
    max_size: usize,
    seed: u32,
    fallback: fn(&mut [u8], usize, usize) -> usize,
) -> usize {
    let mut rng = Rng::new(seed);
    let Ok(text) = std::str::from_utf8(&data[..size]) else {
        return fallback(data, size, max_size);
    };
    if rng.below(6) == 0 {
        return fallback(data, size, max_size);
    }
    // (path, body); the first entry is the unnamed `src/lib.rs`.
    let mut files: Vec<(Option<String>, String)> = Vec::new();
    let mut name = None;
    let mut body = String::new();
    for line in text.split_inclusive('\n') {
        if let Some(p) = line.strip_prefix(FILE_MARK) {
            files.push((name.take(), std::mem::take(&mut body)));
            name = Some(p.trim().to_string());
        } else {
            body.push_str(line);
        }
    }
    files.push((name, body));

    let which = rng.below(files.len());
    match rng.below(10) {
        0 => {
            let body = if rng.below(2) == 0 {
                to_source(&must_parse(rng.pick(ITEMS)))
            } else {
                files[which].1.clone()
            };
            files.push((Some(rng.pick(PATHS).to_string()), body));
        }
        1 if files.len() > 1 => {
            files.remove(which.max(1));
        }
        2 => files[which].0 = Some(rng.pick(PATHS).to_string()),
        3 => files.push((
            Some(
                if rng.below(3) == 0 {
                    "examples/x/Cargo.toml"
                } else {
                    "Cargo.toml"
                }
                .to_string(),
            ),
            rng.pick(MANIFESTS).to_string(),
        )),
        _ => {
            if let Some(m) = mutate_text(&files[which].1, &mut rng) {
                files[which].1 = m;
            }
        }
    }

    let mut out = String::new();
    for (i, (name, body)) in files.iter().enumerate() {
        // Only the leading `src/lib.rs` goes without a marker.
        if i > 0 || name.is_some() {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(FILE_MARK);
            out.push_str(name.as_deref().unwrap_or("src/lib.rs"));
            out.push('\n');
        }
        out.push_str(body);
    }
    match store(&out, data, max_size) {
        Some(n) => n,
        None => fallback(data, size, max_size),
    }
}

/// Custom crossover: statements from `b` land at a statement boundary of
/// `a`. Returns 0 (no output) when either input does not lex.
pub fn crossover(a: &[u8], b: &[u8], out: &mut [u8], seed: u32) -> usize {
    let mut rng = Rng::new(seed);
    let (Ok(a), Ok(b)) = (std::str::from_utf8(a), std::str::from_utf8(b)) else {
        return 0;
    };
    let (Some(mut root), Some(mut donor_root)) = (parse(a), parse(b)) else {
        return 0;
    };
    let from = pick_seq(&donor_root, &mut rng);
    let donor = seq_at(&mut donor_root, &from);
    let (lo, hi) = stmt_range(donor, &mut rng);
    let copy: Vec<Node> = donor[lo..hi].to_vec();
    let path = pick_seq(&root, &mut rng);
    let seq = seq_at(&mut root, &path);
    let at = *rng.pick(&boundaries(seq));
    seq.splice(at..at, copy);
    let text = to_source(&root);
    drop((root, donor_root));
    forget_spans();
    let max = out.len();
    store(&text, out, max).unwrap_or(0)
}

/// Crossover for the multi-file target: one file of `b` joins `a`. Token
/// crossover would drop the `//@` markers, which are comments to a lexer.
pub fn crossover_crate(a: &[u8], b: &[u8], out: &mut [u8], seed: u32) -> usize {
    let mut rng = Rng::new(seed);
    let (Ok(a), Ok(b)) = (std::str::from_utf8(a), std::str::from_utf8(b)) else {
        return 0;
    };
    let donors: Vec<&str> = b.split(FILE_MARK).collect();
    let donor = rng.pick(&donors);
    let mut text = a.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(FILE_MARK);
    if donors.len() == 1 || std::ptr::eq(*donor, donors[0]) {
        // `b`'s unnamed leading file: give it a path.
        text.push_str(rng.pick(PATHS));
        text.push('\n');
    }
    text.push_str(donor);
    let max = out.len();
    store(&text, out, max).unwrap_or(0)
}
