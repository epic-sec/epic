use crate::callgraph::build_call_graph;
use crate::guard_summary::SummaryComputer;
use crate::interprocedural_guards::extract_interprocedural_guards;
use crate::rules::{AnalysisContext, ProgramMetadata, RuleDiagnostic, RuleEngine};
use crate::workspace::Workspace;
use epic_core::ast::ParameterNode;
use epic_core::cfg::guards::{
    extract_guards_from_accounts_struct, extract_imperative_checks_ir, FactProvenance, GuardFact,
    InstructionAnalysisContext, SymbolId,
};
use epic_core::cfg::ssa::SSAComputer;
use epic_core::cfg::CFGBuilder;
use epic_core::types::{StructDef, TypeDef, TypeRef, TypeRegistry};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use syn::visit::Visit;
use walkdir::WalkDir;

// Function to extract context generic parameter (accounts struct name)
pub fn extract_context_struct_name(type_ref: &TypeRef) -> Option<String> {
    match type_ref {
        TypeRef::Custom(name) => {
            if name.starts_with("Context<") && name.ends_with('>') {
                let inner = &name["Context<".len()..name.len() - 1];
                let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
                if let Some(last) = parts.last() {
                    if !last.starts_with('\'') {
                        return Some(last.to_string());
                    }
                }
            }
            if let Some(start_idx) = name.find("Context<") {
                let rest = &name[start_idx + "Context<".len()..];
                if let Some(end_idx) = rest.find('>') {
                    let inner = &rest[..end_idx];
                    let parts: Vec<&str> = inner.split(',').map(|s| s.trim()).collect();
                    if let Some(last) = parts.last() {
                        if !last.starts_with('\'') {
                            return Some(last.to_string());
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

// Struct to represent raw parsed functions for instructions
pub struct RawFunction {
    pub name: String,
    pub file_path: String,
    pub signature: Vec<ParameterNode>,
    pub stmts: Vec<syn::Stmt>,
    pub context_var_name: String,
    pub context_struct_name: String,
    pub program_name: String,
    pub module_path: Vec<String>,
    /// The bare name of the type this function is defined on, for a method
    /// inside an inherent `impl <Type> { .. }` block — `None` for a free
    /// function, or a method inside a *trait* impl. What `Context<Self>`
    /// actually means (`impl ProgramConfigInit { fn handler(ctx: Context<Self>, ..) }`
    /// -> `Some("ProgramConfigInit")`), which `context_struct_name` alone
    /// can't express — it's the literal string `"Self"` in that case.
    pub impl_type: Option<String>,
}

// Visitor to extract raw functions from syn AST
pub struct RawFunctionVisitor {
    pub file_path: String,
    pub program_name: String,
    pub module_path: Vec<String>,
    pub functions: Vec<RawFunction>,
    /// Set while visiting the body of an inherent `impl <Type> { .. }`
    /// block; mirrors `callgraph.rs::DefinitionVisitor`'s field of the same
    /// name exactly, since both visitors need the identical answer to the
    /// identical question.
    current_impl_type: Option<String>,
}

impl<'ast> Visit<'ast> for RawFunctionVisitor {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        if let Some(raw_fn) = self.process_fn(&i.sig, &i.block.stmts) {
            self.functions.push(raw_fn);
        }
        syn::visit::visit_item_fn(self, i);
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let outer = self.current_impl_type.take();
        self.current_impl_type = crate::callgraph::inherent_impl_type_name(i);
        syn::visit::visit_item_impl(self, i);
        self.current_impl_type = outer;
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        if let Some(raw_fn) = self.process_fn(&i.sig, &i.block.stmts) {
            self.functions.push(raw_fn);
        }
        syn::visit::visit_impl_item_fn(self, i);
    }
}

fn get_context_generic_type(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(type_path) = ty {
        if let Some(segment) = type_path.path.segments.last() {
            if segment.ident == "Context" {
                if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                    // Find the last argument that is a Type
                    for arg in args.args.iter().rev() {
                        if let syn::GenericArgument::Type(inner_ty) = arg {
                            if let syn::Type::Path(inner_path) = inner_ty {
                                if let Some(last_seg) = inner_path.path.segments.last() {
                                    return Some(last_seg.ident.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

impl RawFunctionVisitor {
    fn process_fn(&self, sig: &syn::Signature, stmts: &[syn::Stmt]) -> Option<RawFunction> {
        let fn_name = sig.ident.to_string();
        let mut signature = Vec::new();
        let mut context_param = None;

        for input in &sig.inputs {
            if let syn::FnArg::Typed(pat_type) = input {
                if let syn::Pat::Ident(pat_ident) = &*pat_type.pat {
                    let param_name = pat_ident.ident.to_string();
                    let type_ref = crate::workspace::parse_type(&pat_type.ty);
                    signature.push(ParameterNode {
                        name: param_name.clone(),
                        type_ref: type_ref.clone(),
                    });

                    if let Some(struct_name) = get_context_generic_type(&pat_type.ty) {
                        context_param = Some((param_name, struct_name));
                    }
                }
            }
        }

        if let Some((context_var_name, context_struct_name)) = context_param {
            Some(RawFunction {
                name: fn_name,
                file_path: self.file_path.clone(),
                signature,
                stmts: stmts.to_vec(),
                context_var_name,
                context_struct_name,
                program_name: self.program_name.clone(),
                module_path: self.module_path.clone(),
                impl_type: self.current_impl_type.clone(),
            })
        } else {
            None
        }
    }
}

/// Look up an Anchor Accounts struct by name with the caller's full module context.
///
/// Returns `(&abs_path, &StructDef)` so callers can use `abs_path` as a cache key.
///
/// Search strategy (deterministic):
/// 1. Exact absolute-path lookup: `program_name::module_path[0]::...::name`
/// 2. Sorted suffix scan: collect all `(abs_path, StructDef)` entries whose key ends
///    with `::name` or equals `name`, sort them, then return the first.
///    Sorting makes the fallback fully deterministic regardless of HashMap order.
pub fn find_struct_by_name<'a>(
    registry: &'a TypeRegistry,
    program_name: &str,
    module_path: &[String],
    name: &str,
) -> Option<(&'a String, &'a StructDef)> {
    // 1. Try exact match using full module path
    let mut full_path_parts = vec![program_name.to_string()];
    full_path_parts.extend(module_path.iter().cloned());
    full_path_parts.push(name.to_string());
    let full_path = full_path_parts.join("::");

    if let Some(TypeDef::Struct(struct_def)) = registry.get(&full_path) {
        // Exact hit — retrieve the interned key reference from the HashMap.
        if let Some((k, _)) = registry.definitions.get_key_value(&full_path) {
            return Some((k, struct_def));
        }
    }

    // 2. Sorted suffix scan — collect, sort, pick first match.
    //    Sorting on the abs_path key makes this fully deterministic.
    let suffix = format!("::{}", name);
    let mut candidates: Vec<(&String, &StructDef)> = registry
        .definitions
        .iter()
        .filter_map(|(path, def)| {
            if path == name || path.ends_with(&suffix) {
                if let TypeDef::Struct(s) = def {
                    return Some((path, s));
                }
            }
            None
        })
        .collect();

    candidates.sort_by_key(|(k, _)| k.as_str());
    candidates.into_iter().next()
}

/// Find an Anchor Accounts struct for the current instruction context.
///
/// This is the **correct** version to call from rules. It takes the instruction's
/// source file path and uses it to disambiguate when multiple structs share the same
/// bare name (e.g. two modules both define `Initialize`).
///
/// Disambiguation order (all deterministic):
/// 1. Exact same file → strongest signal (struct and instruction colocated).
/// 2. Same directory → common in larger Anchor programs.
/// 3. Sorted abs_path alphabetically → deterministic tiebreaker.
///
/// Returns `(&abs_path, &StructDef)` so callers have the key for cache / file lookup.
pub fn find_struct_for_context<'a>(
    registry: &'a TypeRegistry,
    struct_name: &str,
    instruction_file: &str,
) -> Option<(&'a String, &'a StructDef)> {
    // Collect all structs whose bare name matches.
    let mut candidates: Vec<(&String, &StructDef)> = registry
        .definitions
        .iter()
        .filter_map(|(key, def)| {
            if let TypeDef::Struct(s) = def {
                if s.name == struct_name {
                    return Some((key, s));
                }
            }
            None
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }

    // Sort for determinism before any early return.
    candidates.sort_by_key(|(k, _)| k.as_str());

    if candidates.len() == 1 {
        return candidates.into_iter().next();
    }

    // Prefer: same source file as the instruction.
    if let Some(hit) = candidates.iter().find(|(abs_path, _)| {
        registry
            .file_paths
            .get(*abs_path)
            .is_some_and(|fp| fp == instruction_file)
    }) {
        return Some(*hit);
    }

    // Prefer: same directory as the instruction.
    let instr_dir = std::path::Path::new(instruction_file)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    if !instr_dir.is_empty() {
        if let Some(hit) = candidates.iter().find(|(abs_path, _)| {
            registry.file_paths.get(*abs_path).is_some_and(|fp| {
                std::path::Path::new(fp.as_str())
                    .parent()
                    .is_some_and(|p| p.to_string_lossy() == instr_dir.as_str())
            })
        }) {
            return Some(*hit);
        }
    }

    // Deterministic tiebreaker: already sorted, return first.
    candidates.into_iter().next()
}

/// Resolves a handler's `Context<T>` argument to its Accounts struct — the
/// ONE place every rule and the main pipeline should call instead of
/// re-deriving this themselves. Supersedes direct calls to
/// `find_struct_by_name`/`find_struct_for_context` from anywhere outside
/// this function.
///
/// Handles `Context<Self>` (`context_struct_name` is then literally the
/// string `"Self"`; substitutes `impl_type`, the enclosing inherent impl's
/// bare name, which is what `Self` actually refers to), then tries the
/// precise `program_name`+`module_path`+name lookup first, falling back to
/// file-proximity disambiguation when that misses (the same two algorithms
/// the call sites this replaces used separately — tried in sequence here
/// is strictly more capable than either alone, never less).
///
/// Never falls back to guessing a struct name from the instruction's own
/// *function* name — two rules (`EPIC-SEC-004`, `EPIC-SEC-005`) used to do
/// exactly that (title-casing `multisig_create` to look for a struct called
/// `MultisigCreate`), which guesses wrong whenever a handler's method name
/// doesn't match its struct name 1:1 (the real struct is `MultisigCreateV2`).
/// The `Context<T>` type annotation already names the struct; nothing about
/// it needs to be guessed.
pub fn resolve_accounts_struct<'a>(
    registry: &'a TypeRegistry,
    program_name: &str,
    module_path: &[String],
    instruction_file: &str,
    context_struct_name: &str,
    impl_type: Option<&str>,
) -> Option<(&'a String, &'a StructDef)> {
    let effective_name = if context_struct_name == "Self" {
        impl_type?
    } else {
        context_struct_name
    };
    find_struct_by_name(registry, program_name, module_path, effective_name)
        .or_else(|| find_struct_for_context(registry, effective_name, instruction_file))
}

/// A field's declared account type with `Box<T>`/`Option<T>`/
/// `Account<'info, T>`/`AccountLoader<'info, T>`/`InterfaceAccount<'info, T>`
/// unwrapped down to the bare type name (e.g. a field declared
/// `Option<Program<'info, System>>` resolves to `"System"`) — the one place
/// that unwrapping should live, replacing each caller's own raw string
/// matching against the wrapped form.
pub fn field_effective_type(field: &epic_core::types::FieldDef) -> String {
    let raw = match &field.type_ref {
        TypeRef::Custom(s) => s.clone(),
        TypeRef::Option(inner) => match inner.as_ref() {
            TypeRef::Custom(s) => s.clone(),
            other => format!("{:?}", other),
        },
        other => format!("{:?}", other),
    };
    epic_core::ast::unpack_nested_generics(&raw)
}

/// Walks `root_path` for every `.rs` file, loads it into a `Workspace` (for
/// struct/type layouts) and extracts every `Context<T>`-taking function via
/// `RawFunctionVisitor`. Shared by `for_each_analysis_context` (the full
/// analysis pipeline) and `collect_coverage` (a lighter pass that only
/// needs to know what was found and whether it resolved) so file discovery
/// and raw-function extraction can never drift between the two.
///
/// Returns the populated workspace, every extracted raw function, and the
/// path of every `.rs` file that failed to parse (either `Workspace::add_file`
/// or the separate `syn::parse_str` for `RawFunctionVisitor` rejected it) —
/// such a file's functions are silently absent from `raw_functions`, which
/// `collect_coverage` needs to report rather than hide.
pub(crate) fn discover_raw_functions(
    root_path: &str,
) -> (Workspace, Vec<RawFunction>, Vec<String>) {
    let root = Path::new(root_path);
    let mut workspace = Workspace::new();
    let mut raw_functions = Vec::new();
    let mut parse_failures = Vec::new();

    // 1. Walk directory recursively to find all Rust files and parse them
    for entry in source_walk(root) {
        if entry.path().extension().is_some_and(|ext| ext == "rs") {
            let file_path = entry.path();

            // Determine program name based on folder structure
            let mut program_name = "program".to_string();
            let mut module_path = Vec::new();

            if let Ok(rel_path) = file_path.strip_prefix(root) {
                let components: Vec<String> = rel_path
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();

                // If path is like programs/vault/src/instructions/deposit.rs
                if components.len() >= 4 && components[0] == "programs" && components[2] == "src" {
                    program_name = components[1].clone();
                    for comp in &components[3..] {
                        let stem = Path::new(comp)
                            .file_stem()
                            .unwrap()
                            .to_string_lossy()
                            .into_owned();
                        if stem != "lib" && stem != "mod" {
                            module_path.push(stem);
                        }
                    }
                } else if components.len() >= 2 && components[0] == "src" {
                    // Standard single-program repo
                    for comp in &components[1..] {
                        let stem = Path::new(comp)
                            .file_stem()
                            .unwrap()
                            .to_string_lossy()
                            .into_owned();
                        if stem != "lib" && stem != "mod" {
                            module_path.push(stem);
                        }
                    }
                } else {
                    // Fallback
                    let stem = file_path
                        .file_stem()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    if stem != "lib" && stem != "mod" {
                        module_path.push(stem);
                    }
                }
            }

            let content = match fs::read_to_string(file_path) {
                Ok(c) => c,
                Err(_) => {
                    // Unreadable or not UTF-8: its handlers were never
                    // seen, so the run must not read as complete.
                    parse_failures.push(file_path.to_string_lossy().into_owned());
                    continue;
                }
            };

            let mod_path_refs: Vec<&str> = module_path.iter().map(|s| s.as_str()).collect();
            // Add file to Workspace registry so struct layouts are loaded
            if let Err(_) = workspace.add_file(
                &program_name,
                &mod_path_refs,
                &content,
                Some(&file_path.to_string_lossy()),
            ) {
                // Skip files with invalid syntax to keep scanning robust
                parse_failures.push(file_path.to_string_lossy().into_owned());
                continue;
            }

            // Also parse file to extract raw Context-based functions
            if let Ok(file_ast) = epic_core::source::parse_file(&content) {
                let mut function_visitor = RawFunctionVisitor {
                    file_path: file_path.to_string_lossy().into_owned(),
                    program_name: program_name.clone(),
                    module_path: module_path.clone(),
                    functions: Vec::new(),
                    current_impl_type: None,
                };
                function_visitor.visit_file(&file_ast);
                raw_functions.extend(function_visitor.functions);
            } else {
                parse_failures.push(file_path.to_string_lossy().into_owned());
            }
        }
    }

    (workspace, raw_functions, parse_failures)
}

/// Every file under `root` in a fixed order, skipping build output and
/// vendored code. Directory order from the OS differs between filesystems
/// (APFS, ext4), which made the order of findings, and so every digest of
/// them, depend on the machine. `target/` next to a `Cargo.toml` holds
/// `cargo package` copies of the program itself, which were audited a
/// second time as if they were source.
pub(crate) fn source_walk(root: &Path) -> impl Iterator<Item = walkdir::DirEntry> {
    WalkDir::new(root)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !is_non_source_dir(e))
        .filter_map(|e| e.ok())
}

fn is_non_source_dir(entry: &walkdir::DirEntry) -> bool {
    // Depth 0 is the path the user asked for, whatever it is called.
    if entry.depth() == 0 || !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    name == ".git"
        || name == "node_modules"
        || (name == "target"
            && (entry.path().join("CACHEDIR.TAG").is_file()
                || entry
                    .path()
                    .parent()
                    .is_some_and(|p| p.join("Cargo.toml").is_file())))
}

/// Recursively discovers all programs, compiles CFG & SSA, extracts GuardFacts, and
/// invokes `visit` once per `Context<T>`-taking instruction handler found.
///
/// This is the whole analysis front-end minus the rule engine. `run_audit` is a thin
/// wrapper that runs rules over each context; anything else that needs the same
/// per-instruction view (e.g. a measurement pass over the sweep corpus) goes through
/// here rather than rebuilding the pipeline.
pub fn for_each_analysis_context(
    root_path: &str,
    visit: impl FnMut(&AnalysisContext),
) -> anyhow::Result<()> {
    analyze_contexts(root_path, visit);
    Ok(())
}

/// The body of `for_each_analysis_context`. Also returns how many handlers
/// were discovered and which files failed to parse, so `audit_report` can
/// tell a clean run from one that analyzed nothing or skipped files.
fn analyze_contexts(
    root_path: &str,
    mut visit: impl FnMut(&AnalysisContext),
) -> (usize, Vec<String>) {
    let (workspace, raw_functions, parse_failures) = discover_raw_functions(root_path);
    let handlers = raw_functions.len();

    // Interprocedural guard analysis (stages 1-3): a crate-wide call graph,
    // built once and reused across every instruction handler below, plus a
    // single memoized SummaryComputer so each function's guard summary is
    // computed at most once regardless of how many callers ask for it.
    let call_graph = build_call_graph(root_path);
    let mut summary_computer = SummaryComputer::new(&call_graph);

    fn collect_let_variables(stmts: &[syn::Stmt], vars: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                syn::Stmt::Local(local) => {
                    if let syn::Pat::Ident(pat_ident) = &local.pat {
                        vars.push(pat_ident.ident.to_string());
                    }
                }
                syn::Stmt::Expr(syn::Expr::Block(expr_block), _) => {
                    collect_let_variables(&expr_block.block.stmts, vars);
                }
                _ => {}
            }
        }
    }

    // Cache struct account facts to avoid re-extracting for multiple impl blocks of the same struct
    let mut struct_facts_cache: HashMap<String, Vec<(GuardFact, FactProvenance)>> = HashMap::new();

    // 2. Perform semantic analysis and run rule engine on each extracted raw function
    for raw_fn in raw_functions {
        // Find structural accounts definition matching generic Context argument.
        // resolve_accounts_struct returns the (abs_path, StructDef) tuple — use
        // abs_path as the struct_facts_cache key so two structs with the same
        // bare name in different modules never share the wrong cached facts.
        if let Some((struct_abs_path, struct_def)) = resolve_accounts_struct(
            &workspace.registry,
            &raw_fn.program_name,
            &raw_fn.module_path,
            &raw_fn.file_path,
            &raw_fn.context_struct_name,
            raw_fn.impl_type.as_deref(),
        ) {
            let mut symbol_table = HashMap::new();
            let mut next_symbol_id = 1;

            // Assign SymbolIds for accounts struct fields — track which IDs are real account fields
            let mut account_field_ids = std::collections::HashSet::new();
            for field in &struct_def.fields {
                symbol_table.insert(field.name.clone(), SymbolId(next_symbol_id));
                account_field_ids.insert(SymbolId(next_symbol_id));
                next_symbol_id += 1;
            }

            // Assign SymbolIds for let-bound variables
            let mut let_vars = Vec::new();
            collect_let_variables(&raw_fn.stmts, &mut let_vars);
            for var_name in let_vars {
                if let std::collections::hash_map::Entry::Vacant(e) = symbol_table.entry(var_name) {
                    e.insert(SymbolId(next_symbol_id));
                    next_symbol_id += 1;
                }
            }

            // Assign SymbolIds for the handler's own parameters (e.g.
            // `amount: u64`), excluding the `Context<T>` argument itself —
            // the other root EPIC-SEC-ARITH traces a value back to, besides
            // an account field.
            let mut param_ids = std::collections::HashSet::new();
            for param in &raw_fn.signature {
                if param.name == raw_fn.context_var_name {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(e) =
                    symbol_table.entry(param.name.clone())
                {
                    e.insert(SymbolId(next_symbol_id));
                    param_ids.insert(SymbolId(next_symbol_id));
                    next_symbol_id += 1;
                } else if let Some(&existing) = symbol_table.get(&param.name) {
                    param_ids.insert(existing);
                }
            }

            // Cache account struct guard facts keyed by the struct's ABSOLUTE registry path
            // (e.g. "marginfi::instructions::deposit::Deposit"), NOT its bare name.
            // Using the bare name caused a cross-module collision bug: two Anchor Accounts
            // structs with the same bare name but in different modules (e.g. two files each
            // defining `Initialize`) would share the wrong cached facts.
            let struct_facts = struct_facts_cache
                .entry(struct_abs_path.clone())
                .or_insert_with(|| {
                    let mut dummy_symbol_table = HashMap::new();
                    let mut dummy_next_id = 1;
                    extract_guards_from_accounts_struct(
                        struct_def,
                        &mut dummy_symbol_table,
                        &mut dummy_next_id,
                    )
                });

            let mut guard_facts = struct_facts.clone();

            // Re-map provenance source files in extracted guard facts to point to raw_fn's file
            for (_, prov) in &mut guard_facts {
                prov.source_file = raw_fn.file_path.clone();
            }

            // Build Control Flow Graph from statements
            let mut cfg_builder = CFGBuilder::new();
            let _final_node = match cfg_builder.compile_statements(&raw_fn.stmts, 0) {
                Ok(n) => n,
                Err(_) => continue, // skip function if CFG compilation fails
            };

            let mut cfg = cfg_builder.graph;

            // Extract imperative checks from CFG and add to guard_facts
            let mut ir_imperative_facts =
                extract_imperative_checks_ir(&cfg, &symbol_table, &raw_fn.file_path);

            guard_facts.append(&mut ir_imperative_facts);

            // Interprocedural guards (stage 3): a call from this handler to
            // a function with a non-empty guard summary becomes a
            // GuardFact::Signer here, in the exact same shape a
            // require!-derived fact already takes.
            //
            // Must be built with the exact same `function_id` the call
            // graph itself uses to key its own `functions`/`calls` — an
            // instruction handler is always a free function (never inside
            // an `impl` block; Anchor's `#[program] mod` requires that), so
            // `impl_type` is always `None` here.
            let caller_id = crate::callgraph::function_id(&raw_fn.file_path, None, &raw_fn.name);
            let mut interprocedural_facts = extract_interprocedural_guards(
                &caller_id,
                &cfg,
                &call_graph,
                &mut summary_computer,
                &symbol_table,
                &raw_fn.file_path,
            );
            guard_facts.append(&mut interprocedural_facts);

            // Compute SSA-lite variables and infer type propagation
            let mut ssa_computer = SSAComputer::new(&workspace.registry, &cfg);
            let ssa_states = ssa_computer.compute(&raw_fn.signature);
            cfg.ssa_states = ssa_states;

            // Construct unified InstructionAnalysisContext
            let instruction_context = InstructionAnalysisContext {
                name: raw_fn.name.clone(),
                guard_facts: guard_facts.clone(),
                cfg: cfg.clone(),
                symbol_table: symbol_table.clone(),
                account_field_ids,
                param_ids,
                file_path: raw_fn.file_path.clone(),
                context_var_name: raw_fn.context_var_name.clone(),
                context_struct_name: raw_fn.context_struct_name.clone(),
                impl_type: raw_fn.impl_type.clone(),
                module_path: raw_fn.module_path.clone(),
            };

            // Build full AnalysisContext
            let analysis_context = AnalysisContext {
                program_metadata: ProgramMetadata {
                    name: raw_fn.program_name.clone(),
                    address: None,
                },
                idl_metadata: None,
                ast_graph: workspace.clone(),
                instruction_context,
                rule_registry: Vec::new(),
            };

            visit(&analysis_context);
        }
    }

    (handlers, parse_failures)
}

/// What `epic audit` needs beyond the findings to choose an exit code.
pub struct AuditReport {
    pub findings: Vec<RuleDiagnostic>,
    /// `Context<T>`-taking instruction handlers discovered.
    pub handlers: usize,
    /// `.rs` files that failed to parse; their handlers were never seen.
    pub parse_failures: Vec<String>,
}

impl AuditReport {
    /// Nothing was found to analyze, or some files were skipped, so an
    /// empty finding list is not a clean result.
    pub fn is_partial(&self) -> bool {
        self.handlers == 0 || !self.parse_failures.is_empty()
    }
}

/// Runs every registered rule over every instruction handler under `root_path`.
pub fn run_audit(root_path: &str) -> anyhow::Result<Vec<RuleDiagnostic>> {
    Ok(audit_report(root_path).findings)
}

/// `run_audit` plus the handler count and parse failures.
pub fn audit_report(root_path: &str) -> AuditReport {
    let mut rule_engine = RuleEngine::new();
    crate::rules::register_standard_rules(&mut rule_engine);

    let mut diagnostics = Vec::new();
    let mut crashed = Vec::new();
    let (handlers, mut parse_failures) = analyze_contexts(root_path, |ctx| {
        // A bug in one rule on one handler must not take the whole audit
        // down, and must not pass silently either: the handler is listed
        // as not analyzed and the run is partial.
        let run =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rule_engine.run_all(ctx)));
        match run {
            Ok(found) => diagnostics.extend(found),
            Err(_) => crashed.push(format!(
                "{} (internal error while analyzing `{}`; please report it)",
                ctx.instruction_context.file_path, ctx.instruction_context.name
            )),
        }
    });
    parse_failures.extend(crashed);

    // Final safety-net deduplication pass: drop exact duplicate diagnostics on
    // (rule_id, file, line, column, target_symbol / message)
    let mut deduped_diagnostics = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();

    for diag in diagnostics {
        let key = (
            diag.rule_id.clone(),
            diag.location.file.clone(),
            diag.location.line,
            diag.location.column,
            diag.message.clone(),
        );
        if seen_keys.insert(key) {
            deduped_diagnostics.push(diag);
        }
    }

    // One order on every machine: by place, then rule. Stable, so findings
    // that tie keep the order the rules produced them in.
    deduped_diagnostics.sort_by(|a, b| {
        (
            &a.location.file,
            a.location.line,
            a.location.column,
            &a.rule_id,
        )
            .cmp(&(
                &b.location.file,
                b.location.line,
                b.location.column,
                &b.rule_id,
            ))
    });

    AuditReport {
        findings: deduped_diagnostics,
        handlers,
        parse_failures,
    }
}
