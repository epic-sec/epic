//! EPIC analysis core — the substrate both frontends share.
//!
//! Frontend-neutral: the IR, AST, CFG/SSA construction, dominance and the
//! finding/SARIF output model. Anything Anchor-specific lives in
//! `epic-solana`; anything Soroban-specific lives in `epic-soroban`.
//! Neither frontend may depend on the other.

#![allow(clippy::too_many_arguments)]
#![allow(clippy::only_used_in_recursion)]
#![allow(clippy::collapsible_match)]
#![allow(clippy::if_same_then_else)]
#![allow(clippy::redundant_pattern_matching)]
#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::manual_strip)]
#![allow(clippy::let_and_return)]

pub mod ast;
pub mod cfg;
pub mod dominance;
pub mod findings;
pub mod ir;
pub mod ir_converter;
pub mod sarif;
pub mod source;
pub mod types;

pub use ast::{
    unpack_nested_generics, ExpressionKind, ExpressionNode, FunctionNode, InconclusiveReason,
    InferenceResult, InferenceScope, ParameterNode, StatementKind, StatementNode,
    TypeInferenceEngine,
};
pub use cfg::{
    extract_guards_from_accounts_struct, CFGBoundaryWarning, CFGBuilder, CFGEdge, CFGNode,
    ControlFlowGraph, DominanceInterval, FactConfidence, FactExpression, FactProvenance, GuardFact,
    GuardFactLocation, GuardTarget, InstructionAnalysisContext, NodeSSAInfo, SSAComputer,
    SSANodeState, SSAVariable, SSAVersionId, SolanaProperty, SymbolId,
};
pub use dominance::{find_bypassing_path, DominanceChecker};
pub use findings::{
    FindingLocation, RuleDiagnostic, RuleSeverity, Witness, WitnessCheck, WitnessStep,
};
