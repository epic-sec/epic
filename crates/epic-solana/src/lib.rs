//! EPIC Solana/Anchor frontend.
//!
//! Owns Anchor-shaped analysis — handler/accounts-struct resolution, the
//! rule engine and the ten EPIC-SEC rules — on top of `epic-core`.

#![allow(clippy::too_many_arguments)]
#![allow(clippy::only_used_in_recursion)]
#![allow(clippy::collapsible_match)]
#![allow(clippy::if_same_then_else)]
#![allow(clippy::redundant_pattern_matching)]
#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::manual_strip)]
#![allow(clippy::let_and_return)]

pub mod abi;
pub mod audit;
pub mod callgraph;
pub mod coverage;
pub mod guard_summary;
pub mod impact;
pub mod interprocedural_guards;
pub mod layout;
pub mod rules;
pub mod workspace;
pub mod write_summary;

pub use abi::{compare_workspaces, format_diff_results, ChangeType, DiffResult, Severity};
pub use audit::{
    audit_report, extract_context_struct_name, find_struct_for_context, for_each_analysis_context,
    run_audit, AuditReport, RawFunction, RawFunctionVisitor,
};
pub use coverage::{collect_coverage, CoverageReport, CoverageStatus, HandlerCoverage};
pub use impact::{
    analyze_impact, format_impact_terminal, generate_aggregated_impact, ImpactAnalysis,
};
pub use rules::{
    AnalysisContext, DominanceChecker, FindingLocation, IdlMetadata, OwnerValidationRule,
    ProgramMetadata, Rule, RuleDiagnostic, RuleEngine, RuleMetadata, RuleSeverity, SymbolResolver,
};
pub use workspace::Workspace;
