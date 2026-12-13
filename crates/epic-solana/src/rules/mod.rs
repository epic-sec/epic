use crate::workspace::Workspace;
use epic_core::cfg::guards::InstructionAnalysisContext;
pub use epic_core::dominance::{find_bypassing_path, DominanceChecker};
pub use epic_core::findings::{
    FindingLocation, RuleDiagnostic, RuleSeverity, Witness, WitnessCheck, WitnessStep,
};
use serde::{Deserialize, Serialize};

pub mod epic_sec_001;
pub mod epic_sec_002;
pub mod epic_sec_003;
pub mod epic_sec_004;
pub mod epic_sec_005;
pub mod epic_sec_006;
pub mod epic_sec_007;
pub mod epic_sec_009;
pub mod epic_sec_010;
pub mod epic_sec_arith;
pub mod epic_sec_pda;
pub mod epic_sec_token;
pub mod resolver;

pub use epic_sec_001::OwnerValidationRule;
pub use epic_sec_002::SignerValidationRule;
pub use epic_sec_003::MissingPostCpiReloadRule;
pub use epic_sec_004::PdaSeedCollisionRule;
pub use epic_sec_005::ArbitraryCpiTargetRule;
pub use epic_sec_006::DuplicateMutableAccountsRule;
pub use epic_sec_007::UnsafeAccountCloseRule;
pub use epic_sec_009::TokenMintRule;
pub use epic_sec_010::VaultAuthorityRule;
pub use epic_sec_arith::UncheckedArithmeticRule;
pub use epic_sec_pda::PdaDerivationRule;
pub use epic_sec_token::TokenAccountRule;
pub use resolver::SymbolResolver;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramMetadata {
    pub name: String,
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdlMetadata {
    pub version: String,
    pub name: String,
    pub raw_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMetadata {
    pub id: String,
    pub name: String,
    pub severity: RuleSeverity,
    pub description: String,
}

/// The canonical analysis context containing all graphs and metadata passed to security rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisContext {
    pub program_metadata: ProgramMetadata,
    pub idl_metadata: Option<IdlMetadata>,
    pub ast_graph: Workspace,
    pub instruction_context: InstructionAnalysisContext,
    pub rule_registry: Vec<RuleMetadata>,
}

impl AnalysisContext {
    pub fn resolver(&self) -> SymbolResolver {
        SymbolResolver::new(&self.instruction_context)
    }

    pub fn dominance(&self) -> DominanceChecker {
        DominanceChecker::new(&self.instruction_context.cfg)
    }
}

/// Interface for all EPIC security rules.
pub trait Rule: Send + Sync {
    /// Return the static canonical rule identifier (e.g., "EPIC-SEC-001").
    fn id(&self) -> &'static str;
    /// Return the human-readable description of the rule.
    fn name(&self) -> &'static str;
    /// Run the rule check against the unified AnalysisContext.
    fn check(&self, context: &AnalysisContext) -> Vec<RuleDiagnostic>;
}

/// Executes all registered rules against analysis contexts.
pub struct RuleEngine {
    rules: Vec<Box<dyn Rule>>,
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    pub fn register_rule(&mut self, rule: Box<dyn Rule>) {
        self.rules.push(rule);
    }

    pub fn run_all(&self, context: &AnalysisContext) -> Vec<RuleDiagnostic> {
        let mut diagnostics = Vec::new();
        for rule in &self.rules {
            diagnostics.extend(rule.check(context));
        }
        diagnostics
    }
}

pub fn register_standard_rules(engine: &mut RuleEngine) {
    engine.register_rule(Box::new(OwnerValidationRule));
    engine.register_rule(Box::new(SignerValidationRule));
    engine.register_rule(Box::new(MissingPostCpiReloadRule));
    engine.register_rule(Box::new(PdaSeedCollisionRule));
    engine.register_rule(Box::new(PdaDerivationRule));
    engine.register_rule(Box::new(ArbitraryCpiTargetRule));
    // engine.register_rule(Box::new(TokenMintRule));
    // engine.register_rule(Box::new(VaultAuthorityRule));
    engine.register_rule(Box::new(TokenAccountRule));
    engine.register_rule(Box::new(DuplicateMutableAccountsRule));
    engine.register_rule(Box::new(UnsafeAccountCloseRule));
    engine.register_rule(Box::new(UncheckedArithmeticRule));
}
