use crate::findings::{RuleDiagnostic, RuleSeverity};
use serde_json::{json, Value};

pub fn generate_sarif(diagnostics: &[RuleDiagnostic]) -> String {
    sarif_with_invocation(diagnostics, None)
}

/// SARIF for a run that may have been incomplete. Files that failed to
/// parse become `toolExecutionNotifications` at level `error` and the run
/// is marked `executionSuccessful: false` -- SARIF's own mechanism for
/// "this analysis did not fully succeed", so a consumer cannot read an
/// incomplete run as a clean one.
///
/// `blind_spot` covers the other way a run can be incomplete: nothing was
/// found to analyze at all. Without it a 0-entrypoint run emitted
/// `executionSuccessful: true` with no notifications while the process
/// exited 2, so a CI consumer reading SARIF -- the whole point of the
/// format -- saw a blind spot as a clean pass.
pub fn generate_sarif_with_status(
    diagnostics: &[RuleDiagnostic],
    parse_failures: &[String],
    blind_spot: bool,
) -> String {
    sarif_with_invocation(diagnostics, Some((parse_failures, blind_spot)))
}

fn sarif_with_invocation(
    diagnostics: &[RuleDiagnostic],
    status: Option<(&[String], bool)>,
) -> String {
    let rules = vec![
        json!({
            "id": "EPIC-SEC-001",
            "name": "MissingOwnerCheck",
            "shortDescription": { "text": "Missing Program Owner Verification" },
            "fullDescription": { "text": "Mutable state or operations rely on account data without checking the owning program." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SEC-002",
            "name": "MissingSignerCheck",
            "shortDescription": { "text": "Missing Signer Verification" },
            "fullDescription": { "text": "Privileged instructions mutating state must ensure the authority-like account signed the transaction." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SEC-003",
            "name": "StaleStateAfterCPI",
            "shortDescription": { "text": "Stale State After CPI" },
            "fullDescription": { "text": "Accounts passed to a CPI might be mutated by the callee. Reading from them directly afterwards without reloading can lead to using stale data." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SEC-004",
            "name": "PdaSeedCollision",
            "shortDescription": { "text": "PDA Seed Collision" },
            "fullDescription": { "text": "PDA derivations with ambiguous or colliding seeds." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SEC-005",
            "name": "ArbitraryCpiTarget",
            "shortDescription": { "text": "Arbitrary CPI Target Program Validation" },
            "fullDescription": { "text": "CPI calls must validate the target program statically or imperatively." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SEC-009",
            "name": "MissingMintConstraint",
            "shortDescription": { "text": "Missing Mint Constraint" },
            "fullDescription": { "text": "Token accounts missing a declarative `mint` constraint could be injected with malicious tokens." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SEC-010",
            "name": "MissingAuthorityConstraint",
            "shortDescription": { "text": "Missing Authority Constraint" },
            "fullDescription": { "text": "Token accounts missing an `authority` constraint could be owned by an attacker." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SOROBAN-001",
            "name": "SorobanMissingAuth",
            "shortDescription": { "text": "State Write or Transfer Without Authorization" },
            "fullDescription": { "text": "A Soroban contract storage write or token transfer is reachable on a path that never calls `require_auth`/`require_auth_for_args` and is not gated and bound by a proof check. Writes in `__constructor` are reported as deploy-time notes." },
            "defaultConfiguration": { "level": "error" }
        }),
        json!({
            "id": "EPIC-SOROBAN-002",
            "name": "SorobanWrongAddressAuth",
            "shortDescription": { "text": "Authorization on the Wrong Address" },
            "fullDescription": { "text": "A caller-supplied `Address` is stored into contract state while the only authorization on the path is of a different address, e.g. `set_admin` authorizing the outgoing admin but never `new_admin`. The new holder never proves control of the address." },
            "defaultConfiguration": { "level": "warning" }
        }),
    ];

    let results: Vec<Value> = diagnostics
        .iter()
        .map(|d| {
            let level = match d.severity {
                RuleSeverity::Critical | RuleSeverity::High => "error",
                RuleSeverity::Medium | RuleSeverity::Warning => "warning",
                RuleSeverity::Info => "note",
            };

            // Calculate startLine ensuring it is >= 1 as required by SARIF
            let start_line = if d.location.line == 0 { 1 } else { d.location.line };

            let mut result = json!({
                "ruleId": d.rule_id,
                "level": level,
                "message": {
                    "text": d.message
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": d.location.file
                            },
                            "region": {
                                "startLine": start_line,
                                "startColumn": if d.location.column == 0 { 1 } else { d.location.column }
                            }
                        }
                    }
                ]
            });

            // Witness path -> a single-threadFlow codeFlow: the concrete
            // control-flow steps from entry to the flagged location that
            // bypass the (non-dominating or missing) check.
            if let Some(witness) = &d.witness {
                if !witness.path.is_empty() {
                    let flow_locations: Vec<Value> = witness
                        .path
                        .iter()
                        .map(|step| {
                            let line = if step.line == 0 { 1 } else { step.line };
                            json!({
                                "location": {
                                    "physicalLocation": {
                                        "artifactLocation": { "uri": d.location.file },
                                        "region": { "startLine": line }
                                    },
                                    "message": { "text": step.label }
                                }
                            })
                        })
                        .collect();
                    result["codeFlows"] = json!([
                        { "threadFlows": [ { "locations": flow_locations } ] }
                    ]);
                }
            }

            result
        })
        .collect();

    let mut run = json!({
        "tool": {
            "driver": {
                "name": "EPIC Engine",
                "informationUri": "https://github.com/epic-sec/epic",
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "rules": rules
            }
        },
        "results": results
    });

    if let Some((failures, blind_spot)) = status {
        let mut notifications: Vec<Value> = failures
            .iter()
            .map(|f| {
                json!({
                    "level": "error",
                    "message": {
                        "text": format!(
                            "failed to parse `{f}`: any entrypoint or helper it defines was not analyzed, so this run is incomplete"
                        )
                    },
                    "locations": [
                        { "physicalLocation": { "artifactLocation": { "uri": f } } }
                    ]
                })
            })
            .collect();
        if blind_spot {
            notifications.push(json!({
                "level": "error",
                "message": {
                    "text": "0 entrypoints found: nothing was analyzed. This is a blind spot, not a verified-clean contract."
                }
            }));
        }
        run["invocations"] = json!([{
            "executionSuccessful": failures.is_empty() && !blind_spot,
            "toolExecutionNotifications": notifications
        }]);
    }

    let sarif = json!({
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [run]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}
