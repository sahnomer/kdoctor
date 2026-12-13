//! SARIF 2.1.0 output. Kubernetes objects have no file location, so results
//! use `logicalLocations` (kind `resource`, fully qualified `ns/kind/name`).

use serde_json::{Value, json};

use crate::engine::{Registry, Report, Severity};

fn level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

pub fn render(report: &Report, registry: &Registry) -> Value {
    let rules: Vec<Value> = registry
        .iter()
        .map(|r| {
            let m = r.meta();
            json!({
                "id": m.id,
                "name": m.title,
                "shortDescription": {"text": m.title},
                "fullDescription": {"text": m.description},
                "helpUri": m.docs.first(),
                "defaultConfiguration": {"level": level(m.severity)},
                "properties": {"category": m.category.as_str(), "kind": m.kind},
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let rule_index = registry.iter().position(|r| r.id() == f.rule_id);
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index,
                "level": level(f.severity),
                "message": {"text": format!("{}: {}", f.title, f.summary)},
                "locations": [{
                    "logicalLocations": [{
                        "name": f.resource.name,
                        "kind": "resource",
                        "fullyQualifiedName": f.resource.qualified(),
                    }]
                }],
                "partialFingerprints": {
                    "kdoctor/v1": format!("{}|{}|{}", f.rule_id, f.resource.qualified(), f.root_cause),
                },
                "properties": {
                    "rootCause": f.root_cause,
                    "confidence": f.confidence,
                    "severity": f.severity,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                },
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": report.tool.name,
                "version": report.tool.version,
                "rules": rules,
            }},
            "results": results,
        }]
    })
}
