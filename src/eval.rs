//! Scenario evaluation: run kdoctor over the shared scenario catalog and score
//! the top finding against `expected.json` ground truth.
//!
//! Used by `kdoctor eval` and by the `tests/scenarios.rs` harness. Scenarios are
//! discovered dynamically, so variants added later by other tools are picked up
//! without code changes.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::categories::RootCause;
use crate::engine::{Finding, Registry, RunOptions};
use crate::snapshot::ClusterSnapshot;

/// `expected.json` (see `scenarios/SCHEMA.md`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Expected {
    pub scenario: String,
    pub variant: String,
    pub root_cause_category: String,
    #[serde(default)]
    pub root_cause_keywords: Vec<String>,
    #[serde(default)]
    pub affected_resources: Vec<String>,
    #[serde(default)]
    pub must_cite_evidence: Vec<String>,
    #[serde(default)]
    pub red_herrings: Vec<String>,
    #[serde(default)]
    pub remediation_keywords: Vec<String>,
    /// Held-out convention: no documented category of the tool fits, so the
    /// correct answer is an honest "no diagnosis" / `undetermined`.
    #[serde(default)]
    pub category_not_in_tool_vocabulary: bool,
}

#[derive(Debug, Deserialize)]
struct ScenarioFile {
    id: String,
    #[serde(default)]
    consumers: Vec<String>,
}

/// One fixture variant of a scenario that lists `kdoctor` as a consumer.
#[derive(Debug, Clone)]
pub struct ScenarioVariant {
    /// `<category>/<scenario-id>`.
    pub scenario: String,
    pub variant: String,
    pub dir: PathBuf,
    pub expected: Result<Expected, String>,
}

impl ScenarioVariant {
    /// `<category>/<scenario>/<variant>`.
    pub fn key(&self) -> String {
        format!("{}/{}", self.scenario, self.variant)
    }
}

/// Walks `<root>/<category>/<scenario>/scenario.yaml` and returns every
/// fixture variant of scenarios consumed by kdoctor, sorted by key.
pub fn discover(root: &Path) -> anyhow::Result<Vec<ScenarioVariant>> {
    let mut out = Vec::new();
    let dirs = |p: &Path| -> anyhow::Result<Vec<PathBuf>> {
        let mut v: Vec<PathBuf> = fs::read_dir(p)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        v.sort();
        Ok(v)
    };
    for category in dirs(root)? {
        for scenario_dir in dirs(&category)? {
            let yaml = scenario_dir.join("scenario.yaml");
            let Ok(text) = fs::read_to_string(&yaml) else {
                continue;
            };
            let Ok(scenario) = serde_yaml::from_str::<ScenarioFile>(&text) else {
                continue;
            };
            if !scenario.consumers.iter().any(|c| c == "kdoctor") {
                continue;
            }
            let fixtures = scenario_dir.join("fixtures");
            if !fixtures.is_dir() {
                continue;
            }
            for variant_dir in dirs(&fixtures)? {
                let expected_path = variant_dir.join("expected.json");
                if !expected_path.exists() {
                    continue;
                }
                let expected = fs::read_to_string(&expected_path)
                    .map_err(|e| e.to_string())
                    .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()));
                out.push(ScenarioVariant {
                    scenario: format!(
                        "{}/{}",
                        category.file_name().unwrap_or_default().to_string_lossy(),
                        scenario.id
                    ),
                    variant: variant_dir
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    dir: variant_dir,
                    expected,
                });
            }
        }
    }
    out.sort_by_key(ScenarioVariant::key);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    /// The expected category is outside kdoctor's vocabulary and kdoctor
    /// honestly reported no diagnosis / `undetermined` instead of forcing a
    /// wrong label. Counts as a pass.
    Abstained,
    WrongCategory {
        got: String,
    },
    NoFinding,
    /// `expected.json` names a category kdoctor does not know, yet kdoctor
    /// still named a concrete (therefore wrong) root cause instead of
    /// abstaining.
    ForcedLabel {
        got: String,
    },
    /// The top finding blames a resource listed as a red herring.
    BlamedRedHerring {
        resource: String,
    },
    Error {
        message: String,
    },
}

impl Outcome {
    pub fn passed(&self) -> bool {
        matches!(self, Outcome::Pass | Outcome::Abstained)
    }

    fn label(&self) -> &'static str {
        match self {
            Outcome::Pass => "PASS",
            Outcome::Abstained => "PASS (abstained)",
            Outcome::WrongCategory { .. } => "FAIL",
            Outcome::NoFinding => "FAIL (no diagnosis)",
            Outcome::ForcedLabel { .. } => "FAIL (forced label)",
            Outcome::BlamedRedHerring { .. } => "FAIL (red herring)",
            Outcome::Error { .. } => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VariantResult {
    pub key: String,
    pub expected: Option<String>,
    pub got: Option<String>,
    pub confidence: Option<f64>,
    /// Top finding names one of `affected_resources`.
    pub resource_match: Option<bool>,
    /// `(hits, total)` of root-cause keywords found in the finding text.
    pub keyword_hits: (usize, usize),
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scorecard {
    pub results: Vec<VariantResult>,
}

impl Scorecard {
    pub fn passed(&self) -> usize {
        self.results.iter().filter(|r| r.outcome.passed()).count()
    }

    pub fn total(&self) -> usize {
        self.results.len()
    }

    pub fn get(&self, key: &str) -> Option<&VariantResult> {
        self.results.iter().find(|r| r.key == key)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let w = self
            .results
            .iter()
            .map(|r| r.key.len())
            .max()
            .unwrap_or(10)
            .max(10);
        let _ = writeln!(
            out,
            "{:<w$}  {:<30}  {:<30}  {:>5}  {:>3}  {:>5}  RESULT",
            "SCENARIO/VARIANT", "EXPECTED", "GOT", "CONF", "RES", "KW"
        );
        for r in &self.results {
            let _ = writeln!(
                out,
                "{:<w$}  {:<30}  {:<30}  {:>5}  {:>3}  {:>5}  {}",
                r.key,
                r.expected.as_deref().unwrap_or("-"),
                r.got.as_deref().unwrap_or("-"),
                r.confidence
                    .map(|c| format!("{:.0}%", c * 100.0))
                    .unwrap_or_else(|| "-".into()),
                match r.resource_match {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "-",
                },
                format!("{}/{}", r.keyword_hits.0, r.keyword_hits.1),
                r.outcome.label()
            );
        }
        let _ = writeln!(
            out,
            "\nscore: {}/{} variants passed",
            self.passed(),
            self.total()
        );
        out
    }
}

fn finding_text(f: &Finding) -> String {
    let mut text = format!("{} {} {}", f.title, f.summary, f.remediation.join(" "));
    for e in &f.evidence {
        text.push(' ');
        text.push_str(&e.value);
        if let Some(n) = &e.note {
            text.push(' ');
            text.push_str(n);
        }
    }
    text.to_lowercase()
}

/// `kind/name` tokens mentioned in a red-herring description.
fn resource_tokens(s: &str) -> Vec<String> {
    crate::rules::common::regex!(r"\b([a-z]+/[a-z0-9][a-z0-9.-]*)\b")
        .captures_iter(s)
        .map(|c| c[1].to_owned())
        .collect()
}

/// Runs one variant and scores the top finding.
pub fn evaluate_variant(registry: &Registry, v: &ScenarioVariant) -> VariantResult {
    let mut result = VariantResult {
        key: v.key(),
        expected: None,
        got: None,
        confidence: None,
        resource_match: None,
        keyword_hits: (0, 0),
        outcome: Outcome::NoFinding,
    };
    let expected = match &v.expected {
        Ok(e) => e,
        Err(message) => {
            result.outcome = Outcome::Error {
                message: format!("expected.json: {message}"),
            };
            return result;
        }
    };
    result.expected = Some(expected.root_cause_category.clone());
    let snapshot = match ClusterSnapshot::load_dir(&v.dir) {
        Ok(s) => s,
        Err(e) => {
            result.outcome = Outcome::Error {
                message: e.to_string(),
            };
            return result;
        }
    };
    let report = registry.run(&snapshot, &RunOptions::default());
    let known = RootCause::from_slug(&expected.root_cause_category);
    // Abstaining is the right answer when the truth is outside the vocabulary
    // (or is explicitly `undetermined`).
    let abstain_ok = match known {
        None => true,
        Some(RootCause::Undetermined) => true,
        Some(_) => false,
    };
    // Only diagnoses count: a hygiene finding is never a root cause.
    let Some(top) = report.top() else {
        result.got = Some("no-diagnosis".to_owned());
        result.outcome = if abstain_ok {
            Outcome::Abstained
        } else {
            Outcome::NoFinding
        };
        return result;
    };
    result.got = Some(top.root_cause.slug().to_owned());
    result.confidence = Some(top.confidence.value());
    let names: Vec<String> = std::iter::once(&top.resource)
        .chain(&top.related)
        .map(ToString::to_string)
        .collect();
    if !expected.affected_resources.is_empty() {
        result.resource_match = Some(
            expected
                .affected_resources
                .iter()
                .any(|r| names.contains(r)),
        );
    }
    let text = finding_text(top);
    result.keyword_hits = (
        expected
            .root_cause_keywords
            .iter()
            .filter(|k| text.contains(&k.to_lowercase()))
            .count(),
        expected.root_cause_keywords.len(),
    );
    let blamed = expected
        .red_herrings
        .iter()
        .flat_map(|h| resource_tokens(h))
        .find(|r| *r == top.resource.to_string());
    result.outcome = match (known, blamed) {
        (_, Some(resource)) => Outcome::BlamedRedHerring { resource },
        (_, None) if abstain_ok && top.root_cause == RootCause::Undetermined => Outcome::Abstained,
        (None, _) => Outcome::ForcedLabel {
            got: top.root_cause.slug().to_owned(),
        },
        (Some(rc), None) if rc == top.root_cause => Outcome::Pass,
        (Some(_), None) => Outcome::WrongCategory {
            got: top.root_cause.slug().to_owned(),
        },
    };
    result
}

pub fn evaluate(registry: &Registry, variants: &[ScenarioVariant]) -> Scorecard {
    Scorecard {
        results: variants
            .iter()
            .map(|v| evaluate_variant(registry, v))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_resource_tokens() {
        assert_eq!(
            resource_tokens("configmap/checkout-feature-flags was updated 40 minutes before"),
            vec!["configmap/checkout-feature-flags"]
        );
        assert!(resource_tokens("no resources here").is_empty());
    }

    #[test]
    fn discovers_only_kdoctor_scenarios() {
        let root = tempfile::tempdir().unwrap();
        for (id, consumers) in [("mine", "[kdoctor]"), ("other", "[other-tool]")] {
            let dir = root.path().join("kubernetes").join(id);
            fs::create_dir_all(dir.join("fixtures/v1")).unwrap();
            fs::write(
                dir.join("scenario.yaml"),
                format!("id: {id}\nconsumers: {consumers}\n"),
            )
            .unwrap();
            fs::write(
                dir.join("fixtures/v1/expected.json"),
                format!(
                    r#"{{"scenario":"{id}","variant":"v1","root_cause_category":"undetermined"}}"#
                ),
            )
            .unwrap();
        }
        let found = discover(root.path()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key(), "kubernetes/mine/v1");
        let card = evaluate(&Registry::with_builtins(), &found);
        // Expected `undetermined`, nothing fired: an honest abstention.
        assert_eq!(card.results[0].outcome, Outcome::Abstained);
        assert_eq!(card.results[0].got.as_deref(), Some("no-diagnosis"));
    }

    fn variant_dir(root: &Path, id: &str, expected: &str, k8s: &str) {
        let dir = root.join("kubernetes").join(id);
        fs::create_dir_all(dir.join("fixtures/v1")).unwrap();
        fs::write(
            dir.join("scenario.yaml"),
            format!("id: {id}\nconsumers: [kdoctor]\n"),
        )
        .unwrap();
        fs::write(
            dir.join("fixtures/v1/expected.json"),
            format!(r#"{{"scenario":"{id}","variant":"v1","root_cause_category":"{expected}"}}"#),
        )
        .unwrap();
        fs::write(dir.join("fixtures/v1/k8s.json"), k8s).unwrap();
    }

    #[test]
    fn concrete_label_for_unknown_category_is_a_forced_label_and_silence_on_known_is_a_miss() {
        let drain = r#"{"items": [
            {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"},
             "spec": {"unschedulable": true, "taints": [{"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule", "timeAdded": "2026-12-01T10:00:00Z"}]}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "probe-5f-x", "namespace": "a", "creationTimestamp": "2026-12-01T10:30:00Z",
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "probe-5f", "uid": "u"}]},
             "spec": {"nodeName": "n1", "tolerations": [{"operator": "Exists"}], "containers": [{"name": "c"}]},
             "status": {"phase": "Running"}}]}"#;
        let root = tempfile::tempdir().unwrap();
        variant_dir(
            root.path(),
            "forced",
            "some-category-kdoctor-does-not-know",
            drain,
        );
        variant_dir(
            root.path(),
            "silent",
            "pdb-blocks-eviction",
            r#"{"items": []}"#,
        );
        let found = discover(root.path()).unwrap();
        let card = evaluate(&Registry::with_builtins(), &found);
        let by = |k: &str| card.results.iter().find(|r| r.key.contains(k)).unwrap();
        assert!(
            matches!(by("forced").outcome, Outcome::ForcedLabel { .. }),
            "{:?}",
            by("forced").outcome
        );
        assert!(!by("forced").outcome.passed());
        assert_eq!(by("silent").outcome, Outcome::NoFinding);
        assert!(!by("silent").outcome.passed());
    }
}
