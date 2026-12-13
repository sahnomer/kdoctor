//! The [`Rule`] trait: the single extension point of the engine.

use serde::Serialize;

use super::finding::{Category, Finding, FindingKind, Severity};
use crate::categories::RootCause;
use crate::snapshot::ClusterSnapshot;

/// Static description of a rule, used for listing, `kdoctor explain` and SARIF.
#[derive(Debug, Clone, Serialize)]
pub struct RuleMeta {
    /// Stable, kebab-case identifier (`oom-killed`, `missing-probes`, ...).
    pub id: String,
    pub title: String,
    /// Default severity of findings produced by the rule.
    pub severity: Severity,
    pub category: Category,
    pub kind: FindingKind,
    /// What the rule checks and why it matters (Markdown allowed).
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub docs: Vec<String>,
}

impl RuleMeta {
    pub fn new(id: &str, title: &str, severity: Severity, category: Category) -> Self {
        Self {
            id: id.to_owned(),
            title: title.to_owned(),
            severity,
            category,
            kind: FindingKind::Diagnosis,
            description: String::new(),
            docs: Vec::new(),
        }
    }

    #[must_use]
    pub fn hygiene(mut self) -> Self {
        self.kind = FindingKind::Hygiene;
        self
    }

    #[must_use]
    pub fn describe(mut self, description: &str) -> Self {
        self.description = description.trim().to_owned();
        self
    }

    #[must_use]
    pub fn docs<I, S>(mut self, docs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.docs = docs.into_iter().map(Into::into).collect();
        self
    }
}

/// Documentation for one hypothesis of a differential rule (`kdoctor explain`).
#[derive(Debug, Clone, Serialize)]
pub struct HypothesisDoc {
    pub root_cause: RootCause,
    /// The evidence that confirms this hypothesis over the others.
    pub looks_for: String,
}

/// A check that runs against a [`ClusterSnapshot`] and reports [`Finding`]s.
///
/// Rules must be pure functions of the snapshot: no I/O, no clock reads (use
/// [`ClusterSnapshot::now`]). That is what makes every rule testable offline.
pub trait Rule: Send + Sync {
    fn meta(&self) -> &RuleMeta;

    fn evaluate(&self, snapshot: &ClusterSnapshot) -> Vec<Finding>;

    /// For differential rules: the competing root causes the rule can tell apart.
    fn hypotheses(&self) -> Vec<HypothesisDoc> {
        Vec::new()
    }

    fn id(&self) -> &str {
        &self.meta().id
    }

    fn title(&self) -> &str {
        &self.meta().title
    }

    fn severity(&self) -> Severity {
        self.meta().severity
    }

    fn category(&self) -> Category {
        self.meta().category
    }
}
