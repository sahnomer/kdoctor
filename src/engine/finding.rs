//! The output vocabulary of the rule engine: findings, evidence, severity.

use std::fmt;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::categories::RootCause;

/// How bad it is if this finding is true.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Functional area a rule belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Reliability,
    Scheduling,
    Networking,
    Identity,
    Security,
    Resources,
    Upgrade,
    Hygiene,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Category::Reliability => "reliability",
            Category::Scheduling => "scheduling",
            Category::Networking => "networking",
            Category::Identity => "identity",
            Category::Security => "security",
            Category::Resources => "resources",
            Category::Upgrade => "upgrade",
            Category::Hygiene => "hygiene",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a finding describes something broken right now, or a latent risk.
///
/// Diagnoses always rank above hygiene findings regardless of severity: a
/// privileged DaemonSet should never bury the reason checkout is down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingKind {
    /// An active incident with observed symptoms.
    Diagnosis,
    /// Configuration hygiene / latent risk.
    Hygiene,
}

/// A Kubernetes (or AWS) object a finding is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceRef {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub name: String,
}

impl ResourceRef {
    pub fn new(kind: impl Into<String>, namespace: Option<&str>, name: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            namespace: namespace.map(str::to_owned),
            name: name.into(),
        }
    }

    pub fn namespaced(kind: impl Into<String>, namespace: &str, name: impl Into<String>) -> Self {
        Self::new(kind, Some(namespace), name)
    }

    /// `namespace/kind/name`, unique across the cluster.
    pub fn qualified(&self) -> String {
        match &self.namespace {
            Some(ns) => format!("{ns}/{self}"),
            None => self.to_string(),
        }
    }
}

/// `kind/name` with a lowercased kind, matching `kubectl` and `expected.json`.
impl fmt::Display for ResourceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind.to_ascii_lowercase(), self.name)
    }
}

/// Where a piece of evidence came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceSource {
    /// A field on a Kubernetes object.
    Kubernetes,
    /// A Kubernetes Event.
    Event,
    /// A metric time series.
    Metrics,
    /// A log line.
    Logs,
    /// An AWS API response.
    Aws,
}

impl EvidenceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            EvidenceSource::Kubernetes => "k8s",
            EvidenceSource::Event => "event",
            EvidenceSource::Metrics => "metrics",
            EvidenceSource::Logs => "logs",
            EvidenceSource::Aws => "aws",
        }
    }
}

/// One verifiable fact backing a diagnosis: where to look and what was there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: EvidenceSource,
    /// Where the fact lives: `pod/x: status.containerStatuses[app].lastState.terminated.reason`,
    /// a metric selector, a log source, or an AWS `service:Operation` path.
    pub locator: String,
    /// The observed value.
    pub value: String,
    /// Optional interpretation ("memory grows while request rate is flat").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Evidence {
    pub fn new(
        source: EvidenceSource,
        locator: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            source,
            locator: locator.into(),
            value: value.into(),
            note: None,
        }
    }

    /// A field on a Kubernetes object.
    pub fn field(resource: &ResourceRef, path: &str, value: impl fmt::Display) -> Self {
        Self::new(
            EvidenceSource::Kubernetes,
            format!("{resource}: {path}"),
            value.to_string(),
        )
    }

    pub fn event(resource: &ResourceRef, reason: &str, message: impl Into<String>) -> Self {
        Self::new(
            EvidenceSource::Event,
            format!("{resource}: event {reason}"),
            message,
        )
    }

    pub fn metric(selector: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(EvidenceSource::Metrics, selector, value)
    }

    pub fn log(source: impl Into<String>, line: impl Into<String>) -> Self {
        Self::new(EvidenceSource::Logs, source, line)
    }

    pub fn aws(path: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(EvidenceSource::Aws, path, value)
    }

    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
}

/// A probability-like score in `[0, 1]` for how sure a rule is about its root cause.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Confidence(f64);

impl Confidence {
    pub const CERTAIN: Confidence = Confidence(1.0);

    pub fn new(value: f64) -> Self {
        Self(if value.is_nan() {
            0.0
        } else {
            value.clamp(0.0, 1.0)
        })
    }

    pub fn value(self) -> f64 {
        self.0
    }

    pub fn label(self) -> &'static str {
        match self.0 {
            v if v >= 0.75 => "high",
            v if v >= 0.5 => "medium",
            _ => "low",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.0}%", self.0 * 100.0)
    }
}

/// A competing explanation that was evaluated and ranked lower.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alternative {
    pub root_cause: RootCause,
    pub confidence: Confidence,
    pub reason: String,
}

impl Alternative {
    /// True when the evidence excludes this explanation. A lower-ranked
    /// explanation with some support left is less likely, not ruled out.
    pub fn is_ruled_out(&self) -> bool {
        self.confidence.value() == 0.0
    }
}

/// The unit of output: what is wrong, why, how sure we are, and how to fix it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub category: Category,
    /// The object to act on (usually the owning workload, not the pod).
    pub resource: ResourceRef,
    /// Other objects involved (pods, services, IAM roles...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<ResourceRef>,
    pub root_cause: RootCause,
    /// One or two sentences explaining the probable root cause.
    pub summary: String,
    pub confidence: Confidence,
    pub evidence: Vec<Evidence>,
    pub remediation: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub docs: Vec<String>,
    /// Explanations ranked lower: still possible (confidence above 0) first,
    /// then the ones the evidence rules out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Alternative>,
}

impl Finding {
    /// Ordering used for reports: diagnoses first, then findings that name a
    /// concrete root cause before `undetermined` ones, then severity, then
    /// confidence.
    pub fn rank_cmp(&self, other: &Self) -> std::cmp::Ordering {
        let undetermined = |f: &Self| f.root_cause == RootCause::Undetermined;
        self.kind
            .cmp(&other.kind)
            .then_with(|| undetermined(self).cmp(&undetermined(other)))
            .then_with(|| other.severity.cmp(&self.severity))
            .then_with(|| other.confidence.value().total_cmp(&self.confidence.value()))
            .then_with(|| self.rule_id.cmp(&other.rule_id))
            .then_with(|| self.resource.cmp(&other.resource))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_is_clamped() {
        assert_eq!(Confidence::new(1.7).value(), 1.0);
        assert_eq!(Confidence::new(-1.0).value(), 0.0);
        assert_eq!(Confidence::new(f64::NAN).value(), 0.0);
        assert_eq!(Confidence::new(0.923).to_string(), "92%");
    }

    #[test]
    fn resource_ref_display_matches_kubectl_style() {
        let r = ResourceRef::namespaced("Deployment", "shop", "checkout-api");
        assert_eq!(r.to_string(), "deployment/checkout-api");
        assert_eq!(r.qualified(), "shop/deployment/checkout-api");
    }

    #[test]
    fn severity_orders_ascending() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Low > Severity::Info);
    }
}
