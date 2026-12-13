//! Rule engine: the [`Rule`] trait, the plug-in [`Registry`] and [`Report`].

pub mod differential;
pub mod finding;
pub mod rule;

use serde::Serialize;

pub use differential::{Assessment, DifferentialRule, Hypothesis, Symptom};
pub use finding::{
    Alternative, Category, Confidence, Evidence, EvidenceSource, Finding, FindingKind, ResourceRef,
    Severity,
};
pub use rule::{HypothesisDoc, Rule, RuleMeta};

use crate::snapshot::{ClusterSnapshot, SnapshotMeta};

/// Knobs for a single engine run.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Drop findings below this severity.
    pub min_severity: Option<Severity>,
    /// Only run these rule ids (empty = all).
    pub only: Vec<String>,
    /// Skip these rule ids.
    pub skip: Vec<String>,
    /// Drop hygiene findings entirely.
    pub diagnoses_only: bool,
}

/// An ordered collection of rules. Rules are plug-ins: anything implementing
/// [`Rule`] (Rust or declarative YAML) can be registered.
#[derive(Default)]
pub struct Registry {
    rules: Vec<Box<dyn Rule>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// All built-in Rust and embedded declarative rules.
    pub fn with_builtins() -> Self {
        let mut r = Self::new();
        crate::rules::register_builtins(&mut r);
        r
    }

    /// Registers a rule. Panics on duplicate ids: that is a programming error.
    pub fn register(&mut self, rule: impl Rule + 'static) -> &mut Self {
        self.register_boxed(Box::new(rule))
    }

    pub fn register_boxed(&mut self, rule: Box<dyn Rule>) -> &mut Self {
        assert!(
            self.get(rule.id()).is_none(),
            "duplicate rule id `{}`",
            rule.id()
        );
        self.rules.push(rule);
        self
    }

    /// Like [`Registry::register_boxed`] but returns an error on duplicate ids
    /// (for user-supplied rules).
    pub fn try_register(&mut self, rule: Box<dyn Rule>) -> anyhow::Result<()> {
        if self.get(rule.id()).is_some() {
            anyhow::bail!("duplicate rule id `{}`", rule.id());
        }
        self.rules.push(rule);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&dyn Rule> {
        self.rules.iter().find(|r| r.id() == id).map(AsRef::as_ref)
    }

    pub fn iter(&self) -> impl Iterator<Item = &dyn Rule> {
        self.rules.iter().map(AsRef::as_ref)
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Runs every selected rule and returns the ranked report.
    pub fn run(&self, snapshot: &ClusterSnapshot, opts: &RunOptions) -> Report {
        let selected: Vec<&dyn Rule> = self
            .iter()
            .filter(|r| opts.only.is_empty() || opts.only.iter().any(|id| id == r.id()))
            .filter(|r| !opts.skip.iter().any(|id| id == r.id()))
            .filter(|r| !(opts.diagnoses_only && r.meta().kind == FindingKind::Hygiene))
            .collect();

        let mut findings: Vec<Finding> = selected
            .iter()
            .flat_map(|r| r.evaluate(snapshot))
            .filter(|f| opts.min_severity.is_none_or(|min| f.severity >= min))
            .collect();
        findings.sort_by(Finding::rank_cmp);
        let status = DiagnosisStatus::of(&findings);

        Report {
            tool: ToolInfo::current(),
            snapshot: snapshot.meta.clone(),
            rules_evaluated: selected.len(),
            status,
            findings,
            warnings: snapshot.warnings.clone(),
        }
    }
}

/// Name and version of the producing tool.
#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
}

impl ToolInfo {
    pub fn current() -> Self {
        Self {
            name: env!("CARGO_PKG_NAME"),
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

/// Whether the run produced a root-cause diagnosis at all.
///
/// Hygiene findings are latent risks, never an explanation of an incident.
/// When no diagnostic rule matched, the honest answer is "no diagnosis", and
/// hygiene findings are listed separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosisStatus {
    /// At least one diagnostic rule named a root cause.
    Diagnosed,
    /// A symptom was detected but no hypothesis fit (`undetermined`).
    Undetermined,
    /// No diagnostic rule matched anything.
    NoDiagnosis,
}

impl DiagnosisStatus {
    fn of(findings: &[Finding]) -> Self {
        let mut diagnoses = findings
            .iter()
            .filter(|f| f.kind == FindingKind::Diagnosis)
            .peekable();
        if diagnoses.peek().is_none() {
            return Self::NoDiagnosis;
        }
        if diagnoses.all(|f| f.root_cause == crate::categories::RootCause::Undetermined) {
            Self::Undetermined
        } else {
            Self::Diagnosed
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Diagnosed => "diagnosed",
            Self::Undetermined => "undetermined",
            Self::NoDiagnosis => "no-diagnosis",
        }
    }
}

/// Ranked output of an engine run.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: ToolInfo,
    pub snapshot: SnapshotMeta,
    pub rules_evaluated: usize,
    /// `diagnosed`, `undetermined` or `no-diagnosis`.
    pub status: DiagnosisStatus,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Report {
    /// The primary diagnosis: the highest-ranked *diagnosis*. Hygiene
    /// findings are never returned here, even when they are the only findings.
    pub fn top(&self) -> Option<&Finding> {
        self.diagnoses().next()
    }

    pub fn diagnoses(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.kind == FindingKind::Diagnosis)
    }

    pub fn hygiene(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.kind == FindingKind::Hygiene)
    }

    pub fn count_at_least(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= severity)
            .count()
    }

    /// Highest severity present, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}
