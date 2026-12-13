//! Differential diagnosis: one symptom, many competing root causes.
//!
//! A [`DifferentialRule`] couples a [`Symptom`] detector ("this container was
//! OOMKilled") with a set of [`Hypothesis`] plugins ("memory leak", "limit too
//! low", ...). Every hypothesis scores the same case from the evidence; the
//! best-supported one becomes the finding's root cause and the rest are kept as
//! [`Alternative`]s so the report can say what was ruled out and why.
//!
//! Adding a new variant of a known symptom is one `impl Hypothesis` plus one
//! `.with(...)` call; nothing else changes.

use super::finding::{Alternative, Confidence, Evidence, Finding, ResourceRef, Severity};
use super::rule::{HypothesisDoc, Rule, RuleMeta};
use crate::categories::RootCause;
use crate::snapshot::ClusterSnapshot;

/// The result of scoring one hypothesis against one case.
#[derive(Debug, Clone)]
pub struct Assessment {
    pub root_cause: RootCause,
    /// `0.0..=1.0`; hypotheses should calibrate so that "explicit error message
    /// naming the cause" is ~0.9 and "consistent but circumstantial" ~0.5.
    pub confidence: f64,
    pub summary: String,
    pub evidence: Vec<Evidence>,
    pub remediation: Vec<String>,
    pub docs: Vec<String>,
    /// Overrides the rule's default severity when set.
    pub severity: Option<Severity>,
    /// Extra related resources (e.g. the IAM role, the NetworkPolicy).
    pub related: Vec<ResourceRef>,
}

impl Assessment {
    pub fn new(root_cause: RootCause, confidence: f64, summary: impl Into<String>) -> Self {
        Self {
            root_cause,
            confidence,
            summary: summary.into(),
            evidence: Vec::new(),
            remediation: Vec::new(),
            docs: Vec::new(),
            severity: None,
            related: Vec::new(),
        }
    }

    /// An explicit "checked and excluded" verdict: never selected as the root
    /// cause, but shown under "ruled out" with the reason.
    pub fn ruled_out(root_cause: RootCause, reason: impl Into<String>) -> Self {
        Self::new(root_cause, 0.0, reason)
    }

    #[must_use]
    pub fn evidence(mut self, evidence: impl IntoIterator<Item = Evidence>) -> Self {
        self.evidence.extend(evidence);
        self
    }

    #[must_use]
    pub fn remediation<I, S>(mut self, steps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.remediation.extend(steps.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn docs<I, S>(mut self, docs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.docs.extend(docs.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    #[must_use]
    pub fn related(mut self, r: ResourceRef) -> Self {
        self.related.push(r);
        self
    }
}

/// Detects occurrences ("cases") of one observable symptom.
pub trait Symptom: Send + Sync {
    /// Everything the hypotheses need to know about one occurrence.
    type Case;

    fn detect(&self, snapshot: &ClusterSnapshot) -> Vec<Self::Case>;

    /// The object to report on, plus related objects (pods, containers...).
    fn subject(&self, case: &Self::Case) -> (ResourceRef, Vec<ResourceRef>);

    /// Short, case-specific title ("Container app OOMKilled 6 times").
    fn headline(&self, case: &Self::Case) -> String;

    /// Evidence that the symptom exists at all (shared by all hypotheses).
    fn symptom_evidence(&self, case: &Self::Case) -> Vec<Evidence>;

    /// Used when no hypothesis matches. `None` suppresses the finding (for
    /// symptoms that are only meaningful once a cause is identified).
    fn fallback(&self, snapshot: &ClusterSnapshot, case: &Self::Case) -> Option<Assessment>;
}

/// One candidate explanation for a symptom.
pub trait Hypothesis<C>: Send + Sync {
    fn root_cause(&self) -> RootCause;

    /// The distinguishing evidence this hypothesis looks for (for `explain`).
    fn looks_for(&self) -> &'static str;

    /// Returns `None` when the hypothesis does not apply, or
    /// [`Assessment::ruled_out`] to record *why* it was excluded.
    fn assess(&self, snapshot: &ClusterSnapshot, case: &C) -> Option<Assessment>;
}

/// A [`Rule`] built from a symptom detector and pluggable hypotheses.
pub struct DifferentialRule<S: Symptom> {
    meta: RuleMeta,
    symptom: S,
    hypotheses: Vec<Box<dyn Hypothesis<S::Case>>>,
}

impl<S: Symptom> DifferentialRule<S> {
    pub fn new(meta: RuleMeta, symptom: S) -> Self {
        Self {
            meta,
            symptom,
            hypotheses: Vec::new(),
        }
    }

    /// Registers another competing explanation.
    #[must_use]
    pub fn with(mut self, hypothesis: impl Hypothesis<S::Case> + 'static) -> Self {
        self.hypotheses.push(Box::new(hypothesis));
        self
    }

    fn diagnose(&self, snapshot: &ClusterSnapshot, case: &S::Case) -> Option<Finding> {
        let (mut candidates, ruled_out): (Vec<Assessment>, Vec<Assessment>) = self
            .hypotheses
            .iter()
            .filter_map(|h| h.assess(snapshot, case))
            .partition(|a| a.confidence > 0.0);
        // Stable sort keeps registration order as the tie-breaker.
        candidates.sort_by(|a, b| b.confidence.total_cmp(&a.confidence));

        let mut iter = candidates.into_iter();
        let best = match iter.next() {
            Some(best) => best,
            None => self.symptom.fallback(snapshot, case)?,
        };
        let alternatives = iter
            .chain(ruled_out)
            .map(|a| Alternative {
                root_cause: a.root_cause,
                confidence: Confidence::new(a.confidence),
                reason: a.summary,
            })
            .collect();

        let (resource, mut related) = self.symptom.subject(case);
        related.extend(best.related);
        let mut evidence = self.symptom.symptom_evidence(case);
        // Hypotheses often re-cite the symptom's evidence; keep the first copy.
        for e in best.evidence {
            if !evidence
                .iter()
                .any(|x| x.locator == e.locator && x.value == e.value)
            {
                evidence.push(e);
            }
        }
        let mut docs = best.docs;
        docs.extend(self.meta.docs.iter().cloned());
        docs.dedup();

        Some(Finding {
            rule_id: self.meta.id.clone(),
            title: self.symptom.headline(case),
            kind: self.meta.kind,
            severity: best.severity.unwrap_or(self.meta.severity),
            category: self.meta.category,
            resource,
            related,
            root_cause: best.root_cause,
            summary: best.summary,
            confidence: Confidence::new(best.confidence),
            evidence,
            remediation: best.remediation,
            docs,
            alternatives,
        })
    }
}

impl<S: Symptom> Rule for DifferentialRule<S> {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, snapshot: &ClusterSnapshot) -> Vec<Finding> {
        self.symptom
            .detect(snapshot)
            .iter()
            .filter_map(|case| self.diagnose(snapshot, case))
            .collect()
    }

    fn hypotheses(&self) -> Vec<HypothesisDoc> {
        self.hypotheses
            .iter()
            .map(|h| HypothesisDoc {
                root_cause: h.root_cause(),
                looks_for: h.looks_for().to_owned(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::finding::Category;

    struct Always;
    impl Symptom for Always {
        type Case = u8;
        fn detect(&self, _: &ClusterSnapshot) -> Vec<u8> {
            vec![1]
        }
        fn subject(&self, _: &u8) -> (ResourceRef, Vec<ResourceRef>) {
            (ResourceRef::namespaced("Pod", "ns", "p"), vec![])
        }
        fn headline(&self, _: &u8) -> String {
            "symptom".into()
        }
        fn symptom_evidence(&self, _: &u8) -> Vec<Evidence> {
            vec![]
        }
        fn fallback(&self, _: &ClusterSnapshot, _: &u8) -> Option<Assessment> {
            Some(Assessment::new(RootCause::Undetermined, 0.2, "unknown"))
        }
    }

    struct Fixed(RootCause, f64);
    impl Hypothesis<u8> for Fixed {
        fn root_cause(&self) -> RootCause {
            self.0
        }
        fn looks_for(&self) -> &'static str {
            "test"
        }
        fn assess(&self, _: &ClusterSnapshot, _: &u8) -> Option<Assessment> {
            (self.1 >= 0.0).then(|| Assessment::new(self.0, self.1, "x"))
        }
    }

    fn meta() -> RuleMeta {
        RuleMeta::new("t", "t", Severity::High, Category::Reliability)
    }

    #[test]
    fn best_hypothesis_wins_and_rest_become_alternatives() {
        let rule = DifferentialRule::new(meta(), Always)
            .with(Fixed(RootCause::ApplicationMemoryLeak, 0.4))
            .with(Fixed(RootCause::TrafficSpike, 0.8))
            .with(Fixed(RootCause::SidecarMemoryBloat, 0.0))
            .with(Fixed(RootCause::MemoryLimitTooLow, -1.0));
        let findings = rule.evaluate(&ClusterSnapshot::default());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].root_cause, RootCause::TrafficSpike);
        // The leak (0.4) and the explicitly ruled-out sidecar (0.0) are listed.
        assert_eq!(findings[0].alternatives.len(), 2);
        assert_eq!(findings[0].alternatives[1].confidence.value(), 0.0);
        assert_eq!(rule.hypotheses().len(), 4);
    }

    #[test]
    fn fallback_used_when_nothing_matches() {
        let rule = DifferentialRule::new(meta(), Always).with(Fixed(RootCause::TrafficSpike, 0.0));
        let findings = rule.evaluate(&ClusterSnapshot::default());
        assert_eq!(findings[0].root_cause, RootCause::Undetermined);
    }
}
