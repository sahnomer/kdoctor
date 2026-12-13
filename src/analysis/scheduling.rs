//! Parsing kube-scheduler `FailedScheduling` messages.
//!
//! `0/5 nodes are available: 2 Insufficient cpu, 3 node(s) had untolerated
//! taint {dedicated: gpu}. preemption: 0/5 nodes are available: ...`
//!
//! Scheduler wording drifts between Kubernetes releases, so clauses are
//! classified into [`SchedReason`]s by a table of known phrasings per release
//! instead of a single substring:
//!
//! | Reason              | Phrasings (oldest first)                                                     |
//! |---------------------|------------------------------------------------------------------------------|
//! | untolerated taint   | `had taint {k: v}, that the pod didn't tolerate` (<=1.24), `had untolerated taint {k: v}` (1.25+), `had untolerated taint(s)` |
//! | cordoned            | `were unschedulable`, `had taint {node.kubernetes.io/unschedulable: }...`     |
//! | node selector       | `didn't match node selector` (<=1.19), `didn't match Pod's node affinity` (1.20-1.21), `didn't match Pod's node affinity/selector` (1.22+) |
//! | volume node affinity| `had volume node affinity conflict` (<=1.26), `didn't match PersistentVolume's node affinity` (1.27+), `had no available volume zone` |
//! | insufficient        | `Insufficient cpu|memory|ephemeral-storage|<extended resource>`, `Too many pods` |
//! | unbound PVC         | `pod has unbound immediate PersistentVolumeClaims`, `persistentvolumeclaim "x" not found` |
//! | pod (anti-)affinity | `didn't match pod affinity rules`, `didn't match pod anti-affinity rules`, `didn't satisfy existing pods anti-affinity rules` |
//! | topology spread     | `didn't match pod topology spread constraints`                               |
//! | ports               | `didn't have free ports for the requested pod ports`                        |
//!
//! Rules should still prefer structured evidence (node labels, taints, PV
//! node affinity) and use these messages as corroboration.

use std::sync::LazyLock;

use k8s_openapi::api::core::v1::{Node, NodeSelectorRequirement, PodSpec, Taint, Toleration};
use regex::Regex;

use crate::snapshot::labels;

/// One `<count> <reason>` clause of a FailedScheduling message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    pub nodes: u32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchedulingFailure {
    pub total_nodes: Option<u32>,
    pub clauses: Vec<Clause>,
}

/// What a scheduler clause means, independent of the release's wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchedReason {
    Insufficient,
    TooManyPods,
    UntoleratedTaint,
    Unschedulable,
    NodeSelector,
    VolumeNodeAffinity,
    UnboundPvc,
    PodAffinity,
    TopologySpread,
    Ports,
}

static REASONS: LazyLock<Vec<(SchedReason, Regex)>> = LazyLock::new(|| {
    let r = |re: &str| Regex::new(re).expect("valid regex");
    vec![
        (SchedReason::Insufficient, r(r"(?i)^insufficient\s")),
        (SchedReason::TooManyPods, r(r"(?i)too many pods")),
        // Cordon shows up as its own clause or as a taint clause naming the
        // unschedulable taint; check it before the generic taint phrasing.
        (
            SchedReason::Unschedulable,
            r(r"(?i)(were unschedulable|node\.kubernetes\.io/unschedulable)"),
        ),
        (
            SchedReason::UntoleratedTaint,
            r(r"(?i)(untolerated taint|had taints? \{|that the pod didn't tolerate)"),
        ),
        (
            SchedReason::VolumeNodeAffinity,
            r(
                r"(?i)(volume node affinity conflict|didn't match persistentvolume'?s node affinity|no available volume zone)",
            ),
        ),
        (
            SchedReason::NodeSelector,
            r(r"(?i)(didn't match (pod'?s )?node (affinity|selector)|match ?node ?selector)"),
        ),
        (
            SchedReason::UnboundPvc,
            r(
                r#"(?i)(unbound (immediate )?persistentvolumeclaims|persistentvolumeclaim "?[^"\s]+"? not found)"#,
            ),
        ),
        (
            SchedReason::PodAffinity,
            r(r"(?i)(pod affinity|anti-affinity|inter-pod affinity)"),
        ),
        (SchedReason::TopologySpread, r(r"(?i)topology spread")),
        (SchedReason::Ports, r(r"(?i)free ports")),
    ]
});

/// Classifies one clause reason (`node(s) had untolerated taint {...}`).
pub fn classify(reason: &str) -> Option<SchedReason> {
    REASONS
        .iter()
        .find(|(_, re)| re.is_match(reason.trim()))
        .map(|(k, _)| *k)
}

static HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+)/(\d+) nodes are available:?").expect("valid regex"));
/// Start of a clause: `<count> ` at the beginning or after a comma. Reasons
/// themselves may contain commas (`had taint {k: v}, that the pod didn't
/// tolerate`), so the body is split at clause starts, not at every comma.
static CLAUSE_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|,\s*)(\d+)\s+").expect("valid regex"));

pub fn parse(message: &str) -> SchedulingFailure {
    // Ignore the preemption post-mortem, it repeats the node count.
    let main = message.split(" preemption:").next().unwrap_or(message);
    let Some(h) = HEADER.captures(main) else {
        return SchedulingFailure::default();
    };
    let total_nodes = h[2].parse().ok();
    let body = main[h.get(0).map_or(0, |m| m.end())..]
        .trim()
        .trim_end_matches(',')
        .trim_end_matches('.');
    let starts: Vec<(usize, usize, u32)> = CLAUSE_START
        .captures_iter(body)
        .filter_map(|c| {
            let whole = c.get(0)?;
            Some((whole.start(), whole.end(), c[1].parse().ok()?))
        })
        .collect();
    let clauses = starts
        .iter()
        .enumerate()
        .map(|(i, &(_, text_start, nodes))| {
            let end = starts.get(i + 1).map_or(body.len(), |n| n.0);
            let text = &body[text_start..end];
            // Newer releases append free-text sentences ("... node affinity.
            // no new claims to deallocate"): keep only the first sentence.
            let reason = text.split(". ").next().unwrap_or(text);
            Clause {
                nodes,
                reason: reason
                    .trim()
                    .trim_end_matches(',')
                    .trim_end_matches('.')
                    .to_owned(),
            }
        })
        .collect();
    SchedulingFailure {
        total_nodes,
        clauses,
    }
}

impl SchedulingFailure {
    /// Nodes rejected for a reason containing `needle` (case-insensitive).
    pub fn nodes_with(&self, needle: &str) -> u32 {
        let needle = needle.to_ascii_lowercase();
        self.clauses
            .iter()
            .filter(|c| c.reason.to_ascii_lowercase().contains(&needle))
            .map(|c| c.nodes)
            .sum()
    }

    /// Nodes rejected for a classified reason.
    pub fn nodes_for(&self, reason: SchedReason) -> u32 {
        self.clauses
            .iter()
            .filter(|c| classify(&c.reason) == Some(reason))
            .map(|c| c.nodes)
            .sum()
    }

    /// Share of nodes rejected for a classified reason, in `[0, 1]`.
    pub fn share_for(&self, reason: SchedReason) -> f64 {
        f64::from(self.nodes_for(reason)) / f64::from(self.total())
    }

    fn total(&self) -> u32 {
        self.total_nodes
            .filter(|t| *t > 0)
            .unwrap_or_else(|| self.clauses.iter().map(|c| c.nodes).sum::<u32>().max(1))
    }

    /// Share of nodes rejected for `needle`, in `[0, 1]`.
    pub fn share(&self, needle: &str) -> f64 {
        let total = self
            .total_nodes
            .filter(|t| *t > 0)
            .unwrap_or_else(|| self.clauses.iter().map(|c| c.nodes).sum::<u32>().max(1));
        f64::from(self.nodes_with(needle)) / f64::from(total)
    }
}

/// Kubernetes toleration semantics for one taint.
pub fn tolerates(tolerations: &[Toleration], taint: &Taint) -> bool {
    tolerations.iter().any(|t| {
        let key_ok = match t.key.as_deref() {
            None | Some("") => t.operator.as_deref() == Some("Exists"),
            Some(k) => k == taint.key,
        };
        let value_ok = match t.operator.as_deref() {
            Some("Exists") => true,
            _ => t.value.as_deref().unwrap_or("") == taint.value.as_deref().unwrap_or(""),
        };
        let effect_ok = t
            .effect
            .as_deref()
            .is_none_or(|e| e.is_empty() || e == taint.effect);
        key_ok && value_ok && effect_ok
    })
}

/// Scheduling-relevant taints on `node` that the pod does not tolerate.
pub fn blocking_taints<'a>(spec: &PodSpec, node: &'a Node) -> Vec<&'a Taint> {
    let tolerations = spec.tolerations.as_deref().unwrap_or_default();
    node.spec
        .iter()
        .flat_map(|s| s.taints.iter().flatten())
        .filter(|t| t.effect == "NoSchedule" || t.effect == "NoExecute")
        .filter(|t| !tolerates(tolerations, t))
        .collect()
}

fn requirement_matches(
    r: &NodeSelectorRequirement,
    node_labels: &std::collections::BTreeMap<String, String>,
) -> bool {
    let value = node_labels.get(&r.key);
    let values = r.values.as_deref().unwrap_or_default();
    let num = |s: &str| s.parse::<i64>().ok();
    match r.operator.as_str() {
        "In" => value.is_some_and(|v| values.contains(v)),
        "NotIn" => value.is_none_or(|v| !values.contains(v)),
        "Exists" => value.is_some(),
        "DoesNotExist" => value.is_none(),
        "Gt" => value
            .and_then(|v| num(v))
            .zip(values.first().and_then(|v| num(v)))
            .is_some_and(|(a, b)| a > b),
        "Lt" => value
            .and_then(|v| num(v))
            .zip(values.first().and_then(|v| num(v)))
            .is_some_and(|(a, b)| a < b),
        _ => false,
    }
}

/// Does `node` satisfy the pod's nodeSelector and required node affinity?
/// (Taints are evaluated separately.)
/// Does `node` satisfy a required NodeSelector (e.g. a PV's nodeAffinity)?
pub fn node_selector_matches(sel: &k8s_openapi::api::core::v1::NodeSelector, node: &Node) -> bool {
    let node_labels = labels(&node.metadata);
    sel.node_selector_terms.iter().any(|term| {
        term.match_expressions
            .iter()
            .flatten()
            .all(|r| requirement_matches(r, node_labels))
    })
}

/// Is the node accepting new pods (not cordoned, Ready unless unknown)?
pub fn node_schedulable(node: &Node) -> bool {
    let cordoned = node
        .spec
        .as_ref()
        .and_then(|s| s.unschedulable)
        .unwrap_or(false);
    let not_ready = node
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .and_then(|c| c.iter().find(|c| c.type_ == "Ready"))
        .is_some_and(|c| c.status == "False");
    !cordoned && !not_ready
}

pub fn node_selected(spec: &PodSpec, node: &Node) -> bool {
    let node_labels = labels(&node.metadata);
    let selector_ok = spec
        .node_selector
        .iter()
        .flatten()
        .all(|(k, v)| node_labels.get(k) == Some(v));
    let affinity_ok = spec
        .affinity
        .as_ref()
        .and_then(|a| a.node_affinity.as_ref())
        .and_then(|na| {
            na.required_during_scheduling_ignored_during_execution
                .as_ref()
        })
        .is_none_or(|ns| {
            ns.node_selector_terms.iter().any(|term| {
                term.match_expressions
                    .iter()
                    .flatten()
                    .all(|r| requirement_matches(r, node_labels))
            })
        });
    selector_ok && affinity_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toleration_semantics() {
        let taint = Taint {
            key: "nvidia.com/gpu".into(),
            value: Some("true".into()),
            effect: "NoSchedule".into(),
            ..Default::default()
        };
        let equal = Toleration {
            key: Some("nvidia.com/gpu".into()),
            operator: Some("Equal".into()),
            value: Some("true".into()),
            effect: Some("NoSchedule".into()),
            ..Default::default()
        };
        let exists_all = Toleration {
            operator: Some("Exists".into()),
            ..Default::default()
        };
        let other = Toleration {
            key: Some("dedicated".into()),
            operator: Some("Exists".into()),
            ..Default::default()
        };
        assert!(tolerates(&[equal], &taint));
        assert!(tolerates(&[exists_all], &taint));
        assert!(!tolerates(&[other], &taint));
    }

    #[test]
    fn parses_mixed_reasons() {
        let f = parse(
            "0/5 nodes are available: 2 Insufficient cpu, 3 node(s) had untolerated taint {dedicated: gpu}. preemption: 0/5 nodes are available: 5 Preemption is not helpful for scheduling.",
        );
        assert_eq!(f.total_nodes, Some(5));
        assert_eq!(f.clauses.len(), 2);
        assert_eq!(f.nodes_with("insufficient"), 2);
        assert_eq!(f.nodes_with("untolerated taint"), 3);
        assert!((f.share("taint") - 0.6).abs() < 1e-9);
    }

    #[test]
    fn classifies_wording_across_releases() {
        use SchedReason::*;
        for (msg, want) in [
            (
                "node(s) had volume node affinity conflict",
                VolumeNodeAffinity,
            ),
            (
                "node(s) didn't match PersistentVolume's node affinity",
                VolumeNodeAffinity,
            ),
            ("node(s) had no available volume zone", VolumeNodeAffinity),
            (
                "node(s) had taint {dedicated: gpu}, that the pod didn't tolerate",
                UntoleratedTaint,
            ),
            (
                "node(s) had untolerated taint {dedicated: gpu}",
                UntoleratedTaint,
            ),
            ("node(s) had untolerated taint(s)", UntoleratedTaint),
            ("node(s) were unschedulable", Unschedulable),
            (
                "node(s) had untolerated taint {node.kubernetes.io/unschedulable: }",
                Unschedulable,
            ),
            ("node(s) didn't match node selector", NodeSelector),
            ("node(s) didn't match Pod's node affinity", NodeSelector),
            (
                "node(s) didn't match Pod's node affinity/selector",
                NodeSelector,
            ),
            ("Insufficient cpu", Insufficient),
            ("Insufficient nvidia.com/gpu", Insufficient),
            ("Too many pods", TooManyPods),
            ("node(s) didn't match pod anti-affinity rules", PodAffinity),
            (
                "node(s) didn't match pod topology spread constraints",
                TopologySpread,
            ),
            (
                "node(s) didn't have free ports for the requested pod ports",
                Ports,
            ),
        ] {
            assert_eq!(classify(msg), Some(want), "{msg}");
        }
    }

    #[test]
    fn strips_trailing_sentences_from_newer_releases() {
        let f = parse(
            "0/2 nodes are available: 2 node(s) didn't match PersistentVolume's node affinity. no new claims to deallocate, preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.",
        );
        assert_eq!(f.clauses.len(), 1);
        assert_eq!(
            f.clauses[0].reason,
            "node(s) didn't match PersistentVolume's node affinity"
        );
        assert_eq!(f.share_for(SchedReason::VolumeNodeAffinity), 1.0);
        let f = parse(
            "0/2 nodes are available: 2 Insufficient cpu. no new claims to deallocate, preemption: 0/2 nodes are available: 2 No preemption victims found for incoming pod.",
        );
        assert_eq!(f.clauses[0].reason, "Insufficient cpu");
    }

    #[test]
    fn non_scheduling_messages_are_empty() {
        assert_eq!(
            parse("Back-off restarting failed container"),
            SchedulingFailure::default()
        );
    }
}
