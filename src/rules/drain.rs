//! `drain-blocked`: a node drain / node group upgrade does not finish. Why?
//!
//! | Hypothesis                 | Distinguishing evidence                                              |
//! |----------------------------|----------------------------------------------------------------------|
//! | PDB blocks eviction        | a PDB selecting pods on the draining node has `disruptionsAllowed: 0`;|
//! |                            | evictions answered 429 "would violate the pod's disruption budget";  |
//! |                            | EKS update error `PodEvictionFailure`                                |
//! | wildcard toleration        | a non-DaemonSet workload tolerates every taint (`operator: Exists`,  |
//! |                            | no key), its evicted pods come back on the cordoned node (created    |
//! |                            | after the cordon), evictions keep *succeeding*                       |
//!
//! The symptom is a cordoned node that still runs evictable pods, an EKS node
//! group update stuck/failed on pod eviction, or refused evictions.

use std::collections::BTreeSet;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::{Node, Pod};
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use serde_json::Value;

use super::common::{pod_events, regex};
use crate::analysis::{pod, selector};
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::{ClusterSnapshot, LogRecord, labels, name_of};

const DOC_PDB: &str = "https://kubernetes.io/docs/tasks/run-application/configure-pdb/";
const DOC_DRAIN: &str = "https://kubernetes.io/docs/tasks/administer-cluster/safely-drain-node/";
const DOC_MNG: &str =
    "https://docs.aws.amazon.com/eks/latest/userguide/managed-node-update-behavior.html";
const UNSCHEDULABLE_TAINT: &str = "node.kubernetes.io/unschedulable";

pub fn rule() -> DifferentialRule<DrainSymptom> {
    let meta = RuleMeta::new(
        "drain-blocked",
        "Node drain / node group upgrade blocked",
        Severity::Medium,
        Category::Upgrade,
    )
    .describe(
        "Detects node drains that do not finish (cordoned nodes still running evictable pods, \
         EKS managed node group updates failing with PodEvictionFailure, refused evictions) and \
         discriminates a PodDisruptionBudget that allows zero disruptions from a workload whose \
         wildcard toleration lets its evicted pods land back on the draining node.",
    )
    .docs([DOC_DRAIN]);
    DifferentialRule::new(meta, DrainSymptom)
        .with(PdbBlocksEviction)
        .with(WildcardToleration)
}

/// One eviction attempt seen in apiserver audit logs.
#[derive(Debug, Clone)]
pub struct Eviction {
    pub namespace: String,
    pub pod: String,
    pub code: Option<i64>,
    pub message: String,
    pub ts: Option<Timestamp>,
}

#[derive(Debug, Clone)]
pub struct DrainCase {
    /// Cordoned nodes (may be empty when only the EKS update reports the problem).
    pub nodes: Vec<String>,
    /// EKS node group from `eks:DescribeUpdate` / node labels, if known.
    pub nodegroup: Option<String>,
    /// `(update id, status, error codes/messages)` from EKS.
    pub eks_update: Option<(String, String, Vec<String>)>,
    pub evictions: Vec<Eviction>,
}

impl DrainCase {
    fn nodes<'a>(&self, snap: &'a ClusterSnapshot) -> Vec<&'a Node> {
        self.nodes.iter().filter_map(|n| snap.node(n)).collect()
    }

    /// Evictable pods (not DaemonSet, not mirror, not finished) on the nodes.
    fn stranded<'a>(&self, snap: &'a ClusterSnapshot) -> Vec<&'a Pod> {
        snap.k8s
            .pods
            .iter()
            .filter(|p| {
                pod::spec(p)
                    .and_then(|s| s.node_name.as_deref())
                    .is_some_and(|n| self.nodes.iter().any(|x| x == n))
            })
            .filter(|p| evictable(p))
            .collect()
    }

    /// When the drain started: the cordon taint's timeAdded, else the first
    /// eviction attempt.
    fn started(&self, snap: &ClusterSnapshot) -> Option<Timestamp> {
        let from_taints = self
            .nodes(snap)
            .iter()
            .flat_map(|n| n.spec.iter().flat_map(|s| s.taints.iter().flatten()))
            .filter(|t| t.key == UNSCHEDULABLE_TAINT)
            .filter_map(|t| t.time_added.as_ref().map(|t| t.0))
            .min();
        from_taints.or_else(|| self.evictions.iter().filter_map(|e| e.ts).min())
    }
}

fn evictable(p: &Pod) -> bool {
    let owner_kind = p
        .metadata
        .owner_references
        .iter()
        .flatten()
        .find(|o| o.controller.unwrap_or(true))
        .map(|o| o.kind.as_str());
    let mirror =
        crate::snapshot::annotations(&p.metadata).contains_key("kubernetes.io/config.mirror");
    let done = matches!(pod::phase(p), "Succeeded" | "Failed");
    owner_kind != Some("DaemonSet") && !mirror && !done
}

/// Audit-log eviction records (`audit.k8s.io/v1` events, either as the log
/// message JSON or as structured fields of the record).
fn evictions(snap: &ClusterSnapshot) -> Vec<Eviction> {
    let fields = |r: &LogRecord| -> Option<Value> {
        if r.extra.contains_key("objectRef") {
            return Some(Value::Object(r.extra.clone()));
        }
        let v: Value = serde_json::from_str(&r.message).ok()?;
        v.get("objectRef").is_some().then_some(v)
    };
    let mut out = Vec::new();
    for r in &snap.logs {
        if let Some(v) = fields(r) {
            let obj = &v["objectRef"];
            if obj.get("subresource").and_then(Value::as_str) != Some("eviction") {
                continue;
            }
            let ts = v
                .get("requestReceivedTimestamp")
                .or_else(|| v.get("stageTimestamp"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .or(r.ts);
            out.push(Eviction {
                namespace: obj["namespace"].as_str().unwrap_or_default().to_owned(),
                pod: obj["name"].as_str().unwrap_or_default().to_owned(),
                code: v.pointer("/responseStatus/code").and_then(Value::as_i64),
                message: v
                    .pointer("/responseStatus/message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                ts,
            });
        } else if regex!(r"(?i)(evict|disruption budget)").is_match(&r.message) {
            // Plain-text drain output (`kubectl drain`, node-manager, Karpenter).
            let pod_re = regex!(r#"(?i)(?:evict(?:ing)? pod|pod)[ "/]+([a-z0-9-]+)/([a-z0-9.-]+)"#);
            let refused = regex!(r"(?i)(violate the pod's disruption budget|TooManyRequests|429)")
                .is_match(&r.message);
            if let Some(c) = pod_re.captures(&r.message) {
                out.push(Eviction {
                    namespace: c[1].to_owned(),
                    pod: c[2].to_owned(),
                    code: refused.then_some(429),
                    message: r.message.clone(),
                    ts: r.ts,
                });
            }
        }
    }
    out
}

/// `(update id, status, errors, nodegroup)` of the newest EKS node group
/// update that failed or is still running.
fn eks_update(snap: &ClusterSnapshot) -> Option<(String, String, Vec<String>, Option<String>)> {
    snap.aws
        .responses("eks:DescribeUpdate")
        .filter_map(|r| r.get("update"))
        .filter_map(|u| {
            let status = u.get("status")?.as_str()?.to_owned();
            let errors: Vec<String> = u
                .get("errors")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|e| {
                    format!(
                        "{}: {}",
                        e.get("errorCode").and_then(Value::as_str).unwrap_or("?"),
                        e.get("errorMessage").and_then(Value::as_str).unwrap_or("")
                    )
                })
                .collect();
            let nodegroup = u
                .get("params")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|p| p.get("type").and_then(Value::as_str) == Some("NodegroupName"))
                .and_then(|p| p.get("value")?.as_str().map(str::to_owned));
            (status != "Successful" || !errors.is_empty()).then(|| {
                (
                    u.get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("?")
                        .to_owned(),
                    status,
                    errors,
                    nodegroup,
                )
            })
        })
        .last()
}

pub struct DrainSymptom;

impl Symptom for DrainSymptom {
    type Case = DrainCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<DrainCase> {
        let ev = evictions(snap);
        let update = eks_update(snap);
        let mut nodes: Vec<String> = snap
            .k8s
            .nodes
            .iter()
            .filter(|n| n.spec.as_ref().and_then(|s| s.unschedulable) == Some(true))
            .map(|n| name_of(&n.metadata).to_owned())
            .collect();
        nodes.sort();
        let case = DrainCase {
            nodes,
            nodegroup: None,
            eks_update: None,
            evictions: ev,
        };
        let stranded = case.stranded(snap);
        let refused = case.evictions.iter().any(|e| e.code == Some(429));
        let event_refusals = snap.k8s.events.iter().any(|e| {
            regex!(r"(?i)(violate the pod's disruption budget|cannot evict|eviction (blocked|failed)|pdb .*prevent)")
                .is_match(e.message.as_deref().unwrap_or_default())
        });
        let update_stuck = update.as_ref().is_some_and(|(_, status, errors, _)| {
            status == "Failed"
                || errors.iter().any(|e| e.contains("PodEvictionFailure"))
                || status == "InProgress"
        });
        if stranded.is_empty() && !refused && !event_refusals && !update_stuck {
            return Vec::new();
        }
        let nodegroup = update.as_ref().and_then(|u| u.3.clone()).or_else(|| {
            case.nodes(snap).iter().find_map(|n| {
                let l = labels(&n.metadata);
                l.get("eks.amazonaws.com/nodegroup")
                    .or_else(|| l.get("karpenter.sh/nodepool"))
                    .cloned()
            })
        });
        vec![DrainCase {
            nodegroup,
            eks_update: update.map(|(id, s, e, _)| (id, s, e)),
            ..case
        }]
    }

    fn subject(&self, case: &DrainCase) -> (ResourceRef, Vec<ResourceRef>) {
        let nodes: Vec<ResourceRef> = case
            .nodes
            .iter()
            .map(|n| ResourceRef::new("Node", None, n.clone()))
            .collect();
        match (&case.nodegroup, nodes.first()) {
            (Some(ng), _) => (ResourceRef::new("NodeGroup", None, ng.clone()), nodes),
            (None, Some(first)) => (first.clone(), nodes[1..].to_vec()),
            (None, None) => (ResourceRef::new("Cluster", None, "nodes"), nodes),
        }
    }

    fn headline(&self, case: &DrainCase) -> String {
        match (&case.eks_update, case.nodes.len()) {
            (Some((_, status, _)), _) => format!(
                "Node group update {} ({} cordoned node(s) still draining)",
                status.to_ascii_lowercase(),
                case.nodes.len()
            ),
            (None, n) => format!("Drain of {n} cordoned node(s) is not finishing"),
        }
    }

    fn symptom_evidence(&self, case: &DrainCase) -> Vec<Evidence> {
        let mut ev = Vec::new();
        for n in case.nodes.iter().take(3) {
            ev.push(Evidence::field(
                &ResourceRef::new("Node", None, n.clone()),
                "spec.unschedulable",
                "true (cordoned)",
            ));
        }
        if let Some((id, status, errors)) = &case.eks_update {
            ev.push(Evidence::aws(
                format!("eks:DescribeUpdate {id}"),
                format!(
                    "status {status}{}",
                    if errors.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", errors.join("; "))
                    }
                ),
            ));
        }
        ev
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &DrainCase) -> Option<Assessment> {
        Some(
            Assessment::new(
                RootCause::Undetermined,
                0.25,
                format!(
                    "{} node(s) are cordoned and still run evictable pods, but neither a blocking PodDisruptionBudget \
                     nor a rescheduling toleration was found.",
                    case.nodes.len()
                ),
            )
            .remediation([
                "List what is left on the node: `kubectl get pods -A --field-selector spec.nodeName=<node>`",
                "Check `kubectl get pdb -A` for ALLOWED DISRUPTIONS = 0 and the drain/node-manager logs",
            ]),
        )
    }
}

// ---------------------------------------------------------------------------

struct PdbBlocksEviction;

fn pdb_selects(pdb: &PodDisruptionBudget, p: &Pod) -> bool {
    pdb.metadata.namespace.as_deref() == p.metadata.namespace.as_deref()
        && pdb
            .spec
            .as_ref()
            .and_then(|s| s.selector.as_ref())
            .is_some_and(|sel| {
                selector::matches(sel, &p.metadata.labels.clone().unwrap_or_default())
            })
}

impl Hypothesis<DrainCase> for PdbBlocksEviction {
    fn root_cause(&self) -> RootCause {
        RootCause::PdbBlocksEviction
    }

    fn looks_for(&self) -> &'static str {
        "A PodDisruptionBudget selecting pods on the draining node(s) has status.disruptionsAllowed \
         = 0 (minAvailable equal to the replica count, maxUnavailable 0, or unhealthy pods using up \
         the budget); evictions of those pods are refused with HTTP 429 'Cannot evict pod as it would \
         violate the pod's disruption budget'; EKS reports PodEvictionFailure."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &DrainCase) -> Option<Assessment> {
        let stranded = case.stranded(snap);
        let refused: Vec<&Eviction> = case
            .evictions
            .iter()
            .filter(|e| e.code == Some(429))
            .collect();
        let succeeded = case
            .evictions
            .iter()
            .filter(|e| matches!(e.code, Some(200..=299)))
            .count();
        let mut best: Option<Assessment> = None;
        for pdb in &snap.k8s.pdbs {
            let Some(status) = pdb.status.as_ref() else {
                continue;
            };
            let ns = pdb.metadata.namespace.as_deref().unwrap_or("default");
            let pdb_ref =
                ResourceRef::namespaced("PodDisruptionBudget", ns, name_of(&pdb.metadata));
            let on_nodes: Vec<&&Pod> = stranded.iter().filter(|p| pdb_selects(pdb, p)).collect();
            let pdbs_in_ns = snap
                .k8s
                .pdbs
                .iter()
                .filter(|x| x.metadata.namespace.as_deref() == Some(ns))
                .count();
            let pdb_refusals: Vec<&&Eviction> = refused
                .iter()
                .filter(|e| e.namespace == ns)
                .filter(|e| match snap.pod(&e.namespace, &e.pod) {
                    Some(p) => pdb_selects(pdb, p),
                    // The pod is gone: attribute by name or by elimination.
                    None => e.message.contains(name_of(&pdb.metadata)) || pdbs_in_ns == 1,
                })
                .collect();
            if status.disruptions_allowed > 0 && pdb_refusals.is_empty() {
                continue;
            }
            if on_nodes.is_empty() && pdb_refusals.is_empty() {
                continue;
            }
            let mut conf: f64 = if status.disruptions_allowed == 0 {
                0.55
            } else {
                0.3
            };
            let mut evidence = vec![
                Evidence::field(
                    &pdb_ref,
                    "status.disruptionsAllowed / currentHealthy / desiredHealthy / expectedPods",
                    format!(
                        "{} / {} / {} / {}",
                        status.disruptions_allowed,
                        status.current_healthy,
                        status.desired_healthy,
                        status.expected_pods
                    ),
                )
                .note("the budget allows no voluntary disruption"),
            ];
            let spec = pdb.spec.as_ref();
            let rule_text = match (
                spec.and_then(|s| s.min_available.as_ref()),
                spec.and_then(|s| s.max_unavailable.as_ref()),
            ) {
                (Some(m), _) => format!("minAvailable {}", int_or_str(m)),
                (_, Some(m)) => format!("maxUnavailable {}", int_or_str(m)),
                _ => "no minAvailable/maxUnavailable".into(),
            };
            evidence.push(Evidence::field(&pdb_ref, "spec", rule_text.clone()));
            let why = if status.current_healthy < status.desired_healthy {
                format!(
                    "only {} of {} required pods are healthy, so the budget is already used up",
                    status.current_healthy, status.desired_healthy
                )
            } else if status.disruptions_allowed == 0 {
                format!(
                    "`{rule_text}` with {} expected pod(s) leaves no room for even one eviction",
                    status.expected_pods
                )
            } else {
                "it refused evictions during the drain".into()
            };
            if !on_nodes.is_empty() {
                conf += 0.1;
                evidence.push(
                    Evidence::field(
                        &pod::pod_ref(on_nodes[0]),
                        "spec.nodeName",
                        pod::spec(on_nodes[0])
                            .and_then(|s| s.node_name.clone())
                            .unwrap_or_default(),
                    )
                    .note("pod protected by the PDB is still on the cordoned node"),
                );
            }
            if !pdb_refusals.is_empty() {
                // Repeated refusals with few successes: the PDB is the wall.
                let share =
                    pdb_refusals.len() as f64 / (pdb_refusals.len() + succeeded).max(1) as f64;
                conf += if pdb_refusals.len() >= 3 && share >= 0.3 {
                    0.25
                } else {
                    0.08
                };
                let e = pdb_refusals[0];
                evidence.push(
                    Evidence::log(
                        format!("audit: create pods/eviction {}/{}", e.namespace, e.pod),
                        format!(
                            "HTTP 429 x{} {}",
                            pdb_refusals.len(),
                            crate::snapshot::logs::truncate(&e.message, 160)
                        ),
                    )
                    .note("eviction refused by the disruption budget"),
                );
            }
            let event_hits = on_nodes
                .iter()
                .flat_map(|p| pod_events(snap, p, regex!(r"(?i)(disruption budget|cannot evict)")))
                .count();
            if event_hits > 0 {
                conf += 0.05;
            }
            if let Some((_, _, errors)) = &case.eks_update
                && errors.iter().any(|e| e.contains("PodEvictionFailure"))
            {
                conf += 0.1;
                evidence.push(
                    Evidence::aws("eks:DescribeUpdate errors", errors.join("; "))
                        .note("EKS gave up evicting pods"),
                );
            }
            let workloads: BTreeSet<ResourceRef> =
                on_nodes.iter().map(|p| snap.owner_workload(p)).collect();
            let mut a = Assessment::new(
                RootCause::PdbBlocksEviction,
                conf,
                format!(
                    "PodDisruptionBudget `{}` allows {} disruption(s): {why}. Every eviction of its pods is refused, \
                     so the drain (and any node group upgrade waiting on it) cannot finish.",
                    name_of(&pdb.metadata),
                    status.disruptions_allowed
                ),
            )
            .evidence(evidence)
            .remediation([
                "Let the budget allow at least one disruption: scale the workload above minAvailable, or use maxUnavailable: 1 instead of minAvailable = replicas",
                "If pods are unhealthy, fix them first (unhealthy pods count against the budget), or set unhealthyPodEvictionPolicy: AlwaysAllow",
                "For EKS managed node groups, retry the update after fixing the PDB; use force only if you accept the disruption",
            ])
            .docs([DOC_PDB, DOC_MNG])
            .related(pdb_ref);
            for w in workloads {
                a = a.related(w);
            }
            if best.as_ref().is_none_or(|b| a.confidence > b.confidence) {
                best = Some(a);
            }
        }
        best.or_else(|| {
            (!snap.k8s.pdbs.is_empty() || snap.has_kind("PodDisruptionBudget")).then(|| {
                Assessment::ruled_out(
                    RootCause::PdbBlocksEviction,
                    "no PodDisruptionBudget covering the remaining pods is at 0 allowed disruptions, and no eviction was refused",
                )
            })
        })
    }
}

fn int_or_str(v: &k8s_openapi::apimachinery::pkg::util::intstr::IntOrString) -> String {
    match v {
        k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(i) => i.to_string(),
        k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::String(s) => s.clone(),
    }
}

// ---------------------------------------------------------------------------

struct WildcardToleration;

/// Does the pod tolerate the cordon taint (wildcard or explicit)?
pub fn tolerates_cordon(spec: &k8s_openapi::api::core::v1::PodSpec) -> Option<String> {
    spec.tolerations.iter().flatten().find_map(|t| {
        let effect_ok = t
            .effect
            .as_deref()
            .is_none_or(|e| e.is_empty() || e == "NoSchedule");
        let wildcard =
            t.key.as_deref().unwrap_or("").is_empty() && t.operator.as_deref() == Some("Exists");
        let explicit = t.key.as_deref() == Some(UNSCHEDULABLE_TAINT);
        (effect_ok && (wildcard || explicit)).then(|| {
            if wildcard {
                format!(
                    "{{operator: Exists{}}} (no key: tolerates every taint)",
                    t.effect
                        .as_deref()
                        .map(|e| format!(", effect: {e}"))
                        .unwrap_or_default()
                )
            } else {
                format!(
                    "{{key: {UNSCHEDULABLE_TAINT}, operator: {}}}",
                    t.operator.as_deref().unwrap_or("Equal")
                )
            }
        })
    })
}

impl Hypothesis<DrainCase> for WildcardToleration {
    fn root_cause(&self) -> RootCause {
        RootCause::WildcardTolerationBlocksDrain
    }

    fn looks_for(&self) -> &'static str {
        "A Deployment/StatefulSet (not a DaemonSet) tolerates every taint (`operator: Exists` without \
         a key) or the cordon taint, and its pods on the cordoned node were created after the cordon: \
         each eviction succeeds, the scheduler puts the replacement back on the same node, and the \
         drain loops until it times out."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &DrainCase) -> Option<Assessment> {
        let started = case.started(snap);
        let mut best: Option<Assessment> = None;
        for p in case.stranded(snap) {
            let Some(spec) = pod::spec(p) else { continue };
            let Some(tol) = tolerates_cordon(spec) else {
                continue;
            };
            let workload = snap.owner_workload(p);
            let pr = pod::pod_ref(p);
            let node = spec.node_name.clone().unwrap_or_default();
            let mut conf: f64 = 0.45;
            let mut evidence = vec![
                Evidence::field(&pr, "spec.tolerations", &tol)
                    .note("tolerates the node.kubernetes.io/unschedulable taint, so the scheduler may place it on a cordoned node"),
            ];
            let mut why = vec![format!(
                "`{workload}` tolerates every taint, including the cordon"
            )];
            let created = p.metadata.creation_timestamp.as_ref().map(|t| t.0);
            if let (Some(c), Some(s)) = (created, started)
                && c > s
            {
                conf += 0.25;
                why.push(format!(
                    "its pod `{}` was created on `{node}` at {c}, after the drain started at {s}",
                    name_of(&p.metadata)
                ));
                evidence.push(
                    Evidence::field(&pr, "metadata.creationTimestamp", c.to_string())
                        .note(format!("created after the node was cordoned ({s}): rescheduled onto the draining node")),
                );
            }
            // Evictions of this workload's pods keep succeeding.
            let prefix = format!("{}-", workload.name);
            let ok: Vec<&Eviction> = case
                .evictions
                .iter()
                .filter(|e| e.namespace == pod::ns(p) && e.pod.starts_with(&prefix))
                .filter(|e| matches!(e.code, Some(200..=299)))
                .collect();
            if ok.len() >= 2 {
                conf += 0.2;
                let pods: BTreeSet<&str> = ok.iter().map(|e| e.pod.as_str()).collect();
                why.push(format!(
                    "{} evictions of its pods succeeded ({} distinct pods), yet a replica is back on the node",
                    ok.len(),
                    pods.len()
                ));
                evidence.push(
                    Evidence::log(
                        format!("audit: create pods/eviction {}/{}*", pod::ns(p), prefix),
                        format!(
                            "{} successful evictions of {} different pods",
                            ok.len(),
                            pods.len()
                        ),
                    )
                    .note("evictions succeed but the replacement lands on the same node"),
                );
            } else if ok.len() == 1 {
                conf += 0.05;
            }
            if let Some((_, _, errors)) = &case.eks_update
                && errors.iter().any(|e| e.contains("PodEvictionFailure"))
            {
                conf += 0.05;
                evidence.push(Evidence::aws(
                    "eks:DescribeUpdate errors",
                    errors.join("; "),
                ));
            }
            let a = Assessment::new(
                RootCause::WildcardTolerationBlocksDrain,
                conf,
                format!(
                    "{}. Each eviction succeeds, but the scheduler places the replacement back on the cordoned node \
                     because the toleration matches the cordon taint, so the drain never empties the node.",
                    why.join("; ")
                ),
            )
            .evidence(evidence)
            .remediation([
                "Replace the wildcard toleration with explicit keys (only the taints the workload really needs)",
                "If it must tolerate everything, make it a DaemonSet (drain skips DaemonSet pods) or add node affinity excluding nodes being drained",
                "Retry the drain / node group update after the change",
            ])
            .docs([DOC_DRAIN, DOC_MNG])
            .related(workload)
            .related(ResourceRef::new("Node", None, node));
            if best.as_ref().is_none_or(|b| a.confidence > b.confidence) {
                best = Some(a);
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use serde_json::json;

    fn node(name: &str, cordoned_at: &str) -> serde_json::Value {
        json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name, "labels": {"eks.amazonaws.com/nodegroup": "ng-1"}},
            "spec": {"unschedulable": true, "taints": [{"key": UNSCHEDULABLE_TAINT, "effect": "NoSchedule", "timeAdded": cordoned_at}]}})
    }

    fn pod(
        name: &str,
        owner: &str,
        kind: &str,
        created: &str,
        tolerations: serde_json::Value,
    ) -> serde_json::Value {
        json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "a", "creationTimestamp": created, "labels": {"app": owner},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": kind, "name": owner, "uid": "u"}]},
            "spec": {"nodeName": "n1", "containers": [{"name": "c"}], "tolerations": tolerations},
            "status": {"phase": "Running"}})
    }

    fn audit(pod: &str, code: i64, at: &str) -> LogRecord {
        let mut r = LogRecord::new("kube-apiserver-audit", "");
        r.extra = json!({"kind": "Event", "apiVersion": "audit.k8s.io/v1", "verb": "create",
            "objectRef": {"resource": "pods", "subresource": "eviction", "namespace": "a", "name": pod},
            "responseStatus": {"code": code, "message": if code == 429 {"Cannot evict pod as it would violate the pod's disruption budget."} else {""}},
            "requestReceivedTimestamp": at})
        .as_object()
        .unwrap()
        .clone();
        r
    }

    fn snap(items: Vec<serde_json::Value>, logs: Vec<LogRecord>) -> ClusterSnapshot {
        ClusterSnapshot::from_parts(Default::default(), items, vec![], logs, Default::default())
    }

    #[test]
    fn pdb_with_zero_allowed_disruptions_blocks_drain() {
        let s = snap(
            vec![
                node("n1", "2026-12-01T10:00:00Z"),
                pod(
                    "ledger-5c-1",
                    "ledger-5c",
                    "ReplicaSet",
                    "2026-11-20T10:00:00Z",
                    json!([]),
                ),
                json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": {"name": "ledger", "namespace": "a"},
                    "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "ledger-5c"}}},
                    "status": {"disruptionsAllowed": 0, "currentHealthy": 1, "desiredHealthy": 1, "expectedPods": 1}}),
            ],
            (0..5)
                .map(|i| audit("ledger-5c-1", 429, &format!("2026-12-01T10:0{i}:30Z")))
                .collect(),
        );
        let f = &rule().evaluate(&s)[0];
        assert_eq!(f.root_cause, RootCause::PdbBlocksEviction, "{f:#?}");
        assert_eq!(f.resource.to_string(), "nodegroup/ng-1");
        assert!(
            f.related
                .iter()
                .any(|r| r.to_string() == "poddisruptionbudget/ledger")
        );
    }

    #[test]
    fn wildcard_toleration_reschedules_onto_cordoned_node() {
        let s = snap(
            vec![
                node("n1", "2026-12-01T10:00:00Z"),
                pod(
                    "probe-7f-x9",
                    "probe-7f",
                    "ReplicaSet",
                    "2026-12-01T10:20:00Z",
                    json!([{"operator": "Exists"}]),
                ),
                // DaemonSets tolerating everything are normal and skipped.
                pod(
                    "agent-abc",
                    "agent",
                    "DaemonSet",
                    "2026-11-01T10:00:00Z",
                    json!([{"operator": "Exists"}]),
                ),
                // A PDB that refused once but allows disruptions now.
                json!({"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": {"name": "other", "namespace": "a"},
                    "spec": {"maxUnavailable": 1, "selector": {"matchLabels": {"app": "other"}}},
                    "status": {"disruptionsAllowed": 1, "currentHealthy": 3, "desiredHealthy": 2, "expectedPods": 3}}),
            ],
            vec![
                audit("probe-7f-a1", 201, "2026-12-01T10:01:00Z"),
                audit("probe-7f-b2", 201, "2026-12-01T10:08:00Z"),
                audit("probe-7f-c3", 201, "2026-12-01T10:15:00Z"),
                audit("other-1", 429, "2026-12-01T10:02:00Z"),
            ],
        );
        let f = &rule().evaluate(&s)[0];
        assert_eq!(
            f.root_cause,
            RootCause::WildcardTolerationBlocksDrain,
            "{f:#?}"
        );
        assert!(
            f.related
                .iter()
                .any(|r| r.to_string() == "replicaset/probe-7f")
        );
    }

    #[test]
    fn no_cordon_no_finding() {
        let s = snap(
            vec![pod(
                "x-1",
                "x",
                "ReplicaSet",
                "2026-12-01T10:00:00Z",
                json!([]),
            )],
            vec![],
        );
        assert!(rule().evaluate(&s).is_empty());
    }
}
