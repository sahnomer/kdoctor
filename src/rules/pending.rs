//! `pod-pending`: a pod never starts. Scheduler, CNI or storage?
//!
//! | Hypothesis              | Distinguishing evidence                                        |
//! |-------------------------|----------------------------------------------------------------|
//! | insufficient resources  | `N Insufficient cpu/memory`, `Too many pods`                   |
//! | VPC CNI IP exhaustion   | `failed to assign an IP address`, ipamd logs, subnet free IPs  |
//! | untolerated taint       | targeted nodes all carry a blocking taint; taint clauses       |
//! | node selector mismatch  | selector/affinity matches no node; selector clauses            |
//! | volume zone mismatch    | PV nodeAffinity matches no schedulable node; volume clauses    |
//! | PVC unbound             | `unbound immediate PersistentVolumeClaims`                     |
//!
//! Scheduler message wording is version-dependent (see
//! [`crate::analysis::scheduling`]); where the snapshot has nodes and PVs, the
//! hypotheses evaluate taints, selectors and PV node affinity structurally and
//! use the message only as corroboration.

use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::Pod;
use serde_json::Value;

use super::common::{dedupe_by, log_evidence, regex};
use crate::analysis::scheduling::{self, SchedReason, SchedulingFailure};
use crate::analysis::{pod, quantity};
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::{ClusterSnapshot, labels, name_of};

const DOC_SCHED: &str = "https://kubernetes.io/docs/concepts/scheduling-eviction/kube-scheduler/";
const DOC_TAINTS: &str =
    "https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/";
const DOC_CNI: &str =
    "https://docs.aws.amazon.com/eks/latest/userguide/cni-increase-ip-addresses.html";
const DOC_TOPOLOGY: &str =
    "https://kubernetes.io/docs/concepts/storage/storage-classes/#volume-binding-mode";

pub fn rule() -> DifferentialRule<PendingSymptom> {
    let meta = RuleMeta::new(
        "pod-pending",
        "Pod stuck Pending",
        Severity::High,
        Category::Scheduling,
    )
    .describe(
        "Detects pods stuck in Pending (unscheduled or stuck creating their sandbox) and \
         discriminates insufficient capacity, VPC CNI IP exhaustion, taints, node selectors, \
         volume AZ conflicts and unbound PVCs from scheduler events, node state, CNI logs \
         and EC2 subnet data.",
    )
    .docs([DOC_SCHED]);
    DifferentialRule::new(meta, PendingSymptom)
        .with(InsufficientResources)
        .with(VpcCniIpExhaustion)
        .with(ClauseHypothesis {
            root_cause: RootCause::UntoleratedTaint,
            reasons: &[SchedReason::UntoleratedTaint, SchedReason::Unschedulable],
            looks_for: "Every node the pod targets carries a NoSchedule/NoExecute taint it does not tolerate (evaluated from node taints and pod tolerations); corroborated by taint clauses in any release's wording (`had taint {..}, that the pod didn't tolerate`, `had untolerated taint {..}`).",
        })
        .with(ClauseHypothesis {
            root_cause: RootCause::NodeSelectorMismatch,
            reasons: &[SchedReason::NodeSelector],
            looks_for: "The pod's nodeSelector/required node affinity matches no node (evaluated against node labels); corroborated by `didn't match node selector` / `Pod's node affinity[/selector]` clauses.",
        })
        .with(ClauseHypothesis {
            root_cause: RootCause::VolumeZoneMismatch,
            reasons: &[SchedReason::VolumeNodeAffinity],
            looks_for: "The bound PV's spec.nodeAffinity matches no schedulable node (evaluated against node labels, typically topology.kubernetes.io/zone); corroborated by `volume node affinity conflict` / `didn't match PersistentVolume's node affinity` / `no available volume zone`.",
        })
        .with(PvcUnbound)
}

#[derive(Debug, Clone)]
pub struct PendingCase {
    pub pod: Pod,
    pub workload: ResourceRef,
    /// FailedScheduling event messages + PodScheduled condition message.
    pub scheduling: Vec<String>,
    /// FailedCreatePodSandBox / CNI-related event messages.
    pub sandbox: Vec<String>,
}

impl PendingCase {
    fn failure(&self) -> SchedulingFailure {
        // The latest message is the most relevant one.
        self.scheduling
            .iter()
            .rev()
            .map(|m| scheduling::parse(m))
            .find(|f| !f.clauses.is_empty())
            .unwrap_or_default()
    }

    fn latest_scheduling(&self) -> Option<&str> {
        self.scheduling.last().map(String::as_str)
    }
}

pub struct PendingSymptom;

impl Symptom for PendingSymptom {
    type Case = PendingCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<PendingCase> {
        let cases = snap
            .k8s
            .pods
            .iter()
            .filter(|p| pod::phase(p) == "Pending")
            .map(|p| {
                let mut scheduling = Vec::new();
                let mut sandbox = Vec::new();
                for e in snap.events_for("Pod", pod::ns(p), name_of(&p.metadata)) {
                    let msg = e.message.clone().unwrap_or_default();
                    match e.reason.as_deref() {
                        Some("FailedScheduling") => scheduling.push(msg),
                        Some("FailedCreatePodSandBox" | "FailedCreatePodContainer") => {
                            sandbox.push(msg)
                        }
                        _ => {}
                    }
                }
                if let Some((status, Some(msg))) = pod::condition(p, "PodScheduled")
                    && status == "False"
                    && !scheduling.iter().any(|m| m == msg)
                {
                    scheduling.push(msg.to_owned());
                }
                PendingCase {
                    pod: p.clone(),
                    workload: snap.owner_workload(p),
                    scheduling,
                    sandbox,
                }
            })
            .collect();
        dedupe_by(
            cases,
            |c| c.workload.clone(),
            |c| c.scheduling.len() + c.sandbox.len(),
        )
    }

    fn subject(&self, case: &PendingCase) -> (ResourceRef, Vec<ResourceRef>) {
        (case.workload.clone(), vec![pod::pod_ref(&case.pod)])
    }

    fn headline(&self, case: &PendingCase) -> String {
        let scheduled = pod::spec(&case.pod).is_some_and(|s| s.node_name.is_some());
        if scheduled {
            format!(
                "Pod `{}` stuck creating its sandbox",
                name_of(&case.pod.metadata)
            )
        } else {
            format!("Pod `{}` cannot be scheduled", name_of(&case.pod.metadata))
        }
    }

    fn symptom_evidence(&self, case: &PendingCase) -> Vec<Evidence> {
        let pr = pod::pod_ref(&case.pod);
        let mut ev = vec![Evidence::field(&pr, "status.phase", "Pending")];
        if let Some(m) = case.latest_scheduling() {
            ev.push(Evidence::event(&pr, "FailedScheduling", m));
        }
        if let Some(m) = case.sandbox.last() {
            ev.push(Evidence::event(&pr, "FailedCreatePodSandBox", m.clone()));
        }
        ev
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &PendingCase) -> Option<Assessment> {
        Some(
            Assessment::new(
                RootCause::Undetermined,
                0.25,
                format!(
                    "Pod is Pending{}.",
                    case.latest_scheduling()
                        .map(|m| format!(": {m}"))
                        .unwrap_or_else(|| " with no scheduler events yet".into())
                ),
            )
            .remediation(["Run `kubectl describe pod` and `kubectl get events --field-selector involvedObject.name=<pod>`"]),
        )
    }
}

// ---------------------------------------------------------------------------

struct InsufficientResources;

impl Hypothesis<PendingCase> for InsufficientResources {
    fn root_cause(&self) -> RootCause {
        RootCause::InsufficientNodeResources
    }

    fn looks_for(&self) -> &'static str {
        "`N Insufficient cpu|memory|nvidia.com/gpu` or `Too many pods` in FailedScheduling; the \
         pod's requests compared with node allocatable."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &PendingCase) -> Option<Assessment> {
        let f = case.failure();
        let share = f.share_for(SchedReason::Insufficient) + f.share_for(SchedReason::TooManyPods);
        if share == 0.0 {
            return None;
        }
        let resources: BTreeSet<String> = f
            .clauses
            .iter()
            .filter_map(|c| c.reason.strip_prefix("Insufficient ").map(str::to_owned))
            .collect();
        let pr = pod::pod_ref(&case.pod);
        let mut evidence = Vec::new();
        let mut detail = String::new();
        for res in &resources {
            let requested: f64 = pod::spec(&case.pod)
                .map(|s| {
                    s.containers
                        .iter()
                        .filter_map(|c| c.resources.as_ref()?.requests.as_ref()?.get(res))
                        .filter_map(quantity::cores)
                        .sum()
                })
                .unwrap_or(0.0);
            let largest = snap
                .k8s
                .nodes
                .iter()
                .filter_map(|n| n.status.as_ref()?.allocatable.as_ref()?.get(res))
                .filter_map(quantity::cores)
                .fold(0.0_f64, f64::max);
            if requested > 0.0 {
                let fmt = |v: f64| {
                    if res == "memory" {
                        quantity::format_bytes(v)
                    } else {
                        format!("{v}")
                    }
                };
                evidence.push(Evidence::field(
                    &pr,
                    &format!("spec.containers[*].resources.requests.{res}"),
                    format!(
                        "{} requested; largest node allocatable {}",
                        fmt(requested),
                        if largest > 0.0 {
                            fmt(largest)
                        } else {
                            "unknown".into()
                        }
                    ),
                ));
                if largest > 0.0 && requested > largest {
                    detail = format!(
                        " The pod requests more {res} than any node can offer, so adding nodes of the same type will not help."
                    );
                }
            }
        }
        let what = if resources.is_empty() {
            "pod slots (max pods per node)".to_owned()
        } else {
            resources.iter().cloned().collect::<Vec<_>>().join(", ")
        };
        Some(
            Assessment::new(
                RootCause::InsufficientNodeResources,
                0.55 + 0.35 * share.min(1.0),
                format!(
                    "{} of {} nodes lack enough {what} for this pod's requests.{detail}",
                    f.nodes_for(SchedReason::Insufficient) + f.nodes_for(SchedReason::TooManyPods),
                    f.total_nodes.unwrap_or_default()
                ),
            )
            .evidence(evidence)
            .remediation([
                "Check the autoscaler: Cluster Autoscaler/Karpenter logs, node group max size, instance type availability",
                "Right-size requests to observed usage; requests (not usage) drive scheduling",
                "For `Too many pods` on EKS: enable VPC CNI prefix delegation or use larger instances (max-pods is ENI-bound)",
            ])
            .docs([DOC_SCHED]),
        )
    }
}

// ---------------------------------------------------------------------------

struct VpcCniIpExhaustion;

impl Hypothesis<PendingCase> for VpcCniIpExhaustion {
    fn root_cause(&self) -> RootCause {
        RootCause::VpcCniIpExhaustion
    }

    fn looks_for(&self) -> &'static str {
        "FailedCreatePodSandBox `failed to assign an IP address to container`, aws-node/ipamd \
         logs about no available IPs, and EC2 subnets with (near) zero AvailableIpAddressCount."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &PendingCase) -> Option<Assessment> {
        // Wording across VPC CNI releases: "failed to assign an IP address to
        // container" (all), "no available IP/Prefix addresses" and "DataStore
        // has no available IP/Prefix addresses" (1.9+ ipamd), EC2 errors
        // surfaced by ipamd (InsufficientFreeAddressesInSubnet,
        // InsufficientCidrBlocks with prefix delegation).
        let re = regex!(
            r"(?i)(failed to assign an IP address|add cmd: failed to assign|no available IP(/Prefix)? address|has no available IP|no available IP|InsufficientFreeAddressesInSubnet|InsufficientCidrBlocks|failed to allocate (a )?(private )?IP|ipamd.*(no|insufficient).*(IP|address))"
        );
        let sandbox_hit = case.sandbox.iter().find(|m| re.is_match(m));
        let ipamd_logs = log_evidence(
            snap.logs
                .iter()
                .filter(|l| l.source.contains("aws-node") || l.source.contains("ipamd")),
            re,
            2,
        );
        if sandbox_hit.is_none() && ipamd_logs.is_empty() {
            return None;
        }
        let mut conf: f64 = if sandbox_hit.is_some() { 0.85 } else { 0.6 };
        let mut evidence = ipamd_logs;
        let exhausted: Vec<(String, i64)> = snap
            .aws
            .responses("ec2:DescribeSubnets")
            .filter_map(|r| r.get("Subnets")?.as_array())
            .flatten()
            .filter_map(|s| {
                Some((
                    s.get("SubnetId")?.as_str()?.to_owned(),
                    s.get("AvailableIpAddressCount")?.as_i64()?,
                ))
            })
            .filter(|(_, free)| *free <= 8)
            .collect();
        for (subnet, free) in &exhausted {
            evidence.push(
                Evidence::aws(
                    format!("ec2:DescribeSubnets {subnet}.AvailableIpAddressCount"),
                    free.to_string(),
                )
                .note("subnet is out of IPs"),
            );
        }
        if !exhausted.is_empty() {
            conf += 0.08;
        }
        if let Some(cni) = snap
            .k8s
            .daemon_sets
            .iter()
            .find(|d| name_of(&d.metadata) == "aws-node")
            && let Some(c) = cni
                .spec
                .as_ref()
                .and_then(|s| s.template.spec.as_ref())
                .and_then(|s| s.containers.iter().find(|c| c.name == "aws-node"))
        {
            let env = |k: &str| {
                c.env
                    .iter()
                    .flatten()
                    .find(|e| e.name == k)
                    .and_then(|e| e.value.clone())
            };
            evidence.push(Evidence::field(
                &ResourceRef::namespaced("DaemonSet", "kube-system", "aws-node"),
                "spec.template.spec.containers[aws-node].env",
                format!(
                    "ENABLE_PREFIX_DELEGATION={} WARM_IP_TARGET={} WARM_ENI_TARGET={}",
                    env("ENABLE_PREFIX_DELEGATION").unwrap_or_else(|| "<unset>".into()),
                    env("WARM_IP_TARGET").unwrap_or_else(|| "<unset>".into()),
                    env("WARM_ENI_TARGET").unwrap_or_else(|| "<unset>".into()),
                ),
            ));
        }
        Some(
            Assessment::new(
                RootCause::VpcCniIpExhaustion,
                conf,
                format!(
                    "The Amazon VPC CNI cannot assign an IP to the pod{}. Every pod consumes a real VPC IP, \
                     so a small subnet or ENI limits block new pods even when CPU/memory are free.",
                    if exhausted.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} subnet(s) have <= 8 free IPs)", exhausted.len())
                    }
                ),
            )
            .evidence(evidence)
            .remediation([
                "Add capacity: attach a secondary CIDR (100.64.0.0/10) with custom networking, or larger node subnets",
                "Enable prefix delegation (ENABLE_PREFIX_DELEGATION=true) to get /28 prefixes per ENI slot",
                "Lower WARM_ENI_TARGET / set WARM_IP_TARGET so idle nodes do not hoard IPs",
            ])
            .docs([DOC_CNI]),
        )
    }
}

// ---------------------------------------------------------------------------

/// A hypothesis decided structurally from nodes/PVs where possible, and by the
/// share of nodes rejected for its scheduler reasons otherwise.
struct ClauseHypothesis {
    root_cause: RootCause,
    reasons: &'static [SchedReason],
    looks_for: &'static str,
}

/// Schedulable nodes that the pod's own selector/affinity and tolerations admit.
fn eligible_nodes<'a>(
    snap: &'a ClusterSnapshot,
    spec: &k8s_openapi::api::core::v1::PodSpec,
) -> Vec<&'a k8s_openapi::api::core::v1::Node> {
    snap.k8s
        .nodes
        .iter()
        .filter(|n| scheduling::node_schedulable(n))
        .filter(|n| scheduling::node_selected(spec, n))
        .filter(|n| scheduling::blocking_taints(spec, n).is_empty())
        .collect()
}

/// Bound PVs of the pod that carry a required nodeAffinity:
/// `(pv name, affinity)`.
fn pinned_volumes<'a>(
    snap: &'a ClusterSnapshot,
    case: &PendingCase,
) -> Vec<(&'a str, &'a k8s_openapi::api::core::v1::NodeSelector)> {
    let ns = pod::ns(&case.pod);
    pod::spec(&case.pod)
        .and_then(|s| s.volumes.as_ref())
        .into_iter()
        .flatten()
        .filter_map(|v| v.persistent_volume_claim.as_ref())
        .filter_map(|claim| {
            snap.k8s
                .pvcs
                .iter()
                .find(|c| crate::snapshot::ns_name(&c.metadata) == (ns, claim.claim_name.as_str()))
        })
        .filter_map(|pvc| pvc.spec.as_ref()?.volume_name.as_deref())
        .filter_map(|pv_name| {
            snap.k8s
                .pvs
                .iter()
                .find(|p| name_of(&p.metadata) == pv_name)
        })
        .filter_map(|pv| {
            let sel = pv
                .spec
                .as_ref()?
                .node_affinity
                .as_ref()?
                .required
                .as_ref()?;
            Some((name_of(&pv.metadata), sel))
        })
        .collect()
}

impl ClauseHypothesis {
    fn share(&self, f: &SchedulingFailure) -> f64 {
        self.reasons.iter().map(|r| f.share_for(*r)).sum()
    }

    fn nodes(&self, f: &SchedulingFailure) -> u32 {
        self.reasons.iter().map(|r| f.nodes_for(*r)).sum()
    }

    /// Structural verdict from node/PV objects: `Some(true)` = the cause is
    /// present, `Some(false)` = checked and absent, `None` = cannot tell.
    fn structural(&self, snap: &ClusterSnapshot, case: &PendingCase) -> Option<bool> {
        let spec = pod::spec(&case.pod)?;
        // Already scheduled (stuck creating): scheduling causes do not apply.
        if snap.k8s.nodes.is_empty() || spec.node_name.is_some() {
            return None;
        }
        match self.root_cause {
            RootCause::VolumeZoneMismatch => {
                let pinned = pinned_volumes(snap, case);
                if pinned.is_empty() {
                    return None;
                }
                let candidates = eligible_nodes(snap, spec);
                Some(candidates.iter().all(|n| {
                    !pinned
                        .iter()
                        .all(|(_, sel)| scheduling::node_selector_matches(sel, n))
                }))
            }
            RootCause::NodeSelectorMismatch => {
                let constrained = spec.node_selector.as_ref().is_some_and(|m| !m.is_empty())
                    || spec
                        .affinity
                        .as_ref()
                        .and_then(|a| a.node_affinity.as_ref())
                        .and_then(|na| {
                            na.required_during_scheduling_ignored_during_execution
                                .as_ref()
                        })
                        .is_some();
                if !constrained {
                    return Some(false);
                }
                Some(
                    !snap
                        .k8s
                        .nodes
                        .iter()
                        .any(|n| scheduling::node_selected(spec, n)),
                )
            }
            RootCause::UntoleratedTaint => {
                let targeted: Vec<_> = snap
                    .k8s
                    .nodes
                    .iter()
                    .filter(|n| scheduling::node_selected(spec, n))
                    .collect();
                if targeted.is_empty() {
                    return None;
                }
                Some(
                    targeted
                        .iter()
                        .all(|n| !scheduling::blocking_taints(spec, n).is_empty()),
                )
            }
            _ => None,
        }
    }
}

impl ClauseHypothesis {
    fn details(
        &self,
        snap: &ClusterSnapshot,
        case: &PendingCase,
    ) -> (Vec<Evidence>, String, Vec<&'static str>) {
        let pr = pod::pod_ref(&case.pod);
        let spec = pod::spec(&case.pod);
        match self.root_cause {
            RootCause::UntoleratedTaint => {
                let taints: BTreeSet<String> = snap
                    .k8s
                    .nodes
                    .iter()
                    .flat_map(|n| n.spec.iter().flat_map(|s| s.taints.iter().flatten()))
                    .map(|t| {
                        format!(
                            "{}={}:{}",
                            t.key,
                            t.value.as_deref().unwrap_or(""),
                            t.effect
                        )
                    })
                    .collect();
                let tolerations: Vec<String> = spec
                    .and_then(|s| s.tolerations.as_ref())
                    .into_iter()
                    .flatten()
                    .map(|t| {
                        format!(
                            "{}={}",
                            t.key.as_deref().unwrap_or("*"),
                            t.value.as_deref().unwrap_or("")
                        )
                    })
                    .collect();
                let mut ev = vec![Evidence::field(
                    &pr,
                    "spec.tolerations",
                    if tolerations.is_empty() {
                        "<none>".into()
                    } else {
                        tolerations.join(", ")
                    },
                )];
                if !taints.is_empty() {
                    ev.push(Evidence::field(
                        &ResourceRef::new("Node", None, "*"),
                        "spec.taints",
                        taints.into_iter().collect::<Vec<_>>().join(", "),
                    ));
                }
                (
                    ev,
                    "Every candidate node carries a taint this pod does not tolerate.".into(),
                    vec![
                        "Add a matching toleration if the pod is meant for the tainted nodes (plus a nodeSelector/affinity to actually target them)",
                        "Otherwise provide untainted capacity (a general-purpose node group / Karpenter NodePool)",
                    ],
                )
            }
            RootCause::NodeSelectorMismatch => {
                let selector = spec
                    .and_then(|s| s.node_selector.clone())
                    .unwrap_or_default();
                let mut ev = vec![Evidence::field(
                    &pr,
                    "spec.nodeSelector",
                    if selector.is_empty() {
                        "<none> (see affinity)".into()
                    } else {
                        crate::analysis::selector::render_map(&selector)
                    },
                )];
                for (k, want) in &selector {
                    let values: BTreeSet<&str> = snap
                        .k8s
                        .nodes
                        .iter()
                        .filter_map(|n| labels(&n.metadata).get(k).map(String::as_str))
                        .collect();
                    ev.push(Evidence::field(
                        &ResourceRef::new("Node", None, "*"),
                        &format!("metadata.labels[{k}]"),
                        if values.is_empty() {
                            format!("no node has label {k} (wanted {want})")
                        } else {
                            format!(
                                "{} (wanted {want})",
                                values.into_iter().collect::<Vec<_>>().join(", ")
                            )
                        },
                    ));
                }
                (
                    ev,
                    "No schedulable node carries the labels required by the pod's nodeSelector/affinity.".into(),
                    vec![
                        "Fix the selector (typos, label renamed by a node group change) or label the intended nodes",
                        "Prefer well-known labels (topology.kubernetes.io/zone, karpenter.sh/nodepool, eks.amazonaws.com/nodegroup)",
                    ],
                )
            }
            _ => {
                // Volume zone conflict: show PV zones vs node zones.
                let mut ev = Vec::new();
                let node_zones: BTreeSet<&str> = snap
                    .k8s
                    .nodes
                    .iter()
                    .filter_map(|n| {
                        labels(&n.metadata)
                            .get("topology.kubernetes.io/zone")
                            .map(String::as_str)
                    })
                    .collect();
                for claim in spec
                    .and_then(|s| s.volumes.as_ref())
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.persistent_volume_claim.as_ref())
                {
                    let ns = pod::ns(&case.pod);
                    let Some(pvc) = snap.k8s.pvcs.iter().find(|c| {
                        crate::snapshot::ns_name(&c.metadata) == (ns, claim.claim_name.as_str())
                    }) else {
                        continue;
                    };
                    let pv_name = pvc
                        .spec
                        .as_ref()
                        .and_then(|s| s.volume_name.clone())
                        .unwrap_or_default();
                    if let Some(pv) = snap
                        .k8s
                        .pvs
                        .iter()
                        .find(|p| name_of(&p.metadata) == pv_name)
                    {
                        let zones: Vec<String> = serde_json::to_value(pv)
                            .ok()
                            .and_then(|v| {
                                v.pointer("/spec/nodeAffinity/required/nodeSelectorTerms")
                                    .cloned()
                            })
                            .and_then(|t| t.as_array().cloned())
                            .into_iter()
                            .flatten()
                            .flat_map(|term| {
                                term.get("matchExpressions")
                                    .and_then(Value::as_array)
                                    .cloned()
                                    .unwrap_or_default()
                            })
                            .flat_map(|e| {
                                e.get("values")
                                    .and_then(Value::as_array)
                                    .cloned()
                                    .unwrap_or_default()
                            })
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect();
                        ev.push(Evidence::field(
                            &ResourceRef::new("PersistentVolume", None, pv_name.clone()),
                            "spec.nodeAffinity.required",
                            zones.join(", "),
                        ));
                    }
                    if let Some(sc) = pvc
                        .spec
                        .as_ref()
                        .and_then(|s| s.storage_class_name.as_deref())
                        .and_then(|n| {
                            snap.k8s
                                .storage_classes
                                .iter()
                                .find(|s| name_of(&s.metadata) == n)
                        })
                    {
                        ev.push(Evidence::field(
                            &ResourceRef::new("StorageClass", None, name_of(&sc.metadata)),
                            "volumeBindingMode",
                            sc.volume_binding_mode.as_deref().unwrap_or("Immediate"),
                        ));
                    }
                }
                if !node_zones.is_empty() {
                    ev.push(Evidence::field(
                        &ResourceRef::new("Node", None, "*"),
                        "metadata.labels[topology.kubernetes.io/zone]",
                        node_zones.into_iter().collect::<Vec<_>>().join(", "),
                    ));
                }
                (
                    ev,
                    "The pod's PersistentVolume is pinned by its nodeAffinity to a zone (or node) where no eligible node runs; zonal block volumes (EBS, Persistent Disk) cannot attach across zones.".into(),
                    vec![
                        "Use a StorageClass with `volumeBindingMode: WaitForFirstConsumer` so volumes are created in the pod's zone",
                        "Ensure every zone that holds volumes has node capacity (one node group per AZ, or Karpenter with zone spread)",
                        "For an existing volume: snapshot it and restore in the target AZ",
                    ],
                )
            }
        }
    }
}

impl Hypothesis<PendingCase> for ClauseHypothesis {
    fn root_cause(&self) -> RootCause {
        self.root_cause
    }

    fn looks_for(&self) -> &'static str {
        self.looks_for
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &PendingCase) -> Option<Assessment> {
        let f = case.failure();
        let share = self.share(&f);
        let structural = self.structural(snap, case);
        // Message clauses and structure disagree: trust the objects for the
        // volume check (the PV either fits a node or not); for taints and
        // selectors the node-aware refinement below handles it.
        if share == 0.0 && structural != Some(true) {
            return None;
        }
        let (mut evidence, mut summary, remediation) = self.details(snap, case);
        let mut conf = if share > 0.0 {
            0.55 + 0.35 * share.min(1.0)
        } else {
            // No recognisable scheduler message (new wording, events expired),
            // but the objects prove it.
            0.7
        };
        if structural == Some(true) && share > 0.0 {
            conf += 0.03;
        }
        if self.root_cause == RootCause::VolumeZoneMismatch && structural == Some(true) {
            evidence.push(
                Evidence::field(
                    &pod::pod_ref(&case.pod),
                    "PV spec.nodeAffinity vs schedulable nodes",
                    "no schedulable node satisfies the volume's node affinity",
                )
                .note("evaluated from PersistentVolume and Node objects, not the event text"),
            );
        }

        // Node-aware refinement: which nodes does the pod actually target?
        if let Some(spec) = pod::spec(&case.pod)
            && !snap.k8s.nodes.is_empty()
            && matches!(
                self.root_cause,
                RootCause::UntoleratedTaint | RootCause::NodeSelectorMismatch
            )
        {
            let targeted: Vec<_> = snap
                .k8s
                .nodes
                .iter()
                .filter(|n| scheduling::node_selected(spec, n))
                .collect();
            let names = targeted
                .iter()
                .map(|n| name_of(&n.metadata))
                .collect::<Vec<_>>()
                .join(", ");
            if self.root_cause == RootCause::NodeSelectorMismatch && !targeted.is_empty() {
                return Some(Assessment::ruled_out(
                    self.root_cause,
                    format!(
                        "nodeSelector/affinity matches {} node(s) ({names}); the other nodes are excluded on purpose",
                        targeted.len()
                    ),
                ));
            }
            let blocking: BTreeSet<String> = targeted
                .iter()
                .flat_map(|n| scheduling::blocking_taints(spec, n))
                .map(|t| {
                    format!(
                        "{}={}:{}",
                        t.key,
                        t.value.as_deref().unwrap_or(""),
                        t.effect
                    )
                })
                .collect();
            if self.root_cause == RootCause::UntoleratedTaint
                && !targeted.is_empty()
                && targeted
                    .iter()
                    .all(|n| !scheduling::blocking_taints(spec, n).is_empty())
            {
                conf = conf.max(0.88);
                summary = format!(
                    "The only node(s) matching the pod's nodeSelector/affinity ({names}) carry taint(s) it does not tolerate: {}.",
                    blocking.iter().cloned().collect::<Vec<_>>().join(", ")
                );
                if let Some((good_rev, bad_rev)) =
                    toleration_regression(snap, case, spec, &targeted)
                {
                    conf += 0.07;
                    summary.push_str(&format!(
                        " Revision {good_rev} tolerated it; revision {bad_rev} dropped the toleration."
                    ));
                    evidence.push(
                        Evidence::field(
                            &case.workload,
                            &format!("replicaset revision {good_rev} -> {bad_rev}: spec.template.spec.tolerations"),
                            "toleration removed",
                        )
                        .note("regression introduced by the latest rollout"),
                    );
                }
            }
        }

        let doc = if self.root_cause == RootCause::VolumeZoneMismatch {
            DOC_TOPOLOGY
        } else {
            DOC_TAINTS
        };
        Some(
            Assessment::new(
                self.root_cause,
                conf,
                if share > 0.0 {
                    format!(
                        "{summary} ({} of {} nodes rejected for this reason.)",
                        self.nodes(&f),
                        f.total_nodes.unwrap_or_default()
                    )
                } else {
                    summary
                },
            )
            .evidence(evidence)
            .remediation(remediation)
            .docs([doc]),
        )
    }
}

/// `(good revision, bad revision)` when an older ReplicaSet tolerated the taints
/// that now block every targeted node.
fn toleration_regression(
    snap: &ClusterSnapshot,
    case: &PendingCase,
    spec: &k8s_openapi::api::core::v1::PodSpec,
    targeted: &[&k8s_openapi::api::core::v1::Node],
) -> Option<(u64, u64)> {
    if case.workload.kind != "Deployment" {
        return None;
    }
    let sets = snap.replica_sets_of(pod::ns(&case.pod), &case.workload.name);
    let current = sets.first()?;
    sets.iter().skip(1).find_map(|rs| {
        let old = rs.spec.as_ref()?.template.as_ref()?.spec.as_ref()?;
        let mut probe = spec.clone();
        probe.tolerations.clone_from(&old.tolerations);
        targeted
            .iter()
            .all(|n| scheduling::blocking_taints(&probe, n).is_empty())
            .then(|| {
                (
                    crate::snapshot::revision(&rs.metadata),
                    crate::snapshot::revision(&current.metadata),
                )
            })
    })
}

// ---------------------------------------------------------------------------

struct PvcUnbound;

impl Hypothesis<PendingCase> for PvcUnbound {
    fn root_cause(&self) -> RootCause {
        RootCause::PvcUnbound
    }

    fn looks_for(&self) -> &'static str {
        "`pod has unbound immediate PersistentVolumeClaims` or `persistentvolumeclaim not found`; \
         the PVC is Pending (missing StorageClass, CSI driver not installed, IAM for the EBS CSI driver)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &PendingCase) -> Option<Assessment> {
        let re = regex!(
            r#"(?i)(unbound immediate PersistentVolumeClaims|persistentvolumeclaim "[^"]+" not found)"#
        );
        let msg = case.scheduling.iter().rev().find(|m| re.is_match(m))?;
        let ns = pod::ns(&case.pod);
        let mut evidence = Vec::new();
        for claim in pod::spec(&case.pod)
            .and_then(|s| s.volumes.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|v| v.persistent_volume_claim.as_ref())
        {
            let r = ResourceRef::namespaced("PersistentVolumeClaim", ns, claim.claim_name.clone());
            match snap
                .k8s
                .pvcs
                .iter()
                .find(|c| crate::snapshot::ns_name(&c.metadata) == (ns, claim.claim_name.as_str()))
            {
                Some(pvc) => {
                    let phase = pvc
                        .status
                        .as_ref()
                        .and_then(|s| s.phase.as_deref())
                        .unwrap_or("Unknown");
                    let sc = pvc
                        .spec
                        .as_ref()
                        .and_then(|s| s.storage_class_name.as_deref());
                    evidence.push(Evidence::field(
                        &r,
                        "status.phase / spec.storageClassName",
                        format!("{phase} / {}", sc.unwrap_or("<default>")),
                    ));
                    if let Some(sc) = sc
                        && snap.has_kind("StorageClass")
                        && !snap
                            .k8s
                            .storage_classes
                            .iter()
                            .any(|s| name_of(&s.metadata) == sc)
                    {
                        evidence.push(Evidence::field(
                            &r,
                            "spec.storageClassName",
                            format!("StorageClass `{sc}` does not exist"),
                        ));
                    }
                }
                None => evidence.push(Evidence::field(&r, "metadata.name", "PVC does not exist")),
            }
        }
        Some(
            Assessment::new(
                RootCause::PvcUnbound,
                0.85,
                format!("The pod waits for a PersistentVolumeClaim that is not bound: {msg}"),
            )
            .evidence(evidence)
            .remediation([
                "`kubectl describe pvc` and check the provisioner events (EBS CSI driver installed? its IRSA role allowed ec2:CreateVolume?)",
                "Make sure the StorageClass exists (or a default StorageClass is set)",
            ]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use serde_json::json;

    fn pending_with_event(reason: &str, message: &str) -> ClusterSnapshot {
        ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "a"},
             "spec": {"containers": [{"name": "c", "resources": {"requests": {"cpu": "8"}}}]},
             "status": {"phase": "Pending"}},
            {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"},
             "status": {"allocatable": {"cpu": "3920m"}}},
            {"apiVersion": "v1", "kind": "Event", "metadata": {"name": "e", "namespace": "a"},
             "involvedObject": {"kind": "Pod", "name": "p", "namespace": "a"},
             "reason": reason, "message": message, "type": "Warning"}
        ]}))
    }

    #[test]
    fn insufficient_cpu_and_oversized_request() {
        let snap = pending_with_event(
            "FailedScheduling",
            "0/3 nodes are available: 3 Insufficient cpu. preemption: 0/3 nodes are available: 3 No preemption victims found for incoming pod.",
        );
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(f.root_cause, RootCause::InsufficientNodeResources);
        assert!(
            f.summary.contains("more cpu than any node"),
            "{}",
            f.summary
        );
    }

    #[test]
    fn taint_vs_capacity_is_decided_by_node_share() {
        let snap = pending_with_event(
            "FailedScheduling",
            "0/5 nodes are available: 1 Insufficient memory, 4 node(s) had untolerated taint {dedicated: gpu}.",
        );
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(f.root_cause, RootCause::UntoleratedTaint);
        assert_eq!(
            f.alternatives[0].root_cause,
            RootCause::InsufficientNodeResources
        );
    }

    fn pv_snapshot(event: Option<&str>) -> ClusterSnapshot {
        let mut items = vec![
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "db-0", "namespace": "a"},
                "spec": {"containers": [{"name": "pg"}], "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data-db-0"}}]},
                "status": {"phase": "Pending"}}),
            json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "data-db-0", "namespace": "a"},
                "spec": {"volumeName": "pv-1", "storageClassName": "gp3"}, "status": {"phase": "Bound"}}),
            json!({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "pv-1"},
                "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                    {"key": "topology.kubernetes.io/zone", "operator": "In", "values": ["eu-west-1a"]}]}]}}}}),
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n-b", "labels": {"topology.kubernetes.io/zone": "eu-west-1b"}}}),
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n-c", "labels": {"topology.kubernetes.io/zone": "eu-west-1c"}}}),
        ];
        if let Some(msg) = event {
            items.push(json!({"apiVersion": "v1", "kind": "Event", "metadata": {"name": "e", "namespace": "a"},
                "involvedObject": {"kind": "Pod", "name": "db-0", "namespace": "a"},
                "reason": "FailedScheduling", "message": msg, "type": "Warning"}));
        }
        ClusterSnapshot::from_k8s_json(json!({ "items": items }))
    }

    /// Live-lab regression: k8s 1.27+ says "didn't match PersistentVolume's
    /// node affinity" and appends "no new claims to deallocate".
    #[test]
    fn volume_zone_conflict_new_and_old_wording() {
        for msg in [
            "0/2 nodes are available: 2 node(s) didn't match PersistentVolume's node affinity. no new claims to deallocate, preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling.",
            "0/2 nodes are available: 2 node(s) had volume node affinity conflict.",
            "0/2 nodes are available: 2 node(s) had no available volume zone.",
        ] {
            let f = &rule().evaluate(&pv_snapshot(Some(msg)))[0];
            assert_eq!(f.root_cause, RootCause::VolumeZoneMismatch, "{msg}");
            assert!(f.confidence.value() >= 0.9);
        }
    }

    /// Structured evidence decides even when the event wording is unknown or
    /// the event has expired.
    #[test]
    fn volume_zone_conflict_from_objects_alone() {
        for event in [
            None,
            Some("0/2 nodes are available: 2 node(s) failed some brand new volume check."),
        ] {
            let f = &rule().evaluate(&pv_snapshot(event))[0];
            assert_eq!(f.root_cause, RootCause::VolumeZoneMismatch, "{event:?}");
        }
    }

    #[test]
    fn old_taint_wording_still_recognised() {
        let snap = pending_with_event(
            "FailedScheduling",
            "0/3 nodes are available: 3 node(s) had taint {dedicated: gpu}, that the pod didn't tolerate.",
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::UntoleratedTaint
        );
    }

    #[test]
    fn cni_ip_exhaustion_newer_ipamd_wording() {
        let snap = pending_with_event(
            "FailedCreatePodSandBox",
            "Failed to create pod sandbox: rpc error: code = Unknown desc = failed to setup network for sandbox \"abc\": plugin type=\"aws-cni\" name=\"aws-cni\" failed (add): add cmd: Error received from AddNetwork gRPC call: rpc error: code = Unknown desc = AssignPodIPv4Address: no available IP/Prefix addresses",
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::VpcCniIpExhaustion
        );
    }

    #[test]
    fn cni_ip_exhaustion_from_sandbox_event() {
        let snap = pending_with_event(
            "FailedCreatePodSandBox",
            "Failed to create pod sandbox: rpc error: code = Unknown desc = failed to setup network for sandbox: plugin type=\"aws-cni\" name=\"aws-cni\" failed (add): add cmd: failed to assign an IP address to container",
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::VpcCniIpExhaustion
        );
    }
}
