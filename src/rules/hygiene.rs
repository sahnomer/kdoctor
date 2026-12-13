//! Hygiene / latent-risk rules. These never outrank an active diagnosis.

use serde_json::Value;

use crate::analysis::pod::{self, Workload, workloads};
use crate::analysis::selector;
use crate::categories::RootCause;
use crate::engine::{
    Category, Confidence, Evidence, Finding, FindingKind, ResourceRef, Rule, RuleMeta, Severity,
};
use crate::snapshot::ClusterSnapshot;

const SYSTEM_NAMESPACES: &[&str] = &["kube-system", "kube-public", "kube-node-lease"];

fn in_scope(w: &Workload<'_>) -> bool {
    !w.resource
        .namespace
        .as_deref()
        .is_some_and(|ns| SYSTEM_NAMESPACES.contains(&ns))
}

fn finding(
    meta: &RuleMeta,
    resource: ResourceRef,
    root_cause: RootCause,
    summary: String,
    evidence: Vec<Evidence>,
    remediation: &[&str],
) -> Finding {
    Finding {
        rule_id: meta.id.clone(),
        title: meta.title.clone(),
        kind: FindingKind::Hygiene,
        severity: meta.severity,
        category: meta.category,
        resource,
        related: Vec::new(),
        root_cause,
        summary,
        confidence: Confidence::CERTAIN,
        evidence,
        remediation: remediation.iter().map(|s| (*s).to_owned()).collect(),
        docs: meta.docs.clone(),
        alternatives: Vec::new(),
    }
}

// ---------------------------------------------------------------------------

pub struct MissingResources(RuleMeta);

impl MissingResources {
    pub fn new() -> Self {
        Self(
            RuleMeta::new("missing-resources", "Missing resource requests/limits", Severity::Medium, Category::Resources)
                .hygiene()
                .describe(
                    "Containers need CPU and memory requests (scheduling, bin-packing, HPA utilization) \
                     and a memory limit (blast radius of leaks). CPU limits are intentionally not \
                     required: they cause throttling and are often counter-productive.",
                )
                .docs(["https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"]),
        )
    }
}

impl Rule for MissingResources {
    fn meta(&self) -> &RuleMeta {
        &self.0
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        workloads(snap)
            .into_iter()
            .filter(in_scope)
            .filter_map(|w| {
                let mut evidence = Vec::new();
                for c in &w.spec.containers {
                    let res = c.resources.as_ref();
                    let has = |section: Option<&std::collections::BTreeMap<String, _>>, key: &str| {
                        section.is_some_and(|m| m.contains_key(key))
                    };
                    let requests = res.and_then(|r| r.requests.as_ref());
                    let limits = res.and_then(|r| r.limits.as_ref());
                    let mut missing = Vec::new();
                    if !has(requests, "cpu") {
                        missing.push("requests.cpu");
                    }
                    if !has(requests, "memory") {
                        missing.push("requests.memory");
                    }
                    if !has(limits, "memory") {
                        missing.push("limits.memory");
                    }
                    if !missing.is_empty() {
                        evidence.push(Evidence::field(
                            &w.resource,
                            &format!("spec.template.spec.containers[{}].resources", c.name),
                            format!("missing {}", missing.join(", ")),
                        ));
                    }
                }
                (!evidence.is_empty()).then(|| {
                    finding(
                        &self.0,
                        w.resource.clone(),
                        RootCause::MissingResourceRequests,
                        format!("{} has containers without requests or a memory limit; the scheduler cannot place it reliably and a leak can take down the node.", w.resource),
                        evidence,
                        &["Set requests from observed usage (p50-p90) and a memory limit with headroom (p99 + 20-30%)", "Enforce with a LimitRange or an admission policy"],
                    )
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------

pub struct MissingProbes(RuleMeta);

impl MissingProbes {
    pub fn new() -> Self {
        Self(
            RuleMeta::new("missing-probes", "Missing readiness/liveness probes", Severity::Low, Category::Reliability)
                .hygiene()
                .describe(
                    "Without a readiness probe, pods receive traffic before they can serve and during \
                     shutdown; without a liveness probe, a deadlocked process is never restarted. \
                     DaemonSets and Jobs are skipped.",
                )
                .docs(["https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/"]),
        )
    }
}

impl Rule for MissingProbes {
    fn meta(&self) -> &RuleMeta {
        &self.0
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        workloads(snap)
            .into_iter()
            .filter(in_scope)
            .filter(|w| matches!(w.resource.kind.as_str(), "Deployment" | "StatefulSet"))
            .filter_map(|w| {
                let evidence: Vec<Evidence> = w
                    .spec
                    .containers
                    .iter()
                    .filter_map(|c| {
                        let mut missing = Vec::new();
                        if c.readiness_probe.is_none() {
                            missing.push("readinessProbe");
                        }
                        if c.liveness_probe.is_none() {
                            missing.push("livenessProbe");
                        }
                        (!missing.is_empty()).then(|| {
                            Evidence::field(
                                &w.resource,
                                &format!("spec.template.spec.containers[{}]", c.name),
                                format!("no {}", missing.join(", ")),
                            )
                        })
                    })
                    .collect();
                (!evidence.is_empty()).then(|| {
                    finding(
                        &self.0,
                        w.resource.clone(),
                        RootCause::MissingHealthProbes,
                        format!("{} has containers without health probes.", w.resource),
                        evidence,
                        &[
                            "Add a readinessProbe that reflects ability to serve traffic",
                            "Add a cheap livenessProbe (and a startupProbe for slow starters)",
                        ],
                    )
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------

pub struct MutableImageTag(RuleMeta);

impl MutableImageTag {
    pub fn new() -> Self {
        Self(
            RuleMeta::new("latest-image-tag", "Mutable image tag", Severity::Low, Category::Hygiene)
                .hygiene()
                .describe("Images tagged `:latest` (or untagged) make rollouts non-reproducible and rollbacks meaningless.")
                .docs(["https://kubernetes.io/docs/concepts/containers/images/#image-names"]),
        )
    }
}

impl Rule for MutableImageTag {
    fn meta(&self) -> &RuleMeta {
        &self.0
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        workloads(snap)
            .into_iter()
            .filter(in_scope)
            .filter_map(|w| {
                let evidence: Vec<Evidence> = w
                    .spec
                    .containers
                    .iter()
                    .chain(w.spec.init_containers.iter().flatten())
                    .filter_map(|c| {
                        let image = c.image.as_deref()?;
                        let mutable = !image.contains('@')
                            && pod::image_tag(image).is_none_or(|t| t == "latest");
                        mutable.then(|| {
                            Evidence::field(
                                &w.resource,
                                &format!("spec.template.spec.containers[{}].image", c.name),
                                image,
                            )
                        })
                    })
                    .collect();
                (!evidence.is_empty()).then(|| {
                    finding(
                        &self.0,
                        w.resource.clone(),
                        RootCause::MutableImageTag,
                        format!("{} runs images without an immutable tag.", w.resource),
                        evidence,
                        &[
                            "Deploy immutable version tags or digests (image@sha256:...)",
                            "Enable ECR tag immutability",
                        ],
                    )
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------

pub struct SingleReplicaNoPdb(RuleMeta);

impl SingleReplicaNoPdb {
    pub fn new() -> Self {
        Self(
            RuleMeta::new("single-replica-no-pdb", "Single replica without PodDisruptionBudget", Severity::Low, Category::Reliability)
                .hygiene()
                .describe(
                    "A Deployment/StatefulSet with one replica and no PodDisruptionBudget goes down on \
                     every node drain (cluster upgrades, Karpenter consolidation, spot interruption).",
                )
                .docs(["https://kubernetes.io/docs/tasks/run-application/configure-pdb/"]),
        )
    }
}

impl Rule for SingleReplicaNoPdb {
    fn meta(&self) -> &RuleMeta {
        &self.0
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        workloads(snap)
            .into_iter()
            .filter(in_scope)
            .filter(|w| w.replicas == Some(1))
            .filter(|w| {
                let labels = w.template_labels.cloned().unwrap_or_default();
                !snap.k8s.pdbs.iter().any(|p| {
                    p.metadata.namespace == w.resource.namespace
                        && p.spec
                            .as_ref()
                            .and_then(|s| s.selector.as_ref())
                            .is_some_and(|sel| selector::matches(sel, &labels))
                })
            })
            .map(|w| {
                finding(
                    &self.0,
                    w.resource.clone(),
                    RootCause::NoDisruptionBudget,
                    format!("{} runs a single replica with no PodDisruptionBudget: any voluntary disruption is an outage.", w.resource),
                    vec![Evidence::field(&w.resource, "spec.replicas", 1)],
                    &["Run >= 2 replicas spread across zones (topologySpreadConstraints)", "Add a PodDisruptionBudget (minAvailable: 1 once replicas >= 2)"],
                )
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------

pub struct WildcardToleration(RuleMeta);

impl WildcardToleration {
    pub fn new() -> Self {
        Self(
            RuleMeta::new("wildcard-toleration", "Workload tolerates every taint", Severity::Low, Category::Reliability)
                .hygiene()
                .describe(
                    "A Deployment/StatefulSet with a key-less `operator: Exists` toleration tolerates every \
                     taint, including node.kubernetes.io/unschedulable: its pods can be rescheduled onto \
                     nodes being drained and onto dedicated or unhealthy nodes. Normal for DaemonSets only.",
                )
                .docs(["https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/"]),
        )
    }
}

impl Rule for WildcardToleration {
    fn meta(&self) -> &RuleMeta {
        &self.0
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        workloads(snap)
            .into_iter()
            .filter(in_scope)
            .filter(|w| w.resource.kind != "DaemonSet")
            .filter_map(|w| {
                let tol = super::drain::tolerates_cordon(w.spec)?;
                Some(finding(
                    &self.0,
                    w.resource.clone(),
                    RootCause::WildcardToleration,
                    format!("{} tolerates the cordon taint ({tol}): node drains can put its pods straight back on the draining node.", w.resource),
                    vec![Evidence::field(&w.resource, "spec.template.spec.tolerations", tol)],
                    &["List only the taints the workload needs (explicit keys)", "Use a DaemonSet if it really must run on every node"],
                ))
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------

/// `(apiVersion, kind, removed in, replacement)`.
const DEPRECATED_APIS: &[(&str, &str, &str, &str)] = &[
    ("extensions/v1beta1", "Deployment", "1.16", "apps/v1"),
    ("extensions/v1beta1", "DaemonSet", "1.16", "apps/v1"),
    ("extensions/v1beta1", "ReplicaSet", "1.16", "apps/v1"),
    (
        "extensions/v1beta1",
        "NetworkPolicy",
        "1.16",
        "networking.k8s.io/v1",
    ),
    (
        "extensions/v1beta1",
        "PodSecurityPolicy",
        "1.16",
        "policy/v1beta1 (then removed in 1.25)",
    ),
    (
        "extensions/v1beta1",
        "Ingress",
        "1.22",
        "networking.k8s.io/v1",
    ),
    ("apps/v1beta1", "*", "1.16", "apps/v1"),
    ("apps/v1beta2", "*", "1.16", "apps/v1"),
    (
        "networking.k8s.io/v1beta1",
        "Ingress",
        "1.22",
        "networking.k8s.io/v1",
    ),
    (
        "networking.k8s.io/v1beta1",
        "IngressClass",
        "1.22",
        "networking.k8s.io/v1",
    ),
    (
        "rbac.authorization.k8s.io/v1beta1",
        "*",
        "1.22",
        "rbac.authorization.k8s.io/v1",
    ),
    (
        "admissionregistration.k8s.io/v1beta1",
        "*",
        "1.22",
        "admissionregistration.k8s.io/v1",
    ),
    (
        "apiextensions.k8s.io/v1beta1",
        "CustomResourceDefinition",
        "1.22",
        "apiextensions.k8s.io/v1",
    ),
    (
        "certificates.k8s.io/v1beta1",
        "CertificateSigningRequest",
        "1.22",
        "certificates.k8s.io/v1",
    ),
    (
        "coordination.k8s.io/v1beta1",
        "Lease",
        "1.22",
        "coordination.k8s.io/v1",
    ),
    (
        "scheduling.k8s.io/v1beta1",
        "PriorityClass",
        "1.22",
        "scheduling.k8s.io/v1",
    ),
    (
        "storage.k8s.io/v1beta1",
        "StorageClass",
        "1.22",
        "storage.k8s.io/v1",
    ),
    (
        "storage.k8s.io/v1beta1",
        "CSIDriver",
        "1.22",
        "storage.k8s.io/v1",
    ),
    (
        "storage.k8s.io/v1beta1",
        "CSINode",
        "1.22",
        "storage.k8s.io/v1",
    ),
    (
        "storage.k8s.io/v1beta1",
        "VolumeAttachment",
        "1.22",
        "storage.k8s.io/v1",
    ),
    ("batch/v1beta1", "CronJob", "1.25", "batch/v1"),
    (
        "discovery.k8s.io/v1beta1",
        "EndpointSlice",
        "1.25",
        "discovery.k8s.io/v1",
    ),
    ("events.k8s.io/v1beta1", "Event", "1.25", "events.k8s.io/v1"),
    ("policy/v1beta1", "PodDisruptionBudget", "1.25", "policy/v1"),
    (
        "policy/v1beta1",
        "PodSecurityPolicy",
        "1.25",
        "Pod Security Admission",
    ),
    (
        "node.k8s.io/v1beta1",
        "RuntimeClass",
        "1.25",
        "node.k8s.io/v1",
    ),
    (
        "autoscaling/v2beta1",
        "HorizontalPodAutoscaler",
        "1.25",
        "autoscaling/v2",
    ),
    (
        "autoscaling/v2beta2",
        "HorizontalPodAutoscaler",
        "1.26",
        "autoscaling/v2",
    ),
    (
        "storage.k8s.io/v1beta1",
        "CSIStorageCapacity",
        "1.27",
        "storage.k8s.io/v1",
    ),
    (
        "flowcontrol.apiserver.k8s.io/v1beta1",
        "*",
        "1.26",
        "flowcontrol.apiserver.k8s.io/v1",
    ),
    (
        "flowcontrol.apiserver.k8s.io/v1beta2",
        "*",
        "1.29",
        "flowcontrol.apiserver.k8s.io/v1",
    ),
    (
        "flowcontrol.apiserver.k8s.io/v1beta3",
        "*",
        "1.32",
        "flowcontrol.apiserver.k8s.io/v1",
    ),
];

fn version_tuple(v: &str) -> Option<(u32, u32)> {
    let v = v.trim_start_matches('v');
    let mut parts = v.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor: String = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some((major, minor.parse().ok()?))
}

pub struct DeprecatedApi(RuleMeta);

impl DeprecatedApi {
    pub fn new() -> Self {
        Self(
            RuleMeta::new("deprecated-api", "Deprecated/removed apiVersion", Severity::Medium, Category::Upgrade)
                .hygiene()
                .describe(
                    "Finds objects whose apiVersion is deprecated or removed — from the object itself \
                     (fixtures/manifests) or from the `kubectl.kubernetes.io/last-applied-configuration` \
                     annotation (live clusters serve the preferred version). Severity is raised to \
                     high when the cluster version already removed the API.",
                )
                .docs(["https://kubernetes.io/docs/reference/using-api/deprecation-guide/"]),
        )
    }

    fn check(&self, snap: &ClusterSnapshot, obj: &Value) -> Option<Finding> {
        let applied = obj
            .pointer("/metadata/annotations/kubectl.kubernetes.io~1last-applied-configuration")
            .and_then(Value::as_str)
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        let (source, doc) = match &applied {
            Some(a) if a.get("apiVersion").is_some() => ("last-applied-configuration", a),
            _ => ("apiVersion", obj),
        };
        let api_version = doc.get("apiVersion")?.as_str()?;
        let kind = obj.get("kind")?.as_str()?;
        let &(_, _, removed, replacement) = DEPRECATED_APIS
            .iter()
            .find(|(v, k, _, _)| *v == api_version && (*k == "*" || *k == kind))?;
        let name = obj.pointer("/metadata/name")?.as_str()?;
        let ns = obj.pointer("/metadata/namespace").and_then(Value::as_str);
        let resource = ResourceRef::new(kind, ns, name);
        let already_removed = snap
            .meta
            .server_version
            .as_deref()
            .and_then(version_tuple)
            .zip(version_tuple(removed))
            .is_some_and(|(server, rem)| server >= rem);
        let mut f = finding(
            &self.0,
            resource.clone(),
            RootCause::DeprecatedApiVersion,
            format!(
                "{resource} uses {api_version}, removed in Kubernetes {removed}{}. Migrate to {replacement}.",
                if already_removed {
                    " — this cluster version no longer serves it"
                } else {
                    ""
                }
            ),
            vec![Evidence::field(&resource, source, api_version)],
            &[
                "Migrate manifests/Helm charts to the replacement API (`kubectl convert` or pluto/kubent to find all usages)",
                "Check before every EKS upgrade (EKS upgrade insights also flag this)",
            ],
        );
        if already_removed {
            f.severity = Severity::High;
        }
        Some(f)
    }
}

impl Rule for DeprecatedApi {
    fn meta(&self) -> &RuleMeta {
        &self.0
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        snap.objects
            .iter()
            .filter_map(|o| self.check(snap, o))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn deploy(replicas: i32, image: &str) -> Value {
        json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "a"},
            "spec": {"replicas": replicas, "selector": {"matchLabels": {"app": "web"}},
                "template": {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [{"name": "c", "image": image}]}}}})
    }

    #[test]
    fn hygiene_rules_fire_on_bare_deployment() {
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [deploy(1, "nginx:latest")]}));
        assert_eq!(MissingResources::new().evaluate(&snap).len(), 1);
        assert_eq!(MissingProbes::new().evaluate(&snap).len(), 1);
        assert_eq!(MutableImageTag::new().evaluate(&snap).len(), 1);
        assert_eq!(SingleReplicaNoPdb::new().evaluate(&snap).len(), 1);
    }

    #[test]
    fn pdb_suppresses_single_replica_finding() {
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [deploy(1, "nginx:1.27"),
            {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": {"name": "web", "namespace": "a"},
             "spec": {"selector": {"matchLabels": {"app": "web"}}, "maxUnavailable": 1}}]}));
        assert!(SingleReplicaNoPdb::new().evaluate(&snap).is_empty());
        assert!(MutableImageTag::new().evaluate(&snap).is_empty());
    }

    #[test]
    fn deprecated_api_from_object_and_last_applied() {
        let mut snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "policy/v1beta1", "kind": "PodDisruptionBudget", "metadata": {"name": "old", "namespace": "a"}},
            {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "cj", "namespace": "a", "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration": "{\"apiVersion\":\"batch/v1beta1\",\"kind\":\"CronJob\"}"}}}
        ]}));
        snap.meta.server_version = Some("1.31".into());
        let f = DeprecatedApi::new().evaluate(&snap);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|f| f.severity == Severity::High));
        assert_eq!(version_tuple("v1.29.3-eks-1"), Some((1, 29)));
    }
}

macro_rules! default_via_new {
    ($($t:ty),*) => { $(impl Default for $t { fn default() -> Self { Self::new() } })* };
}
default_via_new!(
    MissingResources,
    MissingProbes,
    MutableImageTag,
    SingleReplicaNoPdb,
    WildcardToleration,
    DeprecatedApi
);
