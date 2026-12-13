//! `service-unreachable`: clients cannot reach a Service. Where does it break?
//!
//! | Hypothesis          | Distinguishing evidence                                              |
//! |---------------------|----------------------------------------------------------------------|
//! | selector mismatch   | selector matches no pod; a near-miss pod has almost the same labels  |
//! | wrong targetPort    | endpoints exist but targetPort is not a declared/listening port      |
//! | no ready endpoints  | pods match but none are Ready (readiness probe failing)              |
//! | NetworkPolicy deny  | endpoints ready, ports right, a policy does not admit the caller     |

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Pod, Service, ServicePort};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use regex::Regex;

use super::common::{event_evidence, log_evidence, pod_events, regex, similar};
use crate::analysis::netpol::{self, Direction, PortRef, Verdict};
use crate::analysis::{pod, selector};
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::{ClusterSnapshot, LogRecord, labels, name_of};

const DOC_SVC: &str = "https://kubernetes.io/docs/tasks/debug/debug-application/debug-service/";
const DOC_NETPOL: &str =
    "https://kubernetes.io/docs/concepts/services-networking/network-policies/";

pub fn rule() -> DifferentialRule<ServiceSymptom> {
    let meta = RuleMeta::new(
        "service-unreachable",
        "Service not routing to healthy backends",
        Severity::High,
        Category::Networking,
    )
    .describe(
        "Walks the Service data path the way `kubectl` debugging does — selector -> pods -> \
         readiness -> Endpoints -> targetPort -> NetworkPolicy — and reports the first broken \
         link, using client error logs (connection refused vs timeout) to confirm.",
    )
    .docs([DOC_SVC]);
    DifferentialRule::new(meta, ServiceSymptom)
        .with(SelectorMismatch)
        .with(TargetPortMismatch)
        .with(NoReadyEndpoints)
        .with(NetworkPolicyDeny)
}

#[derive(Debug, Clone)]
pub struct ServiceCase {
    pub service: Service,
    pub resource: ResourceRef,
    pub selector: BTreeMap<String, String>,
    /// Pods matched by the selector.
    pub backends: Vec<Pod>,
    /// Log lines from *other* pods that fail to reach this Service.
    pub client_errors: Vec<LogRecord>,
}

impl ServiceCase {
    fn ns(&self) -> &str {
        self.resource.namespace.as_deref().unwrap_or("default")
    }

    fn name(&self) -> &str {
        &self.resource.name
    }

    fn ports(&self) -> &[ServicePort] {
        self.service
            .spec
            .as_ref()
            .and_then(|s| s.ports.as_deref())
            .unwrap_or_default()
    }

    fn ready_backends(&self) -> impl Iterator<Item = &Pod> {
        self.backends.iter().filter(|p| pod::is_ready(p))
    }

    fn client_error_evidence(&self, max: usize) -> Vec<Evidence> {
        self.client_errors
            .iter()
            .take(max)
            .map(|r| Evidence::log(r.source.clone(), r.excerpt(220)))
            .collect()
    }

    fn clients_see(&self, re: &Regex) -> bool {
        self.client_errors.iter().any(|r| re.is_match(&r.message))
    }
}

/// Resolves a Service port against a backend pod's container ports.
fn resolve_port(sp: &ServicePort, backend: Option<&Pod>) -> PortRef {
    let protocol = sp.protocol.clone().unwrap_or_else(|| "TCP".into());
    let target = sp.target_port.clone().unwrap_or(IntOrString::Int(sp.port));
    let container_ports = backend
        .and_then(pod::spec)
        .into_iter()
        .flat_map(|s| s.containers.iter())
        .flat_map(|c| c.ports.iter().flatten());
    match target {
        IntOrString::Int(n) => PortRef {
            number: Some(n),
            name: container_ports
                .clone()
                .find(|p| p.container_port == n)
                .and_then(|p| p.name.clone()),
            protocol,
        },
        IntOrString::String(name) => PortRef {
            number: container_ports
                .clone()
                .find(|p| p.name.as_deref() == Some(name.as_str()))
                .map(|p| p.container_port),
            name: Some(name),
            protocol,
        },
    }
}

fn target_display(sp: &ServicePort) -> String {
    match sp.target_port.as_ref() {
        Some(IntOrString::Int(n)) => n.to_string(),
        Some(IntOrString::String(s)) => format!("\"{s}\""),
        None => format!("{} (defaults to port)", sp.port),
    }
}

pub struct ServiceSymptom;

impl Symptom for ServiceSymptom {
    type Case = ServiceCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<ServiceCase> {
        let err_re = regex!(
            r"(?i)(connection refused|ECONNREFUSED|timed? ?out|deadline exceeded|no route to host|EHOSTUNREACH|connection reset|no healthy upstream|upstream connect error|\b503\b)"
        );
        snap.k8s
            .services
            .iter()
            .filter_map(|svc| {
                let spec = svc.spec.as_ref()?;
                if spec.type_.as_deref() == Some("ExternalName") {
                    return None;
                }
                let selector = spec.selector.clone().filter(|s| !s.is_empty())?;
                let ns = svc.metadata.namespace.as_deref().unwrap_or("default");
                let name = name_of(&svc.metadata);
                let backends: Vec<Pod> = snap
                    .pods_in(ns)
                    .filter(|p| selector::map_matches(&selector, labels(&p.metadata)))
                    .cloned()
                    .collect();
                let backend_names: BTreeSet<&str> =
                    backends.iter().map(|p| name_of(&p.metadata)).collect();
                let name_re =
                    Regex::new(&format!(r"(?i)(^|[^\w-]){}($|[^\w-])", regex::escape(name)))
                        .ok()?;
                let client_errors = snap
                    .logs
                    .iter()
                    .filter(|l| l.origin().pod.is_none_or(|p| !backend_names.contains(p)))
                    .filter(|l| name_re.is_match(&l.message) && err_re.is_match(&l.message))
                    .cloned()
                    .collect();
                Some(ServiceCase {
                    service: svc.clone(),
                    resource: ResourceRef::namespaced("Service", ns, name),
                    selector,
                    backends,
                    client_errors,
                })
            })
            .collect()
    }

    fn subject(&self, case: &ServiceCase) -> (ResourceRef, Vec<ResourceRef>) {
        (
            case.resource.clone(),
            case.backends.iter().map(pod::pod_ref).collect(),
        )
    }

    fn headline(&self, case: &ServiceCase) -> String {
        if case.client_errors.is_empty() {
            format!("Service `{}` has no working backends", case.name())
        } else {
            format!("Service `{}` unreachable from clients", case.name())
        }
    }

    fn symptom_evidence(&self, case: &ServiceCase) -> Vec<Evidence> {
        let mut ev = case.client_error_evidence(2);
        let ep_ref = ResourceRef::namespaced("Endpoints", case.ns(), case.name());
        ev.push(Evidence::field(
            &case.resource,
            "spec.selector",
            selector::render_map(&case.selector),
        ));
        let (ready, not_ready) = endpoint_counts(case);
        ev.push(Evidence::field(
            &ep_ref,
            "subsets[*].addresses / notReadyAddresses",
            format!("{ready} ready, {not_ready} not ready"),
        ));
        ev
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &ServiceCase) -> Option<Assessment> {
        (!case.client_errors.is_empty()).then(|| {
            Assessment::new(
                RootCause::Undetermined,
                0.3,
                format!(
                    "Clients fail to reach `{}`, but selector, readiness, targetPort and NetworkPolicies look correct.",
                    case.name()
                ),
            )
            .remediation([
                "Check DNS resolution from the client (`nslookup <svc>.<ns>.svc.cluster.local`) and CoreDNS health",
                "Check kube-proxy / VPC CNI health on the client's node and security groups for pods",
            ])
        })
    }
}

/// `(ready, not ready)` endpoint addresses, from Endpoints or pod readiness.
fn endpoint_counts(case: &ServiceCase) -> (usize, usize) {
    // Prefer pod readiness (always present in snapshots); Endpoints mirror it.
    let ready = case.ready_backends().count();
    (ready, case.backends.len() - ready)
}

// ---------------------------------------------------------------------------

struct SelectorMismatch;

impl SelectorMismatch {
    /// The pod whose labels come closest to the selector, with its score.
    fn near_miss<'a>(snap: &'a ClusterSnapshot, case: &ServiceCase) -> Option<(&'a Pod, usize)> {
        let wanted_values: BTreeSet<&str> = case.selector.values().map(String::as_str).collect();
        snap.pods_in(case.ns())
            .map(|p| {
                let l = labels(&p.metadata);
                let score = case
                    .selector
                    .iter()
                    .map(|(k, v)| match l.get(k) {
                        Some(have) if have == v => 3,
                        Some(have) if similar(have, v) => 2,
                        Some(_) => 1,
                        None => 0,
                    })
                    .sum::<usize>()
                    + l.values()
                        .filter(|v| wanted_values.contains(v.as_str()))
                        .count();
                (p, score)
            })
            .filter(|(_, s)| *s >= 2)
            .max_by_key(|(_, s)| *s)
    }
}

impl Hypothesis<ServiceCase> for SelectorMismatch {
    fn root_cause(&self) -> RootCause {
        RootCause::ServiceSelectorMismatch
    }

    fn looks_for(&self) -> &'static str {
        "The Service selector matches zero pods (Endpoints empty) while a pod in the namespace \
         carries almost the same labels (typo, renamed label, Helm release prefix)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &ServiceCase) -> Option<Assessment> {
        if !case.backends.is_empty() {
            return None;
        }
        // A workload deliberately scaled to zero is not a broken selector.
        let scaled_to_zero = snap.k8s.deployments.iter().any(|d| {
            d.metadata.namespace.as_deref() == Some(case.ns())
                && d.spec.as_ref().is_some_and(|s| {
                    s.replicas == Some(0)
                        && s.template
                            .metadata
                            .as_ref()
                            .and_then(|m| m.labels.as_ref())
                            .is_some_and(|l| selector::map_matches(&case.selector, l))
                })
        });
        if scaled_to_zero {
            return None;
        }
        let mut conf: f64 = 0.7;
        let mut evidence = vec![
            Evidence::field(
                &ResourceRef::namespaced("Endpoints", case.ns(), case.name()),
                "subsets",
                "<empty>",
            )
            .note("selector matches no pods"),
        ];
        let mut summary = format!(
            "Service `{}` selects `{}`, which matches no pod, so it has no endpoints and every connection fails.",
            case.name(),
            selector::render_map(&case.selector)
        );
        if let Some((near, _)) = Self::near_miss(snap, case) {
            conf += 0.15;
            let owner = snap.owner_workload(near);
            let near_labels = labels(&near.metadata);
            let diff: Vec<String> = case
                .selector
                .iter()
                .filter(|(k, v)| near_labels.get(*k) != Some(*v))
                .map(|(k, v)| match near_labels.get(k) {
                    Some(have) => format!("{k}: Service wants `{v}`, pods have `{have}`"),
                    None => format!("{k}: Service wants `{v}`, pods have no `{k}` label"),
                })
                .collect();
            evidence.push(
                Evidence::field(
                    &pod::pod_ref(near),
                    "metadata.labels",
                    selector::render_map(near_labels),
                )
                .note(format!("closest match ({owner}): {}", diff.join("; "))),
            );
            summary.push_str(&format!(
                " The intended backends are probably {owner}: {}.",
                diff.join("; ")
            ));
        } else {
            conf -= 0.25;
        }
        if !case.client_errors.is_empty() {
            conf += 0.1;
        }
        let mut a = Assessment::new(RootCause::ServiceSelectorMismatch, conf, summary)
            .evidence(evidence)
            .remediation([
                "Make the Service selector equal to the pod template labels (`kubectl get pods --show-labels`)",
                "Render both from one source (e.g. a shared Helm `selectorLabels` helper) so they cannot drift",
                "Verify with `kubectl get endpointslices -l kubernetes.io/service-name=<svc>`",
            ])
            .docs([DOC_SVC]);
        if conf < 0.5 {
            a = a.severity(Severity::Medium);
        }
        Some(a)
    }
}

// ---------------------------------------------------------------------------

struct TargetPortMismatch;

impl Hypothesis<ServiceCase> for TargetPortMismatch {
    fn root_cause(&self) -> RootCause {
        RootCause::ServiceTargetPortMismatch
    }

    fn looks_for(&self) -> &'static str {
        "Endpoints exist, but the Service targetPort is not among the containers' declared \
         ports (or a named targetPort does not exist), and app logs show it listening elsewhere; \
         clients see `connection refused`."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &ServiceCase) -> Option<Assessment> {
        let backend = case.ready_backends().next().or(case.backends.first())?;
        let declared: Vec<(Option<String>, i32)> = pod::spec(backend)?
            .containers
            .iter()
            .flat_map(|c| c.ports.iter().flatten())
            .map(|p| (p.name.clone(), p.container_port))
            .collect();
        let listen_re = regex!(
            r"(?i)(?:listening|serving|bound|started|running)\b.{0,40}?(?:port\s*|:)(\d{2,5})\b"
        );
        let listening: BTreeSet<i32> = case
            .backends
            .iter()
            .flat_map(|p| snap.logs_for(pod::ns(p), name_of(&p.metadata), None))
            .filter_map(|l| {
                listen_re
                    .captures(&l.message)?
                    .get(1)?
                    .as_str()
                    .parse()
                    .ok()
            })
            .collect();

        for (i, sp) in case.ports().iter().enumerate() {
            let target = sp.target_port.clone().unwrap_or(IntOrString::Int(sp.port));
            let (broken, mut conf, why) = match &target {
                IntOrString::Int(n) => {
                    let declared_hit = declared.iter().any(|(_, p)| p == n);
                    let listen_hit = listening.contains(n);
                    if !declared.is_empty() && !declared_hit && !listen_hit {
                        (true, 0.75, format!("no container declares port {n}"))
                    } else if declared.is_empty() && !listening.is_empty() && !listen_hit {
                        (true, 0.7, format!("the app does not listen on {n}"))
                    } else if declared_hit && !listening.is_empty() && !listen_hit {
                        (
                            true,
                            0.6,
                            format!("port {n} is declared but the app listens elsewhere"),
                        )
                    } else {
                        (false, 0.0, String::new())
                    }
                }
                IntOrString::String(name) => {
                    let named = declared
                        .iter()
                        .any(|(n, _)| n.as_deref() == Some(name.as_str()));
                    (!named, 0.8, format!("no container port is named `{name}`"))
                }
            };
            if !broken {
                continue;
            }
            let pr = pod::pod_ref(backend);
            let mut evidence = vec![
                Evidence::field(
                    &case.resource,
                    &format!("spec.ports[{i}].targetPort"),
                    target_display(sp),
                )
                .note(why.clone()),
                Evidence::field(
                    &pr,
                    "spec.containers[*].ports",
                    if declared.is_empty() {
                        "<none declared>".to_owned()
                    } else {
                        declared
                            .iter()
                            .map(|(n, p)| match n {
                                Some(n) => format!("{n}={p}"),
                                None => p.to_string(),
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                ),
            ];
            let actual = listening.iter().next().copied();
            if actual.is_some() {
                conf += 0.1;
                evidence.extend(log_evidence(
                    snap.logs_for(pod::ns(backend), name_of(&backend.metadata), None),
                    listen_re,
                    1,
                ));
            }
            if case.clients_see(regex!(
                r"(?i)(connection refused|ECONNREFUSED|upstream connect error)"
            )) {
                conf += 0.1;
            }
            let ready = case.ready_backends().count();
            let summary = format!(
                "Service `{}` forwards port {} to targetPort {}, but {why}{}. \
                 The selector and readiness are fine ({ready} ready endpoint(s)), so DNS resolves and \
                 traffic reaches the pod IPs — then hits a closed port and is refused.",
                case.name(),
                sp.port,
                target_display(sp),
                actual
                    .map(|a| format!(" (the app listens on {a})"))
                    .unwrap_or_default()
            );
            return Some(
                Assessment::new(RootCause::ServiceTargetPortMismatch, conf, summary)
                    .evidence(evidence)
                    .remediation([
                        "Point targetPort at the container port the app actually listens on — prefer a named port (`targetPort: http`)",
                        "Declare `ports[].name` on the container and reference that name from the Service so a port change cannot drift",
                        "Verify: `kubectl port-forward svc/<svc> <port>` then curl it",
                    ])
                    .docs([DOC_SVC]),
            );
        }
        None
    }
}

// ---------------------------------------------------------------------------

struct NoReadyEndpoints;

impl Hypothesis<ServiceCase> for NoReadyEndpoints {
    fn root_cause(&self) -> RootCause {
        RootCause::NoReadyEndpoints
    }

    fn looks_for(&self) -> &'static str {
        "The selector matches pods but none is Ready: Endpoints only has notReadyAddresses, \
         readiness probe failures in events. Downgraded when the pods are crashing/pending \
         (then the pod-level finding is the root cause)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &ServiceCase) -> Option<Assessment> {
        if case.backends.is_empty() || case.ready_backends().next().is_some() {
            return None;
        }
        let upstream_re = regex!(
            r"^(CrashLoopBackOff|ImagePullBackOff|ErrImagePull|CreateContainerConfigError|CreateContainerError|ContainerCreating)$"
        );
        let upstream_broken = case.backends.iter().any(|p| {
            pod::phase(p) == "Pending"
                || pod::statuses(p).any(|s| {
                    s.state
                        .as_ref()
                        .and_then(|st| st.waiting.as_ref())
                        .and_then(|w| w.reason.as_deref())
                        .is_some_and(|r| upstream_re.is_match(r))
                        || s.last_state
                            .as_ref()
                            .and_then(|st| st.terminated.as_ref())
                            .is_some_and(|t| t.reason.as_deref() == Some("OOMKilled"))
                })
        });
        let mut evidence = Vec::new();
        for p in case.backends.iter().take(3) {
            let (status, msg) = pod::condition(p, "Ready").unwrap_or(("Unknown", None));
            evidence.push(Evidence::field(
                &pod::pod_ref(p),
                "status.conditions[Ready]",
                match msg {
                    Some(m) => format!("{status} ({m})"),
                    None => status.to_owned(),
                },
            ));
        }
        let mut probe_detail = None;
        for p in case.backends.iter().take(2) {
            for (reason, msg, count, _) in
                pod_events(snap, p, regex!(r"(?i)readiness probe failed"))
            {
                probe_detail.get_or_insert_with(|| msg.to_owned());
                evidence
                    .push(event_evidence(p, reason, msg, count).note("readiness probe failing"));
            }
        }
        let n = case.backends.len();
        if upstream_broken {
            return Some(
                Assessment::new(
                    RootCause::NoReadyEndpoints,
                    0.35,
                    format!(
                        "None of the {n} pods behind `{}` is Ready because the pods themselves are failing; see the pod-level finding for the root cause.",
                        case.name()
                    ),
                )
                .evidence(evidence)
                .severity(Severity::Medium),
            );
        }
        let mut conf: f64 = 0.8;
        if !case.client_errors.is_empty() {
            conf += 0.1;
        }
        let summary = format!(
            "All {n} pod(s) selected by `{}` are running but NotReady{}, so the Endpoints object has no \
             ready addresses and kube-proxy has nothing to route to.",
            case.name(),
            probe_detail
                .map(|d| format!(" — their readiness probe fails (`{d}`)"))
                .unwrap_or_default()
        );
        Some(
            Assessment::new(RootCause::NoReadyEndpoints, conf, summary)
                .evidence(evidence)
                .remediation([
                    "Find why the readiness check fails: `kubectl describe pod` (probe path/port/timeout) and the app's health endpoint",
                    "If readiness depends on a downstream (DB, cache), fix that dependency or make readiness reflect only this pod's ability to serve",
                    "Check that the probe port/path still match the app after the last change",
                ])
                .docs([DOC_SVC]),
        )
    }
}

// ---------------------------------------------------------------------------

struct NetworkPolicyDeny;

impl Hypothesis<ServiceCase> for NetworkPolicyDeny {
    fn root_cause(&self) -> RootCause {
        RootCause::NetworkPolicyDeny
    }

    fn looks_for(&self) -> &'static str {
        "Endpoints are ready and ports line up, clients log timeouts (dropped, not refused), \
         and evaluating NetworkPolicies (ingress on the backends, egress on the client) shows \
         the calling pod is not admitted."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &ServiceCase) -> Option<Assessment> {
        let server = case.ready_backends().next()?;
        let mut clients: Vec<&Pod> = case
            .client_errors
            .iter()
            .filter_map(|l| {
                let o = l.origin();
                snap.pod(o.namespace?, o.pod?)
            })
            .collect();
        clients.sort_by_key(|p| pod::pod_ref(p));
        clients.dedup_by_key(|p| pod::pod_ref(p));
        if clients.is_empty() {
            return None;
        }
        let port = resolve_port(case.ports().first()?, Some(server));
        let mut evidence = Vec::new();
        let mut denied_any = false;
        let mut all_denied = true;
        let mut blamed = BTreeSet::new();
        for client in &clients {
            let ingress = netpol::verdict(snap, client, server, &port, Direction::Ingress);
            let egress = netpol::verdict(snap, client, server, &port, Direction::Egress);
            let client_desc = format!(
                "ns={} labels={}",
                pod::ns(client),
                selector::render_map(labels(&client.metadata))
            );
            let mut denied_here = false;
            for (dir, v) in [("ingress", &ingress), ("egress", &egress)] {
                if let Verdict::Denied { policies } = v {
                    denied_here = true;
                    for name in policies {
                        let ns = if dir == "ingress" {
                            pod::ns(server)
                        } else {
                            pod::ns(client)
                        };
                        blamed.insert((dir, ns.to_owned(), name.clone()));
                    }
                }
            }
            if denied_here {
                denied_any = true;
                evidence.push(
                    Evidence::field(&pod::pod_ref(client), "metadata", client_desc)
                        .note("caller is not admitted by any NetworkPolicy"),
                );
            } else {
                all_denied = false;
            }
        }
        if !denied_any {
            return None;
        }
        let mut admitted_desc = Vec::new();
        for (dir, ns, name) in &blamed {
            let Some(p) =
                snap.k8s.network_policies.iter().find(|p| {
                    crate::snapshot::ns_name(&p.metadata) == (ns.as_str(), name.as_str())
                })
            else {
                continue;
            };
            let r = ResourceRef::namespaced("NetworkPolicy", ns, name.clone());
            let sel = p
                .spec
                .as_ref()
                .and_then(|s| s.pod_selector.clone())
                .unwrap_or_default();
            if *dir == "ingress" {
                let peers = netpol::describe_ingress_peers(p);
                admitted_desc.push(format!("`{name}` admits {peers}"));
                evidence.push(Evidence::field(
                    &r,
                    "spec.podSelector / spec.ingress[*].from",
                    format!("selects [{}]; admits {peers}", selector::render(&sel)),
                ));
            } else {
                evidence.push(Evidence::field(
                    &r,
                    "spec.podSelector / spec.egress",
                    format!("isolates egress of [{}]", selector::render(&sel)),
                ));
            }
        }
        let mut conf: f64 = 0.8;
        let timeouts = case.clients_see(regex!(r"(?i)(timed? ?out|deadline exceeded|i/o timeout)"));
        if timeouts {
            conf += 0.05;
        }
        if all_denied {
            conf += 0.05;
        }
        let client = clients[0];
        let summary = format!(
            "Endpoints for `{}` are ready and the port is correct, but NetworkPolicy blocks the caller `{}` \
             (namespace `{}`, labels `{}`){}. {} Packets are dropped, which is why clients see timeouts rather than refusals.",
            case.name(),
            name_of(&client.metadata),
            pod::ns(client),
            selector::render_map(labels(&client.metadata)),
            if admitted_desc.is_empty() {
                String::new()
            } else {
                format!(": {}", admitted_desc.join("; "))
            },
            if blamed.iter().any(|(d, _, _)| *d == "egress") {
                "The caller's own namespace also restricts egress."
            } else {
                "The backends are isolated for ingress and no rule matches the caller."
            }
        );
        Some(
            Assessment::new(RootCause::NetworkPolicyDeny, conf, summary)
                .evidence(evidence)
                .remediation([
                    "Add an ingress rule admitting the caller (namespaceSelector on `kubernetes.io/metadata.name` + podSelector) on the target port",
                    "If the caller's namespace has default-deny egress, add a matching egress rule (and allow DNS on 53/UDP+TCP)",
                    "Test with a throwaway pod carrying the caller's labels: `kubectl run -n <ns> -l <labels> --rm -it curl --image=curlimages/curl -- curl <svc>`",
                ])
                .docs([DOC_NETPOL]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use serde_json::json;

    fn base(
        svc_selector: serde_json::Value,
        target_port: serde_json::Value,
        ready: bool,
    ) -> Vec<serde_json::Value> {
        vec![
            json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "api", "namespace": "a"},
                "spec": {"selector": svc_selector, "ports": [{"port": 80, "targetPort": target_port}]}}),
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "api-1", "namespace": "a", "labels": {"app": "api"}},
                "spec": {"containers": [{"name": "app", "ports": [{"name": "http", "containerPort": 3000}]}]},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]}}),
        ]
    }

    #[test]
    fn selector_typo() {
        let snap = ClusterSnapshot::from_k8s_json(
            json!({"items": base(json!({"app": "apii"}), json!(3000), true)}),
        );
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(f.root_cause, RootCause::ServiceSelectorMismatch);
        assert!(f.summary.contains("`apii`"), "{}", f.summary);
    }

    #[test]
    fn wrong_target_port_and_named_port() {
        let snap = ClusterSnapshot::from_k8s_json(
            json!({"items": base(json!({"app": "api"}), json!(8080), true)}),
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::ServiceTargetPortMismatch
        );
        let snap = ClusterSnapshot::from_k8s_json(
            json!({"items": base(json!({"app": "api"}), json!("web"), true)}),
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::ServiceTargetPortMismatch
        );
        let ok = ClusterSnapshot::from_k8s_json(
            json!({"items": base(json!({"app": "api"}), json!("http"), true)}),
        );
        assert!(
            rule().evaluate(&ok).is_empty(),
            "healthy service must not be reported"
        );
    }

    #[test]
    fn not_ready_backends() {
        let snap = ClusterSnapshot::from_k8s_json(
            json!({"items": base(json!({"app": "api"}), json!(3000), false)}),
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::NoReadyEndpoints
        );
    }

    #[test]
    fn similarity() {
        assert!(similar("payment-api", "payments-api"));
        assert!(!similar("redis", "postgres"));
    }
}
