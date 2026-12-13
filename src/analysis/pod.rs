//! Pod and workload helpers shared by rules.

use k8s_openapi::api::core::v1::{Container, ContainerStatus, Pod, PodSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use crate::engine::ResourceRef;
use crate::snapshot::{ClusterSnapshot, annotations, name_of};

use super::quantity;

pub fn spec(pod: &Pod) -> Option<&PodSpec> {
    pod.spec.as_ref()
}

pub fn ns(pod: &Pod) -> &str {
    pod.metadata.namespace.as_deref().unwrap_or("default")
}

pub fn pod_ref(pod: &Pod) -> ResourceRef {
    ResourceRef::namespaced("Pod", ns(pod), name_of(&pod.metadata))
}

pub fn container<'a>(pod: &'a Pod, name: &str) -> Option<&'a Container> {
    let spec = spec(pod)?;
    spec.containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .find(|c| c.name == name)
}

/// All statuses (regular + init) for a pod.
pub fn statuses(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    pod.status.iter().flat_map(|s| {
        s.container_statuses
            .iter()
            .flatten()
            .chain(s.init_container_statuses.iter().flatten())
    })
}

pub fn status<'a>(pod: &'a Pod, name: &str) -> Option<&'a ContainerStatus> {
    statuses(pod).find(|s| s.name == name)
}

/// JSONPath-ish locator for evidence: `status.containerStatuses[app]`.
pub fn status_path(pod: &Pod, name: &str) -> String {
    let is_init = pod
        .status
        .as_ref()
        .and_then(|s| s.init_container_statuses.as_ref())
        .is_some_and(|v| v.iter().any(|c| c.name == name));
    if is_init {
        format!("status.initContainerStatuses[{name}]")
    } else {
        format!("status.containerStatuses[{name}]")
    }
}

pub fn phase(pod: &Pod) -> &str {
    pod.status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .unwrap_or("Unknown")
}

/// Pod condition `Ready=True`.
pub fn is_ready(pod: &Pod) -> bool {
    condition(pod, "Ready").is_some_and(|(status, _)| status == "True")
}

/// `(status, message)` of a pod condition.
pub fn condition<'a>(pod: &'a Pod, kind: &str) -> Option<(&'a str, Option<&'a str>)> {
    pod.status
        .as_ref()?
        .conditions
        .as_ref()?
        .iter()
        .find(|c| c.type_ == kind)
        .map(|c| (c.status.as_str(), c.message.as_deref()))
}

/// The "main" application container: `kubectl.kubernetes.io/default-container`
/// or the first regular container.
pub fn main_container(pod: &Pod) -> Option<&str> {
    annotations(&pod.metadata)
        .get("kubectl.kubernetes.io/default-container")
        .map(String::as_str)
        .or_else(|| spec(pod)?.containers.first().map(|c| c.name.as_str()))
}

const SIDECAR_HINTS: &[&str] = &[
    "fluent",
    "vector",
    "filebeat",
    "promtail",
    "logrotate",
    "log-",
    "-log",
    "logger",
    "envoy",
    "istio-proxy",
    "linkerd-proxy",
    "otel",
    "opentelemetry",
    "datadog",
    "dd-agent",
    "jaeger",
    "cloudsql-proxy",
    "vault-agent",
    "sidecar",
    "proxy",
    "exporter",
    "aws-for-fluent-bit",
];

/// Heuristic: does this container look like a sidecar (by name or image)?
pub fn looks_like_sidecar(c: &Container) -> bool {
    let name = c.name.to_ascii_lowercase();
    let image = c.image.as_deref().unwrap_or_default().to_ascii_lowercase();
    SIDECAR_HINTS
        .iter()
        .any(|h| name.contains(h) || image.contains(h))
        || c.restart_policy.as_deref() == Some("Always") // native sidecar
}

pub fn memory_limit(c: &Container) -> Option<f64> {
    c.resources
        .as_ref()?
        .limits
        .as_ref()?
        .get("memory")
        .and_then(quantity::bytes)
}

pub fn memory_request(c: &Container) -> Option<f64> {
    c.resources
        .as_ref()?
        .requests
        .as_ref()?
        .get("memory")
        .and_then(quantity::bytes)
}

/// Name (without registry/tag) of an image reference.
pub fn image_tag(image: &str) -> Option<&str> {
    if image.contains('@') {
        return None;
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    last.split_once(':').map(|(_, tag)| tag)
}

/// Read-only view over anything that owns a pod template (or a bare pod).
#[derive(Debug, Clone)]
pub struct Workload<'a> {
    pub resource: ResourceRef,
    pub meta: &'a ObjectMeta,
    /// Desired replicas (Deployments/StatefulSets); `None` for DaemonSets/Pods.
    pub replicas: Option<i32>,
    pub template_labels: Option<&'a std::collections::BTreeMap<String, String>>,
    pub spec: &'a PodSpec,
}

/// Deployments, StatefulSets, DaemonSets and unowned Pods.
pub fn workloads(snap: &ClusterSnapshot) -> Vec<Workload<'_>> {
    let mut out = Vec::new();
    let ns = |m: &ObjectMeta| m.namespace.clone().unwrap_or_else(|| "default".into());
    for d in &snap.k8s.deployments {
        if let Some(spec) = d.spec.as_ref().and_then(|s| s.template.spec.as_ref()) {
            let s = d.spec.as_ref().expect("checked above");
            out.push(Workload {
                resource: ResourceRef::namespaced(
                    "Deployment",
                    &ns(&d.metadata),
                    name_of(&d.metadata),
                ),
                meta: &d.metadata,
                replicas: Some(s.replicas.unwrap_or(1)),
                template_labels: s.template.metadata.as_ref().and_then(|m| m.labels.as_ref()),
                spec,
            });
        }
    }
    for st in &snap.k8s.stateful_sets {
        if let Some(s) = st.spec.as_ref()
            && let Some(spec) = s.template.spec.as_ref()
        {
            out.push(Workload {
                resource: ResourceRef::namespaced(
                    "StatefulSet",
                    &ns(&st.metadata),
                    name_of(&st.metadata),
                ),
                meta: &st.metadata,
                replicas: Some(s.replicas.unwrap_or(1)),
                template_labels: s.template.metadata.as_ref().and_then(|m| m.labels.as_ref()),
                spec,
            });
        }
    }
    for ds in &snap.k8s.daemon_sets {
        if let Some(s) = ds.spec.as_ref()
            && let Some(spec) = s.template.spec.as_ref()
        {
            out.push(Workload {
                resource: ResourceRef::namespaced(
                    "DaemonSet",
                    &ns(&ds.metadata),
                    name_of(&ds.metadata),
                ),
                meta: &ds.metadata,
                replicas: None,
                template_labels: s.template.metadata.as_ref().and_then(|m| m.labels.as_ref()),
                spec,
            });
        }
    }
    for p in &snap.k8s.pods {
        let owned = p
            .metadata
            .owner_references
            .as_ref()
            .is_some_and(|o| !o.is_empty());
        if !owned && let Some(spec) = p.spec.as_ref() {
            out.push(Workload {
                resource: pod_ref(p),
                meta: &p.metadata,
                replicas: None,
                template_labels: p.metadata.labels.as_ref(),
                spec,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_tags() {
        assert_eq!(image_tag("nginx"), None);
        assert_eq!(image_tag("nginx:latest"), Some("latest"));
        assert_eq!(image_tag("localhost:5000/app:1.2"), Some("1.2"));
        assert_eq!(image_tag("localhost:5000/app"), None);
        assert_eq!(image_tag("app@sha256:abc"), None);
    }

    #[test]
    fn sidecar_heuristic() {
        let c = Container {
            name: "log-shipper".into(),
            image: Some("fluent/fluent-bit:3.1".into()),
            ..Default::default()
        };
        assert!(looks_like_sidecar(&c));
        let app = Container {
            name: "app".into(),
            image: Some("checkout:1".into()),
            ..Default::default()
        };
        assert!(!looks_like_sidecar(&app));
    }
}
