//! [`ClusterSnapshot`]: an immutable, offline view of a cluster.
//!
//! Every rule runs against a snapshot, never against a live API. A snapshot is
//! built either from a fixture directory (the shared `scenarios/` format, see
//! [`fixture`]) or from a live cluster ([`collect`] + the `live` feature). This
//! single seam is what makes the whole engine testable without a cluster.
//!
//! Raw objects (`serde_json::Value`) are the source of truth so nothing is lost
//! (deprecated apiVersions, CRDs, unknown fields). Well-known kinds are also
//! parsed into `k8s-openapi` types for ergonomic, type-safe rule code.

pub mod aws;
pub mod collect;
pub mod fixture;
pub mod logs;
pub mod metrics;

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use k8s_openapi::Resource;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, ReplicaSet, StatefulSet};
use k8s_openapi::api::autoscaling::v2::HorizontalPodAutoscaler;
use k8s_openapi::api::core::v1::{
    ConfigMap, Endpoints, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod,
    Secret, Service, ServiceAccount,
};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::api::policy::v1::PodDisruptionBudget;
use k8s_openapi::api::storage::v1::StorageClass;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use aws::AwsData;
pub use logs::LogRecord;
pub use metrics::Series;

use crate::engine::ResourceRef;

macro_rules! typed_index {
    ($($field:ident : $ty:ty),* $(,)?) => {
        /// Well-known Kubernetes kinds parsed into `k8s-openapi` types.
        #[derive(Debug, Clone, Default)]
        pub struct Resources {
            $(pub $field: Vec<$ty>,)*
        }

        impl Resources {
            /// Kinds that are parsed into typed collections.
            pub const KINDS: &'static [&'static str] = &[$(<$ty as Resource>::KIND),*];

            /// Parses `obj` into its typed collection. Returns `Ok(false)` for
            /// kinds/apiVersions that are not indexed (kept raw only).
            fn insert(&mut self, obj: &Value) -> Result<bool, serde_json::Error> {
                let kind = obj.get("kind").and_then(Value::as_str).unwrap_or_default();
                let api_version = obj.get("apiVersion").and_then(Value::as_str);
                $(
                    if kind == <$ty as Resource>::KIND
                        && api_version.is_none_or(|v| v == <$ty as Resource>::API_VERSION)
                    {
                        self.$field.push(<$ty>::deserialize(obj)?);
                        return Ok(true);
                    }
                )*
                Ok(false)
            }
        }
    };
}

typed_index! {
    pods: Pod,
    deployments: Deployment,
    replica_sets: ReplicaSet,
    stateful_sets: StatefulSet,
    daemon_sets: DaemonSet,
    services: Service,
    endpoints: Endpoints,
    nodes: Node,
    events: Event,
    config_maps: ConfigMap,
    secrets: Secret,
    service_accounts: ServiceAccount,
    pvcs: PersistentVolumeClaim,
    pvs: PersistentVolume,
    storage_classes: StorageClass,
    hpas: HorizontalPodAutoscaler,
    pdbs: PodDisruptionBudget,
    network_policies: NetworkPolicy,
    namespaces: Namespace,
}

/// Provenance of a snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SnapshotMeta {
    /// `fixture:<dir>` or `live:<context>`.
    #[serde(default)]
    pub source: String,
    /// When the data was captured. For fixtures without `snapshot.json` this is
    /// the latest timestamp found in the data, so time-based rules are stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// Kubernetes server version (`1.31`), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    /// Kinds the collector listed. A kind listed here with zero objects means
    /// "none exist", not "not collected"; rules use this to avoid false
    /// "missing Secret" reports on partial fixtures.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collected_kinds: Vec<String>,
}

/// An immutable view of cluster state, metrics, logs and AWS context.
#[derive(Debug, Clone, Default)]
pub struct ClusterSnapshot {
    pub meta: SnapshotMeta,
    /// Every Kubernetes object, as raw JSON (source of truth).
    pub objects: Vec<Value>,
    /// Typed view over well-known kinds.
    pub k8s: Resources,
    pub metrics: Vec<Series>,
    pub logs: Vec<LogRecord>,
    pub aws: AwsData,
    /// Non-fatal problems found while building the snapshot.
    pub warnings: Vec<String>,
}

impl ClusterSnapshot {
    /// Builds a snapshot from raw parts, indexing typed resources.
    pub fn from_parts(
        meta: SnapshotMeta,
        objects: Vec<Value>,
        metrics: Vec<Series>,
        logs: Vec<LogRecord>,
        aws: AwsData,
    ) -> Self {
        let mut k8s = Resources::default();
        let mut warnings = Vec::new();
        for obj in &objects {
            if let Err(e) = k8s.insert(obj) {
                warnings.push(format!(
                    "could not parse {} {}: {e}",
                    obj.get("kind").and_then(Value::as_str).unwrap_or("object"),
                    obj.pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or("<unnamed>"),
                ));
            }
        }
        let mut snap = Self {
            meta,
            objects,
            k8s,
            metrics,
            logs,
            aws,
            warnings,
        };
        if snap.meta.captured_at.is_none() {
            snap.meta.captured_at = snap.latest_timestamp();
        }
        if snap.meta.server_version.is_none() {
            snap.meta.server_version = snap.aws.eks_cluster_version();
        }
        snap
    }

    /// Convenience for tests: a snapshot from a `{"items": [...]}` document.
    pub fn from_k8s_json(doc: Value) -> Self {
        let items = match doc {
            Value::Object(mut m) => match m.remove("items") {
                Some(Value::Array(items)) => items,
                _ => Vec::new(),
            },
            Value::Array(items) => items,
            _ => Vec::new(),
        };
        Self::from_parts(
            SnapshotMeta::default(),
            items,
            Vec::new(),
            Vec::new(),
            AwsData::default(),
        )
    }

    /// Reference "now" for time-based reasoning. Rules must use this instead of
    /// the wall clock so results are reproducible.
    pub fn now(&self) -> Option<Timestamp> {
        self.meta.captured_at
    }

    fn latest_timestamp(&self) -> Option<Timestamp> {
        let events = self
            .k8s
            .events
            .iter()
            .filter_map(|e| e.last_timestamp.as_ref().map(|t| t.0));
        let logs = self.logs.iter().filter_map(|l| l.ts);
        let metrics = self
            .metrics
            .iter()
            .filter_map(|s| s.points.last())
            .filter_map(|(ts, _)| Timestamp::from_second(*ts as i64).ok());
        events.chain(logs).chain(metrics).max()
    }

    /// Whether objects of `kind` were collected (so absence is meaningful).
    pub fn has_kind(&self, kind: &str) -> bool {
        self.meta.collected_kinds.iter().any(|k| k == kind)
            || self
                .objects
                .iter()
                .any(|o| o.get("kind").and_then(Value::as_str) == Some(kind))
    }

    /// Namespaces that appear anywhere in the snapshot.
    pub fn namespaces(&self) -> BTreeSet<String> {
        self.objects
            .iter()
            .filter_map(|o| o.pointer("/metadata/namespace").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    // ---- lookups ---------------------------------------------------------

    pub fn pod(&self, namespace: &str, name: &str) -> Option<&Pod> {
        self.k8s
            .pods
            .iter()
            .find(|p| ns_name(&p.metadata) == (namespace, name))
    }

    pub fn pods_in<'a>(&'a self, namespace: &str) -> impl Iterator<Item = &'a Pod> + use<'a> {
        let namespace = namespace.to_owned();
        self.k8s
            .pods
            .iter()
            .filter(move |p| p.metadata.namespace.as_deref() == Some(namespace.as_str()))
    }

    pub fn node(&self, name: &str) -> Option<&Node> {
        self.k8s
            .nodes
            .iter()
            .find(|n| n.metadata.name.as_deref() == Some(name))
    }

    pub fn service_account(&self, namespace: &str, name: &str) -> Option<&ServiceAccount> {
        self.k8s
            .service_accounts
            .iter()
            .find(|s| ns_name(&s.metadata) == (namespace, name))
    }

    pub fn secret_exists(&self, namespace: &str, name: &str) -> bool {
        self.k8s
            .secrets
            .iter()
            .any(|s| ns_name(&s.metadata) == (namespace, name))
    }

    pub fn config_map_exists(&self, namespace: &str, name: &str) -> bool {
        self.k8s
            .config_maps
            .iter()
            .any(|s| ns_name(&s.metadata) == (namespace, name))
    }

    pub fn endpoints(&self, namespace: &str, name: &str) -> Option<&Endpoints> {
        self.k8s
            .endpoints
            .iter()
            .find(|e| ns_name(&e.metadata) == (namespace, name))
    }

    pub fn deployment(&self, namespace: &str, name: &str) -> Option<&Deployment> {
        self.k8s
            .deployments
            .iter()
            .find(|d| ns_name(&d.metadata) == (namespace, name))
    }

    /// Events about an object, oldest first.
    pub fn events_for(&self, kind: &str, namespace: &str, name: &str) -> Vec<&Event> {
        let mut events: Vec<&Event> = self
            .k8s
            .events
            .iter()
            .filter(|e| {
                let o = &e.involved_object;
                o.kind.as_deref() == Some(kind)
                    && o.name.as_deref() == Some(name)
                    && o.namespace
                        .as_deref()
                        .or(e.metadata.namespace.as_deref())
                        .is_none_or(|ns| ns == namespace)
            })
            .collect();
        events.sort_by_key(|e| event_time(e));
        events
    }

    /// Log records emitted by a pod (optionally a single container).
    pub fn logs_for<'a>(
        &'a self,
        namespace: &'a str,
        pod: &'a str,
        container: Option<&'a str>,
    ) -> impl Iterator<Item = &'a LogRecord> + 'a {
        self.logs.iter().filter(move |l| {
            let s = l.origin();
            s.namespace == Some(namespace)
                && s.pod == Some(pod)
                && container.is_none_or(|c| s.container == Some(c))
        })
    }

    /// The workload that ultimately owns a pod (Deployment, StatefulSet,
    /// DaemonSet, Job...), or the pod itself when it is unowned.
    pub fn owner_workload(&self, pod: &Pod) -> ResourceRef {
        let ns = pod.metadata.namespace.as_deref().unwrap_or("default");
        let pod_ref = ResourceRef::namespaced("Pod", ns, name_of(&pod.metadata));
        let Some(owner) = pod
            .metadata
            .owner_references
            .as_ref()
            .and_then(|o| o.iter().find(|o| o.controller.unwrap_or(true)))
        else {
            return pod_ref;
        };
        if owner.kind != "ReplicaSet" {
            return ResourceRef::namespaced(owner.kind.clone(), ns, owner.name.clone());
        }
        // ReplicaSet -> Deployment: prefer the RS's own ownerReference, fall
        // back to stripping the pod-template-hash suffix.
        let rs_owner = self
            .k8s
            .replica_sets
            .iter()
            .find(|rs| ns_name(&rs.metadata) == (ns, owner.name.as_str()))
            .and_then(|rs| rs.metadata.owner_references.as_ref())
            .and_then(|o| o.first())
            .map(|o| o.name.clone());
        let deploy_name = rs_owner.or_else(|| {
            owner
                .name
                .rsplit_once('-')
                .map(|(prefix, _)| prefix.to_owned())
                .filter(|d| self.deployment(ns, d).is_some())
        });
        match deploy_name {
            Some(d) => ResourceRef::namespaced("Deployment", ns, d),
            None => ResourceRef::namespaced("ReplicaSet", ns, owner.name.clone()),
        }
    }

    /// ReplicaSets owned by a Deployment, newest revision first.
    pub fn replica_sets_of(&self, namespace: &str, deployment: &str) -> Vec<&ReplicaSet> {
        let mut sets: Vec<&ReplicaSet> = self
            .k8s
            .replica_sets
            .iter()
            .filter(|rs| rs.metadata.namespace.as_deref() == Some(namespace))
            .filter(|rs| {
                rs.metadata
                    .owner_references
                    .as_ref()
                    .is_some_and(|o| o.iter().any(|o| o.name == deployment))
            })
            .collect();
        sets.sort_by_key(|rs| std::cmp::Reverse(revision(&rs.metadata)));
        sets
    }

    /// The HPA targeting a workload, if any.
    pub fn hpa_for(
        &self,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Option<&HorizontalPodAutoscaler> {
        self.k8s.hpas.iter().find(|h| {
            h.metadata.namespace.as_deref() == Some(namespace)
                && h.spec.as_ref().is_some_and(|s| {
                    s.scale_target_ref.kind == kind && s.scale_target_ref.name == name
                })
        })
    }
}

/// `(namespace, name)` of an object, with empty strings for missing parts.
pub fn ns_name(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> (&str, &str) {
    (
        meta.namespace.as_deref().unwrap_or_default(),
        meta.name.as_deref().unwrap_or_default(),
    )
}

pub fn name_of(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> &str {
    meta.name.as_deref().unwrap_or("<unnamed>")
}

/// `deployment.kubernetes.io/revision` as a number (0 when absent).
pub fn revision(meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta) -> u64 {
    annotations(meta)
        .get("deployment.kubernetes.io/revision")
        .and_then(|r| r.parse().ok())
        .unwrap_or(0)
}

pub fn annotations(
    meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta,
) -> &BTreeMap<String, String> {
    static EMPTY: BTreeMap<String, String> = BTreeMap::new();
    meta.annotations.as_ref().unwrap_or(&EMPTY)
}

pub fn labels(
    meta: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta,
) -> &BTreeMap<String, String> {
    static EMPTY: BTreeMap<String, String> = BTreeMap::new();
    meta.labels.as_ref().unwrap_or(&EMPTY)
}

/// Best timestamp for an event (lastTimestamp, eventTime, firstTimestamp).
pub fn event_time(e: &Event) -> Option<Timestamp> {
    e.last_timestamp
        .as_ref()
        .map(|t| t.0)
        .or_else(|| e.event_time.as_ref().map(|t| t.0))
        .or_else(|| e.first_timestamp.as_ref().map(|t| t.0))
        .or_else(|| e.metadata.creation_timestamp.as_ref().map(|t| t.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn indexes_known_kinds_and_keeps_unknown_raw() {
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "a"}},
            {"apiVersion": "policy/v1beta1", "kind": "PodDisruptionBudget", "metadata": {"name": "old", "namespace": "a"}},
            {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "w"}}
        ]}));
        assert_eq!(snap.objects.len(), 3);
        assert_eq!(snap.k8s.pods.len(), 1);
        assert!(snap.k8s.pdbs.is_empty(), "v1beta1 PDB must stay raw-only");
        assert!(snap.warnings.is_empty());
        assert!(snap.has_kind("Widget"));
    }

    #[test]
    fn resolves_owner_without_replicaset_object() {
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "api", "namespace": "a"}, "spec": {"selector": {}, "template": {}}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "api-7c9f-x", "namespace": "a",
              "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "api-7c9f", "uid": "1"}]}}
        ]}));
        let owner = snap.owner_workload(&snap.k8s.pods[0]);
        assert_eq!(owner.to_string(), "deployment/api");
    }

    #[test]
    fn malformed_known_kind_becomes_warning() {
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": 42}}
        ]}));
        assert_eq!(snap.k8s.pods.len(), 0);
        assert_eq!(snap.warnings.len(), 1);
    }
}
