//! Building a snapshot from live sources, behind traits.
//!
//! [`ClusterApi`] and [`MetricsApi`] are the only seams that touch the network.
//! The real implementations live in [`crate::live`] (feature `live`); the
//! collection *policy* here (what to list, which pod logs to fetch, how to
//! sanitize Secrets) is plain code that is unit-tested with in-memory mocks.

use std::future::Future;

use jiff::Timestamp;
use serde_json::Value;

use super::metrics::{
    CFS_PERIODS, CFS_THROTTLED_PERIODS, CONTAINER_CPU, CONTAINER_MEMORY, COREDNS_REQUESTS,
    COREDNS_RESPONSES, GO_MAXPROCS, REQUEST_RATE, parse_prometheus_response,
};
use super::{AwsData, ClusterSnapshot, LogRecord, Series, SnapshotMeta};

/// Resource kinds the collector lists (read-only `list` calls).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    Namespace,
    Node,
    Pod,
    Deployment,
    ReplicaSet,
    StatefulSet,
    DaemonSet,
    Service,
    Endpoints,
    Event,
    ConfigMap,
    /// Listed as metadata only: secret values never enter a snapshot.
    Secret,
    ServiceAccount,
    PersistentVolumeClaim,
    PersistentVolume,
    StorageClass,
    HorizontalPodAutoscaler,
    PodDisruptionBudget,
    NetworkPolicy,
}

impl ResourceKind {
    pub const ALL: &'static [ResourceKind] = &[
        Self::Namespace,
        Self::Node,
        Self::Pod,
        Self::Deployment,
        Self::ReplicaSet,
        Self::StatefulSet,
        Self::DaemonSet,
        Self::Service,
        Self::Endpoints,
        Self::Event,
        Self::ConfigMap,
        Self::Secret,
        Self::ServiceAccount,
        Self::PersistentVolumeClaim,
        Self::PersistentVolume,
        Self::StorageClass,
        Self::HorizontalPodAutoscaler,
        Self::PodDisruptionBudget,
        Self::NetworkPolicy,
    ];

    pub const fn kind(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::Node => "Node",
            Self::Pod => "Pod",
            Self::Deployment => "Deployment",
            Self::ReplicaSet => "ReplicaSet",
            Self::StatefulSet => "StatefulSet",
            Self::DaemonSet => "DaemonSet",
            Self::Service => "Service",
            Self::Endpoints => "Endpoints",
            Self::Event => "Event",
            Self::ConfigMap => "ConfigMap",
            Self::Secret => "Secret",
            Self::ServiceAccount => "ServiceAccount",
            Self::PersistentVolumeClaim => "PersistentVolumeClaim",
            Self::PersistentVolume => "PersistentVolume",
            Self::StorageClass => "StorageClass",
            Self::HorizontalPodAutoscaler => "HorizontalPodAutoscaler",
            Self::PodDisruptionBudget => "PodDisruptionBudget",
            Self::NetworkPolicy => "NetworkPolicy",
        }
    }

    pub const fn cluster_scoped(self) -> bool {
        matches!(
            self,
            Self::Namespace | Self::Node | Self::PersistentVolume | Self::StorageClass
        )
    }
}

/// A request for one container's logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRequest {
    pub namespace: String,
    pub pod: String,
    pub container: String,
    /// Logs of the previous (crashed) instance.
    pub previous: bool,
    pub tail_lines: i64,
}

/// Read-only access to the Kubernetes API.
pub trait ClusterApi {
    /// Lists objects of `kind`. Objects must carry `apiVersion` and `kind`.
    fn list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> impl Future<Output = anyhow::Result<Vec<Value>>>;

    /// Fetches container logs; lines should be prefixed with RFC 3339 timestamps.
    fn logs(&self, req: &LogRequest) -> impl Future<Output = anyhow::Result<String>>;

    /// `major.minor` server version, if available.
    fn server_version(&self) -> impl Future<Output = anyhow::Result<Option<String>>> {
        async { Ok(None) }
    }
}

/// Read-only access to a Prometheus-compatible HTTP API.
pub trait MetricsApi {
    /// Runs `query_range` and returns the raw JSON response body.
    fn query_range(
        &self,
        query: &str,
        start: Timestamp,
        end: Timestamp,
        step_secs: u64,
    ) -> anyhow::Result<Value>;
}

/// A PromQL query whose results are stored under a canonical series name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricQuery {
    pub alias: String,
    pub promql: String,
}

impl MetricQuery {
    pub fn new(alias: &str, promql: impl Into<String>) -> Self {
        Self {
            alias: alias.to_owned(),
            promql: promql.into(),
        }
    }

    /// Default queries: container memory/CPU, request rate, CFS throttling,
    /// CoreDNS and runtime signals.
    ///
    /// Request rate is *discovered*, not assumed: services name their request
    /// counter differently (`http_requests_total` with or without a `service`
    /// label, Micrometer's `http_server_requests_seconds_count`, OpenTelemetry's
    /// `http_server_request_duration_seconds_count`). Every candidate is
    /// queried and rules pick the best match per workload; `rps_query`
    /// (`--rps-query`) is tried first. A cluster with none of them simply has
    /// no request-rate series, and the rules lower their confidence instead of
    /// giving up.
    pub fn defaults(namespace: Option<&str>, rps_query: Option<&str>) -> Vec<Self> {
        let ns = namespace
            .map(|n| format!(",namespace=\"{n}\""))
            .unwrap_or_default();
        let mut queries = vec![
            Self::new(
                CONTAINER_MEMORY,
                format!(
                    "container_memory_working_set_bytes{{container!=\"\",container!=\"POD\"{ns}}}"
                ),
            ),
            Self::new(
                CONTAINER_CPU,
                format!(
                    "sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{{container!=\"\",container!=\"POD\"{ns}}}[5m]))"
                ),
            ),
        ];
        queries.extend(Self::request_rate_candidates(&ns, rps_query));
        queries.extend([
            Self::new(
                CFS_THROTTLED_PERIODS,
                format!("sum by (namespace, pod, container) (container_cpu_cfs_throttled_periods_total{{container!=\"\",container!=\"POD\"{ns}}})"),
            ),
            Self::new(
                CFS_PERIODS,
                format!("sum by (namespace, pod, container) (container_cpu_cfs_periods_total{{container!=\"\",container!=\"POD\"{ns}}})"),
            ),
            Self::new(
                GO_MAXPROCS,
                format!("max by (namespace, pod) (go_sched_gomaxprocs_threads{{pod!=\"\"{ns}}})"),
            ),
            // Cluster DNS is shared by every namespace: never namespace-filtered.
            Self::new(
                COREDNS_RESPONSES,
                "sum by (pod, rcode) (coredns_dns_responses_total)",
            ),
            Self::new(
                COREDNS_REQUESTS,
                "sum by (pod) (coredns_dns_requests_total)",
            ),
            Self::new(
                "coredns_forward_max_concurrent_rejects_total",
                "sum by (pod) (coredns_forward_max_concurrent_rejects_total)",
            ),
            Self::new(
                "node_ethtool_linklocal_allowance_exceeded",
                "sum by (instance, node) (node_ethtool_linklocal_allowance_exceeded)",
            ),
        ]);
        queries
    }

    /// Request-rate queries, most specific first. All are stored under
    /// [`REQUEST_RATE`]; per-pod results keep their `pod` label.
    pub fn request_rate_candidates(ns: &str, rps_query: Option<&str>) -> Vec<Self> {
        let mut out = Vec::new();
        if let Some(q) = rps_query {
            out.push(Self::new(REQUEST_RATE, q));
        }
        out.push(Self::new(
            REQUEST_RATE,
            format!(
                "sum by (namespace, service) (rate(http_requests_total{{service!=\"\"{ns}}}[5m]))"
            ),
        ));
        for counter in [
            "http_requests_total",
            "http_server_requests_seconds_count",
            "http_server_request_duration_seconds_count",
        ] {
            out.push(Self::new(
                REQUEST_RATE,
                format!("sum by (namespace, pod) (rate({counter}{{pod!=\"\"{ns}}}[5m]))"),
            ));
        }
        out
    }
}

/// Collection policy.
#[derive(Debug, Clone)]
pub struct CollectOptions {
    pub namespace: Option<String>,
    /// Human label for provenance, e.g. the kube context name.
    pub source: String,
    pub log_tail_lines: i64,
    /// Upper bound on pods whose logs are fetched (unhealthy pods first).
    pub max_log_pods: usize,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            namespace: None,
            source: "live".into(),
            log_tail_lines: 200,
            max_log_pods: 100,
        }
    }
}

/// Lists everything, fetches logs for the most relevant pods and returns a
/// sanitized snapshot. Individual list failures (e.g. RBAC) become warnings.
pub async fn collect<C: ClusterApi>(
    api: &C,
    opts: &CollectOptions,
) -> anyhow::Result<ClusterSnapshot> {
    let mut objects = Vec::new();
    let mut warnings = Vec::new();
    let mut collected_kinds = Vec::new();
    let ns = opts.namespace.as_deref();

    for &kind in ResourceKind::ALL {
        let scope = if kind.cluster_scoped() { None } else { ns };
        match api.list(kind, scope).await {
            Ok(items) => {
                collected_kinds.push(kind.kind().to_owned());
                objects.extend(items.into_iter().map(sanitize));
            }
            Err(e) => warnings.push(format!("list {}: {e:#}", kind.kind())),
        }
    }

    let mut logs = Vec::new();
    for req in log_requests(&objects, opts) {
        match api.logs(&req).await {
            Ok(text) => logs.extend(parse_log_text(&req, &text)),
            // A missing previous instance is normal; only report other failures.
            Err(_) if req.previous => {}
            Err(e) => warnings.push(format!(
                "logs {}/{}/{}: {e:#}",
                req.namespace, req.pod, req.container
            )),
        }
    }

    let server_version = api.server_version().await.unwrap_or_else(|e| {
        warnings.push(format!("server version: {e:#}"));
        None
    });

    let meta = SnapshotMeta {
        source: opts.source.clone(),
        captured_at: None,
        cluster: None,
        server_version,
        collected_kinds,
    };
    let mut snap = ClusterSnapshot::from_parts(meta, objects, Vec::new(), logs, AwsData::default());
    snap.warnings.extend(warnings);
    Ok(snap)
}

/// Runs each metric query over `[end - window, end]`. Failures become warnings.
pub fn collect_metrics<M: MetricsApi>(
    api: &M,
    queries: &[MetricQuery],
    end: Timestamp,
    window_secs: u64,
    step_secs: u64,
) -> (Vec<Series>, Vec<String>) {
    let start = end
        .checked_sub(jiff::SignedDuration::from_secs(window_secs as i64))
        .unwrap_or(end);
    let mut series = Vec::new();
    let mut warnings = Vec::new();
    let mut rps_found = false;
    let mut rps_tried = 0;
    for q in queries {
        let parsed = api
            .query_range(&q.promql, start, end, step_secs)
            .and_then(|body| Ok(parse_prometheus_response(&body, &q.alias)?));
        let is_rps = q.alias == REQUEST_RATE;
        rps_tried += usize::from(is_rps);
        match parsed {
            Ok(s) => {
                rps_found |= is_rps && !s.is_empty();
                series.extend(s);
            }
            // Optional signals (CoreDNS, ethtool, Go runtime) are often absent;
            // only the core queries are worth a warning.
            Err(e) if q.alias == CONTAINER_MEMORY || q.alias == CONTAINER_CPU => {
                warnings.push(format!("prometheus query `{}`: {e:#}", q.alias));
            }
            Err(_) => {}
        }
    }
    if rps_tried > 0 && !rps_found {
        warnings.push(format!(
            "no request-rate metric found ({rps_tried} candidate queries tried); traffic-based hypotheses run with lower confidence. Pass --rps-query to name your request counter."
        ));
    }
    (series, warnings)
}

/// Drops secret payloads and bulky managedFields bodies.
fn sanitize(mut obj: Value) -> Value {
    if obj.get("kind").and_then(Value::as_str) == Some("Secret")
        && let Some(map) = obj.as_object_mut()
    {
        map.remove("data");
        map.remove("stringData");
    }
    if let Some(fields) = obj
        .pointer_mut("/metadata/managedFields")
        .and_then(Value::as_array_mut)
    {
        for f in fields {
            if let Some(m) = f.as_object_mut() {
                m.remove("fieldsV1");
            }
        }
    }
    obj
}

/// Decides which container logs to fetch: unhealthy pods first.
fn log_requests(objects: &[Value], opts: &CollectOptions) -> Vec<LogRequest> {
    let mut pods: Vec<(bool, &Value)> = objects
        .iter()
        .filter(|o| o.get("kind").and_then(Value::as_str) == Some("Pod"))
        .map(|p| (pod_is_unhealthy(p), p))
        .collect();
    pods.sort_by_key(|(unhealthy, _)| !unhealthy);

    let mut reqs = Vec::new();
    for (_, pod) in pods.into_iter().take(opts.max_log_pods) {
        let (Some(ns), Some(name)) = (
            pod.pointer("/metadata/namespace").and_then(Value::as_str),
            pod.pointer("/metadata/name").and_then(Value::as_str),
        ) else {
            continue;
        };
        let statuses = pod
            .pointer("/status/containerStatuses")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for c in pod
            .pointer("/spec/containers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(container) = c.get("name").and_then(Value::as_str) else {
                continue;
            };
            let restarted = statuses.iter().any(|s| {
                s.get("name").and_then(Value::as_str) == Some(container)
                    && s.get("restartCount").and_then(Value::as_i64).unwrap_or(0) > 0
            });
            let mk = |previous| LogRequest {
                namespace: ns.to_owned(),
                pod: name.to_owned(),
                container: container.to_owned(),
                previous,
                tail_lines: opts.log_tail_lines,
            };
            reqs.push(mk(false));
            if restarted {
                reqs.push(mk(true));
            }
        }
    }
    reqs
}

fn pod_is_unhealthy(pod: &Value) -> bool {
    if pod.pointer("/status/phase").and_then(Value::as_str) != Some("Running") {
        return true;
    }
    pod.pointer("/status/containerStatuses")
        .and_then(Value::as_array)
        .is_some_and(|cs| {
            cs.iter().any(|c| {
                c.get("ready") == Some(&Value::Bool(false))
                    || c.get("restartCount").and_then(Value::as_i64).unwrap_or(0) > 0
            })
        })
}

/// Parses `kubectl logs --timestamps` style text into records.
pub fn parse_log_text(req: &LogRequest, text: &str) -> Vec<LogRecord> {
    let source = format!("{}/{}/{}", req.namespace, req.pod, req.container);
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let (ts, msg) = match line.split_once(' ') {
                Some((head, rest)) => match head.parse::<Timestamp>() {
                    Ok(ts) => (Some(ts), rest),
                    Err(_) => (None, line),
                },
                None => (None, line),
            };
            let mut rec = LogRecord::new(source.clone(), msg);
            rec.ts = ts;
            rec.level = guess_level(msg);
            if req.previous {
                rec.extra.insert("previous".into(), Value::Bool(true));
            }
            rec
        })
        .collect()
}

fn guess_level(msg: &str) -> Option<String> {
    if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(msg)
        && let Some(level) = m
            .get("level")
            .or_else(|| m.get("severity"))
            .and_then(Value::as_str)
    {
        return Some(level.to_ascii_lowercase());
    }
    let lower = msg.to_ascii_lowercase();
    ["fatal", "panic", "error", "warn", "info", "debug"]
        .into_iter()
        .find(|lvl| lower.contains(lvl))
        .map(|lvl| if lvl == "panic" { "fatal" } else { lvl }.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockCluster {
        log_calls: RefCell<Vec<LogRequest>>,
    }

    impl ClusterApi for MockCluster {
        async fn list(&self, kind: ResourceKind, _ns: Option<&str>) -> anyhow::Result<Vec<Value>> {
            Ok(match kind {
                ResourceKind::Pod => vec![
                    json!({"apiVersion": "v1", "kind": "Pod",
                        "metadata": {"name": "crashy", "namespace": "a"},
                        "spec": {"containers": [{"name": "app"}]},
                        "status": {"phase": "Running", "containerStatuses": [{"name": "app", "ready": false, "restartCount": 3}]}}),
                    json!({"apiVersion": "v1", "kind": "Pod",
                        "metadata": {"name": "fine", "namespace": "a"},
                        "spec": {"containers": [{"name": "app"}]},
                        "status": {"phase": "Running", "containerStatuses": [{"name": "app", "ready": true, "restartCount": 0}]}}),
                ],
                ResourceKind::Secret => vec![json!({"apiVersion": "v1", "kind": "Secret",
                    "metadata": {"name": "db", "namespace": "a"}, "data": {"password": "aHVudGVyMg=="}})],
                ResourceKind::NetworkPolicy => anyhow::bail!("forbidden"),
                _ => vec![],
            })
        }

        async fn logs(&self, req: &LogRequest) -> anyhow::Result<String> {
            self.log_calls.borrow_mut().push(req.clone());
            Ok("2026-12-01T10:00:00Z ERROR boom\nno timestamp here\n".into())
        }

        async fn server_version(&self) -> anyhow::Result<Option<String>> {
            Ok(Some("1.31".into()))
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        // Tiny executor: the mock futures never pend.
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn collects_sanitizes_and_prioritizes_unhealthy_logs() {
        let api = MockCluster::default();
        let opts = CollectOptions {
            max_log_pods: 1,
            ..Default::default()
        };
        let snap = block_on(collect(&api, &opts)).unwrap();

        assert_eq!(snap.k8s.pods.len(), 2);
        let secret = snap.objects.iter().find(|o| o["kind"] == "Secret").unwrap();
        assert!(secret.get("data").is_none(), "secret data must be stripped");
        assert!(snap.warnings.iter().any(|w| w.contains("NetworkPolicy")));
        assert!(
            !snap
                .meta
                .collected_kinds
                .contains(&"NetworkPolicy".to_string())
        );
        assert_eq!(snap.meta.server_version.as_deref(), Some("1.31"));

        let calls = api.log_calls.borrow();
        assert!(calls.iter().all(|c| c.pod == "crashy"), "{calls:?}");
        assert!(calls.iter().any(|c| c.previous));
        assert_eq!(snap.logs[0].level.as_deref(), Some("error"));
        assert!(snap.logs[0].ts.is_some());
        assert!(snap.logs[1].ts.is_none());
    }

    struct MockProm;
    impl MetricsApi for MockProm {
        fn query_range(
            &self,
            q: &str,
            _: Timestamp,
            _: Timestamp,
            _: u64,
        ) -> anyhow::Result<Value> {
            if q.contains("http_requests_total") {
                anyhow::bail!("connection refused");
            }
            Ok(
                json!({"status": "success", "data": {"resultType": "matrix", "result": [
                    {"metric": {"namespace": "a", "pod": "p", "container": "app"}, "values": [[1, "2"]]}
                ]}}),
            )
        }
    }

    #[test]
    fn metric_failures_become_warnings() {
        let queries = MetricQuery::defaults(Some("a"), None);
        let (series, warnings) =
            collect_metrics(&MockProm, &queries, Timestamp::UNIX_EPOCH, 3600, 60);
        assert_eq!(series[0].name, CONTAINER_MEMORY);
        // http_requests_total candidates fail, the others return data: one
        // series is stored per successful query and no warning is needed.
        assert!(series.iter().any(|s| s.name == REQUEST_RATE));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(queries[0].promql.contains("namespace=\"a\""));
    }

    /// Memory/CPU answer; every request-rate candidate returns no series.
    struct NoRequestMetrics;
    impl MetricsApi for NoRequestMetrics {
        fn query_range(
            &self,
            q: &str,
            _: Timestamp,
            _: Timestamp,
            _: u64,
        ) -> anyhow::Result<Value> {
            let result = if q.contains("request") {
                json!([])
            } else {
                json!([{"metric": {"namespace": "a", "pod": "p", "container": "app"}, "values": [[1, "2"]]}])
            };
            Ok(json!({"status": "success", "data": {"resultType": "matrix", "result": result}}))
        }
    }

    #[test]
    fn one_warning_when_no_request_rate_candidate_has_data() {
        let queries = MetricQuery::defaults(
            Some("a"),
            Some("sum by (namespace, pod) (rate(my_requests[1m]))"),
        );
        assert!(
            queries.iter().any(|q| q.promql.contains("my_requests")),
            "user query is tried"
        );
        let (series, warnings) =
            collect_metrics(&NoRequestMetrics, &queries, Timestamp::UNIX_EPOCH, 3600, 60);
        assert!(!series.iter().any(|s| s.name == REQUEST_RATE));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("--rps-query"), "{warnings:?}");
    }
}
