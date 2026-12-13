//! Unit tests for `oom-killed`, including regressions from the live k3d lab.

use super::*;
use crate::engine::Rule;
use serde_json::json;

fn pod(containers: serde_json::Value, statuses: serde_json::Value) -> serde_json::Value {
    json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "api-abc-1", "namespace": "shop", "labels": {"app": "api"},
            "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "api-abc", "uid": "u"}]},
        "spec": {"containers": containers},
        "status": {"phase": "Running", "containerStatuses": statuses}})
}

#[test]
fn sidecar_oom_is_attributed_to_sidecar() {
    let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
        pod(json!([
            {"name": "app", "image": "api:1", "resources": {"limits": {"memory": "512Mi"}}},
            {"name": "fluent-bit", "image": "fluent/fluent-bit:3.1", "resources": {"limits": {"memory": "64Mi"}}}
        ]), json!([
            {"name": "app", "ready": true, "restartCount": 0, "image": "", "imageID": ""},
            {"name": "fluent-bit", "ready": false, "restartCount": 4, "image": "", "imageID": "",
             "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}
        ]))
    ]}));
    let findings = rule().evaluate(&snap);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].root_cause, RootCause::SidecarMemoryBloat);
    assert!(findings[0].confidence.value() >= 0.8);
}

#[test]
fn limit_lowered_by_rollout() {
    let rs = |name: &str, rev: &str, limit: &str, created: &str| {
        json!({"apiVersion": "apps/v1", "kind": "ReplicaSet",
            "metadata": {"name": name, "namespace": "shop", "creationTimestamp": created,
                "annotations": {"deployment.kubernetes.io/revision": rev},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "api", "uid": "d"}]},
            "spec": {"selector": {}, "template": {"spec": {"containers": [
                {"name": "app", "resources": {"limits": {"memory": limit}}}]}}}})
    };
    let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "api", "namespace": "shop"},
         "spec": {"selector": {}, "template": {}}},
        rs("api-old", "4", "512Mi", "2026-11-01T00:00:00Z"),
        rs("api-abc", "5", "128Mi", "2026-12-01T09:00:00Z"),
        pod(json!([{"name": "app", "resources": {"limits": {"memory": "128Mi"}}}]),
            json!([{"name": "app", "ready": false, "restartCount": 9, "image": "", "imageID": "",
                "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled", "finishedAt": "2026-12-01T09:20:00Z"}}}]))
    ]}));
    let f = &rule().evaluate(&snap)[0];
    assert_eq!(f.root_cause, RootCause::MemoryLimitTooLow);
    assert_eq!(f.resource.to_string(), "deployment/api");
    assert!(f.summary.contains("512Mi"), "{}", f.summary);
}

#[test]
fn no_metrics_falls_back_to_undetermined() {
    let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
        pod(json!([{"name": "app"}]), json!([{"name": "app", "ready": false, "restartCount": 2, "image": "", "imageID": "",
            "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}]))
    ]}));
    assert_eq!(
        rule().evaluate(&snap)[0].root_cause,
        RootCause::Undetermined
    );
}

// ---- helpers for shape-based tests ----------------------------------------

use crate::snapshot::{AwsData, LogRecord, Series, SnapshotMeta};

const MI: f64 = 1024.0 * 1024.0;
const T0: f64 = 1_796_980_000.0;

fn with(
    items: Vec<serde_json::Value>,
    series: Vec<Series>,
    logs: Vec<LogRecord>,
) -> ClusterSnapshot {
    ClusterSnapshot::from_parts(
        SnapshotMeta::default(),
        items,
        series,
        logs,
        AwsData::default(),
    )
}

/// One memory series per container instance, as cAdvisor exposes them live
/// (the cgroup `id` label changes on every restart).
fn instance_series(
    pod: &str,
    container: &str,
    instances: &[Vec<f64>],
    step: f64,
    gap: f64,
) -> Vec<Series> {
    let mut t = T0;
    instances
        .iter()
        .enumerate()
        .map(|(i, mib)| {
            let points = mib
                .iter()
                .enumerate()
                .map(|(j, v)| (t + j as f64 * step, v * MI))
                .collect::<Vec<_>>();
            t += mib.len() as f64 * step + gap;
            Series {
                name: CONTAINER_MEMORY.into(),
                labels: [
                    ("namespace", "shop"),
                    ("pod", pod),
                    ("container", container),
                    (
                        "id",
                        &format!("/kubepods/burstable/pod-x/cri-containerd-{i:064}"),
                    ),
                    ("image", "docker.io/library/faulty-app:0.1.0"),
                    ("instance", "172.18.0.3:10250"),
                    ("job", "kubelet"),
                    ("metrics_path", "/metrics/cadvisor"),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
                points,
            }
        })
        .collect()
}

fn ts(secs_after_t0: f64) -> String {
    jiff::Timestamp::from_second((T0 + secs_after_t0) as i64)
        .unwrap()
        .to_string()
}

fn oom_status(name: &str, restarts: i32, started: f64, finished: f64) -> serde_json::Value {
    json!({"name": name, "ready": false, "restartCount": restarts, "image": "", "imageID": "",
        "state": {"waiting": {"reason": "CrashLoopBackOff"}},
        "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled",
            "startedAt": ts(started), "finishedAt": ts(finished)}}})
}

fn service() -> serde_json::Value {
    json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "api", "namespace": "shop"},
        "spec": {"selector": {"app": "api"}, "ports": [{"port": 80}]}})
}

fn log(pod: &str, at: f64, msg: &str, previous: bool) -> LogRecord {
    let mut r = LogRecord::new(format!("shop/{pod}/app"), msg);
    r.ts = jiff::Timestamp::from_second((T0 + at) as i64).ok();
    if previous {
        r.extra
            .insert("previous".into(), serde_json::Value::Bool(true));
    }
    r
}

/// Live-lab regression: the leak hit a 256Mi limit ~210s after every start and
/// was rejected as "startup working set" because of a 300s lifetime floor.
/// No request-rate metric exists for the workload.
#[test]
fn fast_linear_leak_is_a_leak_without_rps() {
    let lifetimes: Vec<Vec<f64>> = (0..6)
        .map(|k| (0..7).map(|j| 50.0 + k as f64 + 29.5 * j as f64).collect())
        .collect();
    let snap = with(
        vec![
            pod(
                json!([{"name": "app", "image": "faulty-app:0.1.0", "resources": {"limits": {"memory": "256Mi"}}}]),
                json!([oom_status("app", 7, 0.0, 205.0)]),
            ),
            service(),
        ],
        instance_series("api-abc-1", "app", &lifetimes, 30.0, 40.0),
        vec![],
    );
    let f = &rule().evaluate(&snap)[0];
    assert_eq!(f.root_cause, RootCause::ApplicationMemoryLeak, "{f:#?}");
    assert!(
        f.confidence.value() >= 0.6 && f.confidence.value() < 0.9,
        "{}",
        f.confidence
    );
    assert!(
        f.summary.contains("No request-rate metric"),
        "{}",
        f.summary
    );
    // Huge cAdvisor label sets are not dumped into the evidence.
    assert!(
        f.evidence
            .iter()
            .all(|e| !e.locator.contains("cri-containerd"))
    );
    let limit_alt = f
        .alternatives
        .iter()
        .find(|a| a.root_cause == RootCause::MemoryLimitTooLow)
        .unwrap();
    assert_eq!(limit_alt.confidence.value(), 0.0, "{}", limit_alt.reason);
}

/// A flat pod-level request counter (no `service` label) raises confidence.
#[test]
fn leak_uses_pod_level_request_counter() {
    let lifetimes: Vec<Vec<f64>> = (0..3)
        .map(|_| (0..7).map(|j| 50.0 + 29.5 * j as f64).collect())
        .collect();
    let mut series = instance_series("api-abc-1", "app", &lifetimes, 30.0, 40.0);
    series.push(Series {
        name: "http_requests_total".into(),
        labels: [
            ("namespace", "shop"),
            ("pod", "api-abc-1"),
            ("route", "/work"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
        points: (0..30)
            .map(|i| (T0 + i as f64 * 30.0, 600.0 * i as f64))
            .collect(),
    });
    let snap = with(
        vec![pod(
            json!([{"name": "app", "resources": {"limits": {"memory": "256Mi"}}}]),
            json!([oom_status("app", 3, 0.0, 205.0)]),
        )],
        series,
        vec![],
    );
    let f = &rule().evaluate(&snap)[0];
    assert_eq!(f.root_cause, RootCause::ApplicationMemoryLeak);
    assert!(f.summary.contains("flat"), "{}", f.summary);
    assert!(f.confidence.value() >= 0.85, "{}", f.confidence);
}

/// Live-lab regression: limit below the startup working set from the very
/// first revision (no rollout history). The container dies 0s after start,
/// before Prometheus ever scrapes it, while still initializing.
#[test]
fn limit_too_low_from_day_one_without_metrics() {
    let snap = with(
        vec![pod(
            json!([{"name": "app", "resources": {"limits": {"memory": "128Mi"}}}]),
            json!([oom_status("app", 12, 100.0, 100.0)]),
        )],
        vec![],
        vec![
            log(
                "api-abc-1",
                100.0,
                r#"{"level":"INFO","message":"starting"}"#,
                true,
            ),
            log(
                "api-abc-1",
                100.0,
                r#"{"level":"INFO","message":"allocating baseline working set","baseline_memory_mb":180}"#,
                true,
            ),
        ],
    );
    let f = &rule().evaluate(&snap)[0];
    assert_eq!(f.root_cause, RootCause::MemoryLimitTooLow, "{f:#?}");
    assert!(f.summary.contains("initializing"), "{}", f.summary);
}

/// Memory plateaus at ~95% of the limit right after start, every lifetime,
/// with no rollout involved.
#[test]
fn plateau_at_limit_is_limit_too_low() {
    let lifetimes: Vec<Vec<f64>> = (0..4)
        .map(|_| vec![40.0, 118.0, 121.0, 122.0, 121.0, 122.0, 122.0, 121.0])
        .collect();
    let snap = with(
        vec![pod(
            json!([{"name": "app", "resources": {"limits": {"memory": "128Mi"}}}]),
            json!([oom_status("app", 4, 0.0, 240.0)]),
        )],
        instance_series("api-abc-1", "app", &lifetimes, 30.0, 20.0),
        vec![],
    );
    let f = &rule().evaluate(&snap)[0];
    assert_eq!(f.root_cause, RootCause::MemoryLimitTooLow, "{f:#?}");
    let leak = f
        .alternatives
        .iter()
        .find(|a| a.root_cause == RootCause::ApplicationMemoryLeak)
        .unwrap();
    assert_eq!(leak.confidence.value(), 0.0);
}

/// Live-lab regression: the app starts fine (66Mi of 256Mi), logs "listening"
/// and is OOMKilled a second later under a burst of large requests. There is
/// no request-rate metric (the pod is never Ready, so never scraped).
#[test]
fn oom_right_after_serving_points_at_load_not_limit() {
    let snap = with(
        vec![
            pod(
                json!([{"name": "app", "resources": {"limits": {"memory": "256Mi"}}}]),
                json!([oom_status("app", 12, 100.0, 102.0)]),
            ),
            service(),
            json!({"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
                "metadata": {"name": "api", "namespace": "shop"},
                "spec": {"scaleTargetRef": {"kind": "Deployment", "name": "api"}, "minReplicas": 2, "maxReplicas": 6,
                    "metrics": [{"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 70}}}]}}),
            json!({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "api", "namespace": "shop"},
                "spec": {"selector": {}, "template": {}}}),
        ],
        vec![Series {
            name: CONTAINER_MEMORY.into(),
            labels: [
                ("namespace", "shop"),
                ("pod", "api-abc-1"),
                ("container", "app"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
            points: vec![(T0 + 101.0, 66.0 * MI)],
        }],
        vec![
            log("api-abc-1", 100.0, "starting", true),
            log("api-abc-1", 100.0, "allocating baseline working set", true),
            log(
                "api-abc-1",
                100.0,
                "server listening addr=0.0.0.0:8080",
                true,
            ),
        ],
    );
    let f = &rule().evaluate(&snap)[0];
    assert_eq!(f.root_cause, RootCause::TrafficSpike, "{f:#?}");
    assert!(f.summary.contains("CPU only"), "{}", f.summary);
}

/// Live-lab regression (the lab's own Grafana): every container of the pod is
/// OOMKilled at the same moment at startup. That is one finding about the
/// pod's memory budget, never sidecar bloat.
#[test]
fn all_containers_killed_together_is_not_sidecar_bloat() {
    let snap = with(
        vec![pod(
            json!([
                {"name": "app", "resources": {"limits": {"memory": "64Mi"}}},
                {"name": "config-reloader", "image": "quay.io/kiwigrid/k8s-sidecar:1.28", "resources": {"limits": {"memory": "64Mi"}}}
            ]),
            json!([
                oom_status("app", 5, 50.0, 53.0),
                oom_status("config-reloader", 5, 50.0, 53.0)
            ]),
        )],
        vec![],
        vec![],
    );
    let findings = rule().evaluate(&snap);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_ne!(f.root_cause, RootCause::SidecarMemoryBloat);
    assert_eq!(f.root_cause, RootCause::MemoryLimitTooLow, "{f:#?}");
    assert!(f.title.contains("together"));
    assert!(
        f.alternatives
            .iter()
            .any(|a| a.root_cause == RootCause::SidecarMemoryBloat && a.confidence.value() == 0.0)
    );
}
