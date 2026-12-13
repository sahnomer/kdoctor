//! Regression tests on snapshots captured read-only from a local k3d lab
//! (`kdoctor snapshot --context <k3d-context> -n t-<variant> --prometheus ...`).
//!
//! These are real cluster data, not hand-written fixtures: one cAdvisor series
//! per container instance, no service-level request metric, logs of killed
//! instances. Each case below failed (undetermined or wrong) before the
//! shape-based OOM analysis and the structured scheduling checks.

use std::path::PathBuf;

use kdoctor::Registry;
use kdoctor::engine::{DiagnosisStatus, RunOptions};
use kdoctor::snapshot::ClusterSnapshot;

fn diagnose(variant: &str) -> (String, f64, DiagnosisStatus) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/live")
        .join(variant);
    let snap = ClusterSnapshot::load_dir(&dir).expect("load live fixture");
    let report = Registry::with_builtins().run(&snap, &RunOptions::default());
    let top = report.top().expect("a diagnosis");
    (
        top.root_cause.slug().to_owned(),
        top.confidence.value(),
        report.status,
    )
}

fn assert_root_cause(variant: &str, expected: &str) {
    let (got, conf, status) = diagnose(variant);
    assert_eq!(got, expected, "{variant}: got {got} ({conf:.2})");
    assert_eq!(status, DiagnosisStatus::Diagnosed, "{variant}");
}

#[test]
fn live_memory_leak_per_instance_series() {
    // Each restart is a new cAdvisor series of ~3 minutes; growth is linear.
    assert_root_cause("memory-leak", "application-memory-leak");
}

#[test]
fn live_limit_too_low_dies_while_initializing() {
    // OOMKilled within seconds of start, before the app logs that it serves.
    assert_root_cause("limit-too-low", "memory-limit-too-low");
}

#[test]
fn live_traffic_spike_without_request_metrics() {
    // Dies 1-2s after "listening" at low memory; no usable RPS series.
    assert_root_cause("traffic-spike", "traffic-spike");
}

#[test]
fn live_sidecar_bloat() {
    assert_root_cause("sidecar-bloat", "sidecar-memory-bloat");
}

#[test]
fn live_pv_node_affinity_wording() {
    // k8s >= 1.29 says "didn't match PersistentVolume's node affinity".
    assert_root_cause("pvc-az-mismatch", "volume-zone-mismatch");
}

#[test]
fn live_slow_start_liveness_kill_is_not_a_dependency_probe() {
    assert_root_cause(
        "slow-dependency-liveness-kill",
        "liveness-probe-too-aggressive",
    );
}
