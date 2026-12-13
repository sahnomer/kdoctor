//! `cpu-throttling`: a container's CPU limit throttles it (CFS quota), which
//! hurts tail latency even when average CPU is low.
//!
//! Evidence, from strongest to weakest:
//!
//! - `container_cpu_cfs_throttled_periods_total / container_cpu_cfs_periods_total`
//!   (raw counters or rates) is high: the process hits its quota in a large share
//!   of 100ms periods and is frozen for the rest of each period.
//! - Average CPU usage is far below the limit: the quota is exhausted by bursts,
//!   so dashboards of average CPU (and CPU-based HPAs) never see a problem.
//! - The runtime sees more CPUs than the limit allows: `GOMAXPROCS` (env, the Go
//!   runtime metric or startup logs), JVM/worker thread counts, or node CPU
//!   capacity far above the limit. N threads burn the quota N times faster.
//! - Tail-latency metrics or timeout logs for the same workload.

use std::collections::BTreeMap;

use super::common::{log_evidence, regex};
use crate::analysis::timeseries::{max, mean, peak_to_median};
use crate::analysis::{pod, quantity};
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::metrics::{
    self, CFS_PERIODS, CFS_THROTTLED_PERIODS, CONTAINER_CPU, GO_MAXPROCS, Series,
};
use crate::snapshot::{ClusterSnapshot, name_of};

const DOC_CFS: &str = "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/#how-pods-with-resource-limits-are-run";

/// Share of CFS periods throttled above which latency suffers noticeably.
const THROTTLE_RATIO: f64 = 0.2;
/// Ignore containers with too few enforcement periods to judge.
const MIN_PERIODS: f64 = 100.0;

pub fn rule() -> DifferentialRule<ThrottleSymptom> {
    let meta = RuleMeta::new(
        "cpu-throttling",
        "CPU throttled by its limit (CFS quota)",
        Severity::Medium,
        Category::Resources,
    )
    .describe(
        "Detects containers throttled in a large share of CFS periods (from the \
         container_cpu_cfs_throttled_periods_total / container_cpu_cfs_periods_total counters) \
         and explains whether bursts at low average CPU, an oversized runtime thread pool \
         (GOMAXPROCS, JVM processors) or plain saturation drive it.",
    )
    .docs([DOC_CFS]);
    DifferentialRule::new(meta, ThrottleSymptom).with(CfsThrottling)
}

#[derive(Debug, Clone)]
pub struct ThrottleCase {
    pub workload: ResourceRef,
    pub namespace: String,
    pub container: String,
    pub pods: Vec<String>,
    /// Throttled periods / periods over the whole window.
    pub ratio: f64,
    /// Worst per-interval ratio.
    pub peak_ratio: f64,
    pub periods: f64,
    pub selector: String,
}

/// Throttled and total periods of one series pair: `(throttled, periods,
/// per-interval ratios)`.
fn throttle_stats(throttled: &Series, periods: &Series) -> (f64, f64, Vec<f64>) {
    let (t_rate, p_rate) = (throttled.as_rate(), periods.as_rate());
    let integrate = |pts: &[(f64, f64)], raw: &Series| -> f64 {
        if raw.is_counter() {
            metrics::counter_increase(&raw.points)
        } else {
            // A pre-computed rate: integrate over the sample spacing.
            pts.windows(2).map(|w| w[1].1 * (w[1].0 - w[0].0)).sum()
        }
    };
    let t = integrate(&t_rate, throttled);
    let p = integrate(&p_rate, periods);
    let ratios = t_rate
        .iter()
        .filter_map(|(ts, tv)| {
            let pv = p_rate.iter().find(|(pt, _)| (pt - ts).abs() < 1.0)?.1;
            (pv > 0.0).then(|| (tv / pv).min(1.0))
        })
        .collect();
    (t, p, ratios)
}

/// `(throttled periods, periods, per-interval ratios, pods, selector)`.
type Acc = (f64, f64, Vec<f64>, Vec<String>, String);

pub struct ThrottleSymptom;

impl Symptom for ThrottleSymptom {
    type Case = ThrottleCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<ThrottleCase> {
        // Aggregate per (namespace, workload, container).
        let mut acc: BTreeMap<(String, ResourceRef, String), Acc> = BTreeMap::new();
        for t in snap
            .metrics
            .iter()
            .filter(|s| s.name == CFS_THROTTLED_PERIODS)
        {
            let (Some(ns), Some(p), Some(c)) =
                (t.label("namespace"), t.label("pod"), t.label("container"))
            else {
                continue;
            };
            let Some(periods) = metrics::find(
                &snap.metrics,
                CFS_PERIODS,
                &[("namespace", ns), ("pod", p), ("container", c)],
            ) else {
                continue;
            };
            let workload = snap
                .pod(ns, p)
                .map(|po| snap.owner_workload(po))
                .unwrap_or_else(|| ResourceRef::namespaced("Pod", ns, p));
            let (th, pe, ratios) = throttle_stats(t, periods);
            let e = acc
                .entry((ns.to_owned(), workload, c.to_owned()))
                .or_insert_with(|| (0.0, 0.0, Vec::new(), Vec::new(), t.selector()));
            e.0 += th;
            e.1 += pe;
            e.2.extend(ratios);
            e.3.push(p.to_owned());
        }
        acc.into_iter()
            .filter_map(
                |((ns, workload, container), (th, pe, ratios, pods, selector))| {
                    if pe < MIN_PERIODS {
                        return None;
                    }
                    let ratio = th / pe;
                    let peak = max(&ratios).unwrap_or(ratio);
                    (ratio >= THROTTLE_RATIO || (peak >= 0.5 && ratio >= THROTTLE_RATIO / 2.0))
                        .then_some(ThrottleCase {
                            workload,
                            namespace: ns,
                            container,
                            pods,
                            ratio,
                            peak_ratio: peak,
                            periods: pe,
                            selector,
                        })
                },
            )
            .collect()
    }

    fn subject(&self, case: &ThrottleCase) -> (ResourceRef, Vec<ResourceRef>) {
        (
            case.workload.clone(),
            case.pods
                .iter()
                .take(3)
                .map(|p| ResourceRef::namespaced("Pod", &case.namespace, p.clone()))
                .collect(),
        )
    }

    fn headline(&self, case: &ThrottleCase) -> String {
        format!(
            "Container `{}` CPU-throttled in {:.0}% of CFS periods",
            case.container,
            case.ratio * 100.0
        )
    }

    fn symptom_evidence(&self, case: &ThrottleCase) -> Vec<Evidence> {
        vec![
            Evidence::metric(
                format!(
                    "{CFS_THROTTLED_PERIODS} / {CFS_PERIODS} {{namespace=\"{}\",container=\"{}\"}}",
                    case.namespace, case.container
                ),
                format!(
                    "{:.0}% of {:.0} periods throttled across {} pod(s) (worst interval {:.0}%)",
                    case.ratio * 100.0,
                    case.periods,
                    case.pods.len(),
                    case.peak_ratio * 100.0
                ),
            )
            .note("the container exhausts its CPU quota and is paused until the next 100ms period"),
        ]
    }

    fn fallback(&self, _snap: &ClusterSnapshot, _case: &ThrottleCase) -> Option<Assessment> {
        None
    }
}

// ---------------------------------------------------------------------------

struct CfsThrottling;

impl CfsThrottling {
    /// CPU limit (cores) of the container from any of its pods or the workload template.
    fn limit(snap: &ClusterSnapshot, case: &ThrottleCase) -> Option<f64> {
        case.pods
            .iter()
            .filter_map(|p| snap.pod(&case.namespace, p))
            .filter_map(|p| pod::container(p, &case.container))
            .find_map(|c| {
                c.resources
                    .as_ref()?
                    .limits
                    .as_ref()?
                    .get("cpu")
                    .and_then(quantity::cores)
            })
    }

    /// Mean CPU usage (cores) per pod.
    fn usage(snap: &ClusterSnapshot, case: &ThrottleCase) -> Option<f64> {
        let per_pod: Vec<f64> = case
            .pods
            .iter()
            .filter_map(|p| {
                metrics::find(
                    &snap.metrics,
                    CONTAINER_CPU,
                    &[
                        ("namespace", case.namespace.as_str()),
                        ("pod", p),
                        ("container", case.container.as_str()),
                    ],
                )
                .or_else(|| {
                    metrics::find(
                        &snap.metrics,
                        "container_cpu_usage_seconds_total",
                        &[
                            ("namespace", case.namespace.as_str()),
                            ("pod", p),
                            ("container", case.container.as_str()),
                        ],
                    )
                })
            })
            .filter_map(|s| mean(&s.as_rate().iter().map(|p| p.1).collect::<Vec<_>>()))
            .collect();
        mean(&per_pod)
    }

    /// How many CPUs the runtime believes it has: `(value, source)`.
    fn runtime_cpus(snap: &ClusterSnapshot, case: &ThrottleCase) -> Option<(f64, String)> {
        let pods: Vec<_> = case
            .pods
            .iter()
            .filter_map(|p| snap.pod(&case.namespace, p))
            .collect();
        // Explicit env var on the container.
        for p in &pods {
            if let Some(c) = pod::container(p, &case.container) {
                for e in c.env.iter().flatten() {
                    if matches!(
                        e.name.as_str(),
                        "GOMAXPROCS"
                            | "UV_THREADPOOL_SIZE"
                            | "WORKERS"
                            | "WEB_CONCURRENCY"
                            | "OMP_NUM_THREADS"
                    ) && let Some(v) = e.value.as_deref().and_then(|v| v.parse::<f64>().ok())
                    {
                        return Some((v, format!("env {}={v}", e.name)));
                    }
                }
            }
        }
        // Go runtime metric.
        if let Some(v) = case.pods.iter().find_map(|p| {
            metrics::find(
                &snap.metrics,
                GO_MAXPROCS,
                &[("namespace", case.namespace.as_str()), ("pod", p)],
            )
            .and_then(|s| max(&s.values()))
        }) {
            return Some((v, format!("{GO_MAXPROCS}={v}")));
        }
        // Startup logs ("GOMAXPROCS=16", "availableProcessors: 16", "workers: 16").
        let re = regex!(
            r"(?i)(GOMAXPROCS|availableProcessors|active ?processor ?count|cpu ?count|num_?cpus?|worker ?threads|workers)\W{0,3}[=: ]\s*(\d+)"
        );
        for p in &case.pods {
            for l in snap.logs_for(&case.namespace, p, Some(&case.container)) {
                if let Some(c) = re.captures(&l.message)
                    && let Ok(v) = c[2].parse::<f64>()
                {
                    return Some((
                        v,
                        format!("log: {}", crate::snapshot::logs::truncate(&l.message, 120)),
                    ));
                }
            }
        }
        None
    }

    /// Node CPU capacity for the case's pods (largest).
    fn node_cpus(snap: &ClusterSnapshot, case: &ThrottleCase) -> Option<(String, f64)> {
        case.pods
            .iter()
            .filter_map(|p| snap.pod(&case.namespace, p))
            .filter_map(|p| pod::spec(p)?.node_name.as_deref())
            .filter_map(|n| snap.node(n))
            .filter_map(|n| {
                let cpu = n
                    .status
                    .as_ref()?
                    .capacity
                    .as_ref()?
                    .get("cpu")
                    .and_then(quantity::cores)?;
                Some((name_of(&n.metadata).to_owned(), cpu))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }

    /// A latency series of the workload whose tail rose: `(selector, peak/median)`.
    fn latency(snap: &ClusterSnapshot, case: &ThrottleCase) -> Option<(String, f64)> {
        let prefix = format!("{}-", case.workload.name);
        snap.metrics
            .iter()
            .filter(|s| s.label("namespace").is_none_or(|n| n == case.namespace))
            .filter(|s| {
                let n = s.name.to_ascii_lowercase();
                (n.contains("latency") || n.contains("duration"))
                    && (n.contains("p99")
                        || n.contains("p95")
                        || s.label("quantile").is_some_and(|q| q.starts_with("0.9")))
            })
            .filter(|s| {
                s.label("service") == Some(case.workload.name.as_str())
                    || s.label("app") == Some(case.workload.name.as_str())
                    || s.label("deployment") == Some(case.workload.name.as_str())
                    || s.label("pod").is_some_and(|p| p.starts_with(&prefix))
            })
            .filter_map(|s| Some((s.selector(), peak_to_median(&s.values())?)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }
}

impl Hypothesis<ThrottleCase> for CfsThrottling {
    fn root_cause(&self) -> RootCause {
        RootCause::CpuCfsThrottling
    }

    fn looks_for(&self) -> &'static str {
        "High throttled/total CFS period ratio, average CPU well below the limit (bursty quota \
         exhaustion), a runtime that sizes its thread pool to the node rather than the limit \
         (GOMAXPROCS, JVM processors, worker counts), and rising tail latency or timeouts."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &ThrottleCase) -> Option<Assessment> {
        let mut conf: f64 = if case.ratio >= 0.3 { 0.55 } else { 0.45 };
        let mut evidence = Vec::new();
        let mut why = vec![format!(
            "`{}` is throttled in {:.0}% of CFS periods",
            case.container,
            case.ratio * 100.0
        )];
        let limit = Self::limit(snap, case);
        let usage = Self::usage(snap, case);
        let pr = case
            .pods
            .first()
            .map(|p| ResourceRef::namespaced("Pod", &case.namespace, p.clone()))
            .unwrap_or_else(|| case.workload.clone());
        if let Some(l) = limit {
            evidence.push(Evidence::field(
                &pr,
                &format!("spec.containers[{}].resources.limits.cpu", case.container),
                format!("{l} core(s) = {:.0}ms of CPU per 100ms period", l * 100.0),
            ));
        }
        let mut bursty = false;
        if let (Some(l), Some(u)) = (limit, usage) {
            let util = u / l;
            evidence.push(
                Evidence::metric(
                    format!(
                        "{CONTAINER_CPU}{{namespace=\"{}\",container=\"{}\"}}",
                        case.namespace, case.container
                    ),
                    format!(
                        "mean {u:.2} cores = {:.0}% of the {l} core limit",
                        util * 100.0
                    ),
                )
                .note(if util < 0.6 {
                    "average CPU is low: the quota is exhausted by short bursts"
                } else {
                    "average CPU is close to the limit"
                }),
            );
            if util < 0.6 {
                conf += 0.15;
                bursty = true;
                why.push(format!(
                    "while average CPU is only {:.0}% of its {l}-core limit, so averages and CPU-based autoscaling never show it",
                    util * 100.0
                ));
            } else if util >= 0.9 {
                conf += 0.05;
                why.push(format!(
                    "and runs at {:.0}% of its {l}-core limit (saturated)",
                    util * 100.0
                ));
            }
        }
        if let (Some(l), Some((cpus, source))) = (limit, Self::runtime_cpus(snap, case))
            && cpus >= 2.0 * l
        {
            conf += 0.15;
            why.push(format!(
                "the runtime schedules work on {cpus:.0} threads ({source}) against a {l}-core quota, so parallel bursts burn the quota {:.0}x faster",
                cpus / l
            ));
            evidence.push(
                Evidence::field(&pr, &format!("{} runtime CPUs", case.container), source)
                    .note("thread pool sized to the node, not to the CPU limit"),
            );
        } else if let (Some(l), Some((node, cpus))) = (limit, Self::node_cpus(snap, case))
            && cpus >= 4.0 * l
        {
            conf += 0.05;
            evidence.push(
                Evidence::field(
                    &ResourceRef::new("Node", None, node),
                    "status.capacity.cpu",
                    format!("{cpus} (vs {l} core limit)"),
                )
                .note("runtimes that size thread pools from the host CPU count oversubscribe the quota"),
            );
        }
        if let Some((sel, spike)) = Self::latency(snap, case)
            && spike >= 1.8
        {
            conf += 0.1;
            why.push(format!("tail latency rose {spike:.1}x above its median"));
            evidence.push(
                Evidence::metric(sel, format!("peak {spike:.1}x median"))
                    .note("tail latency degraded"),
            );
        }
        let timeouts: Vec<Evidence> = case
            .pods
            .iter()
            .flat_map(|p| {
                log_evidence(
                    snap.logs_for(&case.namespace, p, Some(&case.container)),
                    regex!(
                        r"(?i)(timed? ?out|deadline exceeded|slow request|took \d+ ?ms|latency)"
                    ),
                    2,
                )
            })
            .take(2)
            .collect();
        if !timeouts.is_empty() {
            conf += 0.05;
            evidence.extend(timeouts);
        }
        if case.peak_ratio >= 0.5 {
            evidence.push(Evidence::metric(
                case.selector.clone(),
                format!(
                    "worst interval throttled {:.0}% of periods",
                    case.peak_ratio * 100.0
                ),
            ));
        }
        Some(
            Assessment::new(
                RootCause::CpuCfsThrottling,
                conf,
                format!(
                    "{}. CFS enforces the CPU limit per 100ms period: once the container's threads use the quota, \
                     every request in flight stalls until the next period, which shows up as tail latency and \
                     timeouts{}.",
                    why.join(", "),
                    if bursty { " rather than as high CPU" } else { "" }
                ),
            )
            .evidence(evidence)
            .remediation([
                "Remove the CPU limit (keep an accurate CPU request) or raise it well above burst usage",
                "Size runtime parallelism to the limit: GOMAXPROCS = limit (go.uber.org/automaxprocs, or Go >= 1.25 which reads cgroup limits), -XX:ActiveProcessorCount for the JVM, explicit worker counts",
                "Alert on container_cpu_cfs_throttled_periods_total / container_cpu_cfs_periods_total > 20%, not on average CPU",
            ])
            .docs([DOC_CFS]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use crate::snapshot::{AwsData, SnapshotMeta};
    use serde_json::json;

    fn series(name: &str, pod: &str, points: Vec<(f64, f64)>) -> Series {
        Series {
            name: name.into(),
            labels: [("namespace", "web"), ("pod", pod), ("container", "api")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            points,
        }
    }

    fn counters(pod: &str, throttled_share: f64) -> Vec<Series> {
        // 600 periods per minute (100ms), cumulative counters.
        let periods: Vec<(f64, f64)> = (0..30)
            .map(|i| (i as f64 * 60.0, 600.0 * i as f64))
            .collect();
        let throttled = periods
            .iter()
            .map(|(t, v)| (*t, v * throttled_share))
            .collect();
        vec![
            series(CFS_PERIODS, pod, periods),
            series(CFS_THROTTLED_PERIODS, pod, throttled),
            series(
                CONTAINER_CPU,
                pod,
                (0..30).map(|i| (i as f64 * 60.0, 0.45)).collect(),
            ),
        ]
    }

    fn snap(metrics: Vec<Series>, env: serde_json::Value) -> ClusterSnapshot {
        let items = vec![
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}, "status": {"capacity": {"cpu": "16"}}}),
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "api-1", "namespace": "web"},
                "spec": {"nodeName": "n1", "containers": [{"name": "api", "env": env,
                    "resources": {"requests": {"cpu": "500m"}, "limits": {"cpu": "1"}}}]},
                "status": {"phase": "Running"}}),
        ];
        ClusterSnapshot::from_parts(
            SnapshotMeta::default(),
            items,
            metrics,
            vec![],
            AwsData::default(),
        )
    }

    #[test]
    fn bursty_throttling_at_low_average_cpu() {
        let f = &rule().evaluate(&snap(
            counters("api-1", 0.38),
            json!([{"name": "GOMAXPROCS", "value": "16"}]),
        ))[0];
        assert_eq!(f.root_cause, RootCause::CpuCfsThrottling);
        assert!(f.summary.contains("45%"), "{}", f.summary);
        assert!(f.summary.contains("16 threads"), "{}", f.summary);
        assert!(f.confidence.value() >= 0.8);
    }

    #[test]
    fn light_throttling_is_not_reported() {
        assert!(
            rule()
                .evaluate(&snap(counters("api-1", 0.03), json!([])))
                .is_empty()
        );
    }
}
