//! Metric time series (`metrics.json`) and Prometheus response parsing.
//!
//! Rules look series up by *canonical* names (see the constants below). The
//! live collector aliases its PromQL queries to these names, so a rule never
//! depends on how a particular cluster names its metrics.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Container working set in bytes. Labels: `namespace`, `pod`, `container`.
pub const CONTAINER_MEMORY: &str = "container_memory_working_set_bytes";
/// Container CPU usage in cores. Labels: `namespace`, `pod`, `container`.
pub const CONTAINER_CPU: &str = "container_cpu_usage_cores";
/// Request rate per service. Labels: `namespace`, `service`.
pub const REQUEST_RATE: &str = "http_requests_per_second";
/// Cumulative CFS periods in which the container was throttled (counter).
pub const CFS_THROTTLED_PERIODS: &str = "container_cpu_cfs_throttled_periods_total";
/// Cumulative CFS enforcement periods (counter).
pub const CFS_PERIODS: &str = "container_cpu_cfs_periods_total";
/// Go runtime GOMAXPROCS as exported by client_golang.
pub const GO_MAXPROCS: &str = "go_sched_gomaxprocs_threads";
/// CoreDNS responses (counter or rate), labels `rcode`, `pod`/`server`.
pub const COREDNS_RESPONSES: &str = "coredns_dns_responses_total";
/// CoreDNS requests (counter or rate).
pub const COREDNS_REQUESTS: &str = "coredns_dns_requests_total";

/// One labelled time series. Points are `[unix_seconds, value]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Series {
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub points: Vec<(f64, f64)>,
}

impl Series {
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels.get(key).map(String::as_str)
    }

    /// True when every `(key, value)` pair is present in the labels.
    pub fn matches(&self, name: &str, labels: &[(&str, &str)]) -> bool {
        self.name == name && labels.iter().all(|(k, v)| self.label(k) == Some(v))
    }

    pub fn values(&self) -> Vec<f64> {
        self.points.iter().map(|(_, v)| *v).collect()
    }

    /// Prometheus-style selector string for evidence: `name{k="v",...}`.
    ///
    /// Only the labels that identify what the series is about are shown
    /// (namespace, pod, container, service, node, ...). Scrape plumbing such
    /// as cgroup `id`, image digests, `instance`, `job` or `endpoint` would
    /// make every evidence line hundreds of characters long without helping
    /// anyone find the series.
    pub fn selector(&self) -> String {
        let mut shown: Vec<String> = IDENTITY_LABELS
            .iter()
            .filter_map(|k| self.label(k).map(|v| format!("{k}=\"{v}\"")))
            .collect();
        if shown.is_empty() {
            shown = self
                .labels
                .iter()
                .filter(|(k, _)| !NOISE_LABELS.contains(&k.as_str()))
                .take(3)
                .map(|(k, v)| format!("{k}=\"{v}\""))
                .collect();
        }
        format!("{}{{{}}}", self.name, shown.join(","))
    }

    /// True for cumulative counters (`*_total`, mostly non-decreasing values).
    pub fn is_counter(&self) -> bool {
        is_counter(&self.name, &self.points)
    }

    /// Per-sample values as a rate per second: counters are differentiated
    /// (resets handled), gauges/pre-computed rates are returned as-is.
    pub fn as_rate(&self) -> Vec<Point> {
        if self.is_counter() {
            counter_rate(&self.points)
        } else {
            self.points.clone()
        }
    }
}

/// `(unix_seconds, value)`.
pub type Point = (f64, f64);

/// Labels worth showing in evidence, in display order.
const IDENTITY_LABELS: &[&str] = &[
    "namespace",
    "exported_namespace",
    "pod",
    "container",
    "service",
    "exported_service",
    "deployment",
    "app",
    "node",
    "route",
    "method",
    "status",
    "code",
    "rcode",
    "quantile",
    "le",
    "device",
    "zone",
];

/// Labels that never help a reader (scrape plumbing, cgroup ids, digests).
const NOISE_LABELS: &[&str] = &[
    "id",
    "name",
    "image",
    "instance",
    "job",
    "endpoint",
    "metrics_path",
    "uid",
    "prometheus",
    "prometheus_replica",
    "service_instance_id",
];

/// Cumulative counter heuristic: name ends in `_total`/`_count`/`_sum` (or the
/// series is never decreasing except for resets to near zero).
pub fn is_counter(name: &str, points: &[Point]) -> bool {
    let named = name.ends_with("_total") || name.ends_with("_count") || name.ends_with("_sum");
    if points.len() < 2 {
        return named;
    }
    let decreases = points.windows(2).filter(|w| w[1].1 < w[0].1).count();
    // A rate series wiggles up and down; a counter only drops on resets.
    named && decreases * 5 <= points.len()
}

/// Differentiates a cumulative counter into per-second rates. A drop is a
/// counter reset: the new value is the increase since the reset.
pub fn counter_rate(points: &[Point]) -> Vec<Point> {
    points
        .windows(2)
        .filter_map(|w| {
            let dt = w[1].0 - w[0].0;
            if dt <= 0.0 {
                return None;
            }
            let inc = if w[1].1 >= w[0].1 {
                w[1].1 - w[0].1
            } else {
                w[1].1
            };
            Some((w[1].0, inc / dt))
        })
        .collect()
}

/// Total increase of a counter over the series (resets handled).
pub fn counter_increase(points: &[Point]) -> f64 {
    points
        .windows(2)
        .map(|w| {
            if w[1].1 >= w[0].1 {
                w[1].1 - w[0].1
            } else {
                w[1].1
            }
        })
        .sum()
}

/// Sums several series sample-by-sample, aligning timestamps to `step` seconds.
pub fn sum_aligned<'a>(series: impl IntoIterator<Item = &'a [Point]>, step: f64) -> Vec<Point> {
    let mut acc: BTreeMap<i64, f64> = BTreeMap::new();
    let step = step.max(1.0);
    for pts in series {
        for (t, v) in pts {
            *acc.entry((t / step).round() as i64).or_default() += v;
        }
    }
    acc.into_iter().map(|(k, v)| (k as f64 * step, v)).collect()
}

/// Every lifetime ("instance") of one container, oldest first.
///
/// Live Prometheus data has one series per container instance (cAdvisor's
/// cgroup `id` label changes on every restart), while recorded fixtures often
/// hold one continuous series with drops at each restart. Both shapes are
/// normalised here: each series is split at resets and the segments are
/// ordered by start time. Segments with the same start are deduplicated
/// (the same instance scraped twice).
pub fn container_instances(
    series: &[Series],
    name: &str,
    namespace: &str,
    pod: &str,
    container: &str,
) -> Vec<Vec<Point>> {
    let mut segments: Vec<Vec<Point>> = series
        .iter()
        .filter(|s| {
            s.matches(
                name,
                &[
                    ("namespace", namespace),
                    ("pod", pod),
                    ("container", container),
                ],
            )
        })
        .flat_map(|s| {
            crate::analysis::timeseries::split_on_resets(&s.points, 0.6)
                .into_iter()
                .map(<[Point]>::to_vec)
                .collect::<Vec<_>>()
        })
        .filter(|seg| !seg.is_empty())
        .collect();
    segments.sort_by(|a, b| a[0].0.total_cmp(&b[0].0));
    segments.dedup_by(|a, b| a[0].0 == b[0].0);
    segments
}

/// First series with `name` whose labels include all of `labels`.
pub fn find<'a>(series: &'a [Series], name: &str, labels: &[(&str, &str)]) -> Option<&'a Series> {
    series.iter().find(|s| s.matches(name, labels))
}

/// Request-rate series for a workload.
///
/// Matched by `service`, then `app`, then `deployment` label within the
/// namespace. When the only request metric is per pod (many apps expose
/// `http_requests_total` without a `service` label), the pods whose names
/// start with one of `pod_prefixes` are summed. Counters are converted to
/// rates, so recorded fixtures may hold either shape.
pub fn request_rate(
    series: &[Series],
    namespace: &str,
    names: &[&str],
    pod_prefixes: &[String],
) -> Option<Series> {
    let to_rate = |s: &Series| Series {
        name: REQUEST_RATE.to_owned(),
        labels: s.labels.clone(),
        points: s.as_rate(),
    };
    let request_series =
        |s: &&Series| s.name == REQUEST_RATE || REQUEST_COUNTERS.contains(&s.name.as_str());
    let by_label = ["service", "app", "deployment"].iter().find_map(|key| {
        names.iter().find_map(|n| {
            series
                .iter()
                .filter(request_series)
                .find(|s| s.label("namespace") == Some(namespace) && s.label(key) == Some(n))
        })
    });
    if let Some(s) = by_label {
        return Some(to_rate(s));
    }
    let per_pod: Vec<Series> = series
        .iter()
        .filter(request_series)
        .filter(|s| s.label("namespace") == Some(namespace) && s.label("service").is_none())
        .filter(|s| {
            s.label("pod")
                .is_some_and(|p| pod_prefixes.iter().any(|pre| p.starts_with(pre.as_str())))
        })
        .map(to_rate)
        .collect();
    if per_pod.is_empty() {
        return None;
    }
    let step = per_pod
        .iter()
        .find_map(|s| s.points.windows(2).next().map(|w| w[1].0 - w[0].0))
        .unwrap_or(60.0);
    let mut labels = BTreeMap::new();
    labels.insert("namespace".to_owned(), namespace.to_owned());
    if let Some(pre) = pod_prefixes.first() {
        labels.insert("pod".to_owned(), format!("{pre}*"));
    }
    Some(Series {
        name: REQUEST_RATE.to_owned(),
        labels,
        points: sum_aligned(per_pod.iter().map(|s| s.points.as_slice()), step),
    })
}

/// Raw request counters accepted in fixtures alongside [`REQUEST_RATE`].
pub const REQUEST_COUNTERS: &[&str] = &[
    "http_requests_total",
    "http_server_requests_seconds_count",
    "http_server_request_duration_seconds_count",
];

/// Errors from parsing a Prometheus HTTP API response.
#[derive(Debug, thiserror::Error)]
pub enum PromParseError {
    #[error("prometheus returned status `{status}`: {error}")]
    Status { status: String, error: String },
    #[error("unexpected prometheus response shape: {0}")]
    Shape(&'static str),
}

/// Parses a `/api/v1/query_range` (matrix) or `/api/v1/query` (vector)
/// response into series named `alias`.
pub fn parse_prometheus_response(body: &Value, alias: &str) -> Result<Vec<Series>, PromParseError> {
    let status = body.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "success" {
        return Err(PromParseError::Status {
            status: status.to_owned(),
            error: body
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_owned(),
        });
    }
    let result = body
        .pointer("/data/result")
        .and_then(Value::as_array)
        .ok_or(PromParseError::Shape("missing data.result"))?;

    let sample = |v: &Value| -> Option<(f64, f64)> {
        let pair = v.as_array()?;
        let ts = pair.first()?.as_f64()?;
        let val = pair.get(1)?.as_str()?.parse::<f64>().ok()?;
        val.is_finite().then_some((ts, val))
    };

    let mut out = Vec::with_capacity(result.len());
    for item in result {
        let labels: BTreeMap<String, String> = item
            .get("metric")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter(|(k, _)| k.as_str() != "__name__")
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let points = if let Some(values) = item.get("values").and_then(Value::as_array) {
            values.iter().filter_map(sample).collect()
        } else if let Some(value) = item.get("value") {
            sample(value).into_iter().collect()
        } else {
            return Err(PromParseError::Shape("series without values"));
        };
        out.push(Series {
            name: alias.to_owned(),
            labels,
            points,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_matrix_response() {
        let body = json!({
            "status": "success",
            "data": {"resultType": "matrix", "result": [
                {"metric": {"__name__": "container_memory_working_set_bytes", "namespace": "shop", "pod": "p", "container": "app"},
                 "values": [[1764583331, "201326592"], [1764583391.5, "NaN"], [1764583451, "251658240"]]}
            ]}
        });
        let series = parse_prometheus_response(&body, CONTAINER_MEMORY).unwrap();
        assert_eq!(series.len(), 1);
        assert_eq!(series[0].points.len(), 2, "NaN samples are dropped");
        assert_eq!(series[0].label("container"), Some("app"));
        assert!(!series[0].labels.contains_key("__name__"));
    }

    #[test]
    fn surfaces_prometheus_errors() {
        let body = json!({"status": "error", "errorType": "bad_data", "error": "parse error"});
        let err = parse_prometheus_response(&body, "x").unwrap_err();
        assert!(err.to_string().contains("parse error"));
    }

    #[test]
    fn request_rate_falls_back_across_label_keys() {
        let s = vec![Series {
            name: REQUEST_RATE.into(),
            labels: [
                ("namespace".into(), "shop".into()),
                ("app".into(), "api".into()),
            ]
            .into(),
            points: vec![],
        }];
        assert!(request_rate(&s, "shop", &["api"], &[]).is_some());
        assert!(request_rate(&s, "other", &["api"], &[]).is_none());
    }

    fn labelled(name: &str, labels: &[(&str, &str)], points: Vec<Point>) -> Series {
        Series {
            name: name.into(),
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            points,
        }
    }

    #[test]
    fn selector_keeps_identity_labels_and_drops_cadvisor_noise() {
        let s = labelled(
            CONTAINER_MEMORY,
            &[
                ("namespace", "shop"),
                ("pod", "api-1"),
                ("container", "app"),
                ("id", "/kubepods/burstable/pod1234/abcdef0123456789"),
                ("name", "abcdef0123456789abcdef0123456789"),
                ("image", "docker.io/library/app:1.0"),
                ("instance", "10.0.0.1:10250"),
                ("job", "kubelet"),
                ("metrics_path", "/metrics/cadvisor"),
            ],
            vec![],
        );
        let sel = s.selector();
        assert!(sel.contains(r#"pod="api-1""#), "{sel}");
        assert!(
            !sel.contains("kubepods") && !sel.contains("cadvisor") && !sel.contains("image"),
            "{sel}"
        );
    }

    #[test]
    fn counter_rate_and_increase_handle_resets() {
        let pts = vec![
            (0.0, 0.0),
            (60.0, 600.0),
            (120.0, 1200.0),
            (180.0, 300.0),
            (240.0, 900.0),
        ];
        let rate = counter_rate(&pts);
        assert!(
            rate.iter()
                .all(|(_, v)| (*v - 10.0).abs() < 1e-9 || (*v - 5.0).abs() < 1e-9),
            "{rate:?}"
        );
        assert!((counter_increase(&pts) - 2100.0).abs() < 1e-9);
    }

    #[test]
    fn request_rate_sums_per_pod_counters_without_service_label() {
        let counter = |pod: &str| {
            labelled(
                "http_requests_total",
                &[("namespace", "shop"), ("pod", pod)],
                (0..5)
                    .map(|i| (f64::from(i) * 30.0, f64::from(i) * 300.0))
                    .collect(),
            )
        };
        let s = vec![
            counter("api-7d9-a"),
            counter("api-7d9-b"),
            counter("other-1"),
        ];
        let r = request_rate(&s, "shop", &["api"], &["api-7d9-".to_owned()]).expect("summed");
        assert!(
            r.points.iter().all(|(_, v)| (*v - 20.0).abs() < 1e-9),
            "{:?}",
            r.points
        );
    }

    #[test]
    fn container_instances_split_one_series_and_merge_many() {
        let lbl = [("namespace", "shop"), ("pod", "p"), ("container", "app")];
        // One continuous series with a restart (drop to near zero).
        let one = vec![labelled(
            CONTAINER_MEMORY,
            &lbl,
            vec![
                (0.0, 100.0),
                (30.0, 200.0),
                (60.0, 300.0),
                (90.0, 20.0),
                (120.0, 150.0),
            ],
        )];
        assert_eq!(
            container_instances(&one, CONTAINER_MEMORY, "shop", "p", "app").len(),
            2
        );
        // cAdvisor style: one series per instance, out of order.
        let many = vec![
            labelled(CONTAINER_MEMORY, &lbl, vec![(200.0, 50.0), (230.0, 90.0)]),
            labelled(CONTAINER_MEMORY, &lbl, vec![(0.0, 40.0), (30.0, 80.0)]),
        ];
        let inst = container_instances(&many, CONTAINER_MEMORY, "shop", "p", "app");
        assert_eq!(inst.len(), 2);
        assert!(inst[0][0].0 < inst[1][0].0);
    }
}
