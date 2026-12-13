//! Helpers shared by built-in rules.

use std::collections::BTreeMap;

use jiff::Timestamp;
use k8s_openapi::api::core::v1::Pod;
use regex::Regex;

use crate::analysis::pod;
use crate::analysis::quantity::format_bytes;
use crate::engine::{Evidence, ResourceRef};
use crate::snapshot::{ClusterSnapshot, LogRecord, event_time, name_of};

/// Compiles a regex once per call site.
macro_rules! regex {
    ($re:literal $(,)?) => {{
        static RE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($re).expect("valid regex"));
        &*RE
    }};
}
pub(crate) use regex;

/// `5.2Mi/min` from bytes per second.
pub fn bytes_per_min(rate: f64) -> String {
    format!("{}/min", format_bytes(rate * 60.0))
}

/// Keeps one case per key (e.g. workload + container), preferring the case
/// with the highest score (e.g. restart count).
pub fn dedupe_by<C, K: Ord, S: PartialOrd>(
    cases: Vec<C>,
    key: impl Fn(&C) -> K,
    score: impl Fn(&C) -> S,
) -> Vec<C> {
    let mut best: BTreeMap<K, C> = BTreeMap::new();
    for c in cases {
        let k = key(&c);
        match best.get(&k) {
            Some(existing) if score(existing) >= score(&c) => {}
            _ => {
                best.insert(k, c);
            }
        }
    }
    best.into_values().collect()
}

/// Log lines from a pod matching `re`, as evidence (at most `max`).
pub fn log_evidence<'a>(
    records: impl Iterator<Item = &'a LogRecord>,
    re: &Regex,
    max: usize,
) -> Vec<Evidence> {
    records
        .filter(|r| re.is_match(&r.message))
        .take(max)
        .map(|r| Evidence::log(r.source.clone(), r.excerpt(220)))
        .collect()
}

/// Warning events about a pod whose reason or message matches `re`:
/// `(reason, message, count, time)`.
pub fn pod_events<'a>(
    snap: &'a ClusterSnapshot,
    p: &Pod,
    re: &Regex,
) -> Vec<(&'a str, &'a str, i32, Option<Timestamp>)> {
    snap.events_for("Pod", pod::ns(p), name_of(&p.metadata))
        .into_iter()
        .filter_map(|e| {
            let reason = e.reason.as_deref().unwrap_or_default();
            let message = e.message.as_deref().unwrap_or_default();
            (re.is_match(reason) || re.is_match(message))
                .then(|| (reason, message, e.count.unwrap_or(1), event_time(e)))
        })
        .collect()
}

pub fn event_evidence(p: &Pod, reason: &str, message: &str, count: i32) -> Evidence {
    let suffix = if count > 1 {
        format!(" (x{count})")
    } else {
        String::new()
    };
    Evidence::event(&pod::pod_ref(p), reason, format!("{message}{suffix}"))
}

/// Pods owned by `workload` (resolved through ReplicaSets).
pub fn pods_of<'a>(snap: &'a ClusterSnapshot, workload: &ResourceRef) -> Vec<&'a Pod> {
    snap.k8s
        .pods
        .iter()
        .filter(|p| &snap.owner_workload(p) == workload)
        .collect()
}

/// Minutes between two timestamps (signed, `b - a`).
pub fn minutes_between(a: Timestamp, b: Timestamp) -> f64 {
    (b.as_second() - a.as_second()) as f64 / 60.0
}

/// Cheap name similarity for typo detection: one contains the other
/// (`payment-api` / `payments-api`) or they share a prefix of >= 60% of the
/// shorter name.
pub fn similar(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    if a.contains(b) || b.contains(a) {
        return true;
    }
    let common = a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
    common * 10 >= a.len().min(b.len()) * 6
}
