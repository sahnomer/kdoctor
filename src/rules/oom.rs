//! `oom-killed`: a container is OOMKilled. Which of four causes is it?
//!
//! | Hypothesis       | Distinguishing evidence                                                  |
//! |------------------|--------------------------------------------------------------------------|
//! | memory leak      | *shape*: steady, roughly linear growth through each lifetime; request    |
//! |                  | rate flat or uncorrelated (or unknown, at lower confidence)              |
//! | limit too low    | rollout lowered `limits.memory`; or usage ramps and plateaus at the      |
//! |                  | limit; or OOM seconds after start, during startup, at the same uptime    |
//! | traffic spike    | memory moves with RPS; RPS spiked; or OOM right after the instance began |
//! |                  | serving while memory was well below the limit; HPA scales on CPU only   |
//! | sidecar bloat    | only the sidecar is killed; the app container is flat and alive          |
//!
//! The leak/limit decision is made on the *shape* of memory over each container
//! lifetime ([`crate::analysis::memshape`]), never on how long it took to reach the
//! limit: a fast leak and a large startup working set both get there quickly.

use jiff::Timestamp;
use k8s_openapi::api::core::v1::{Container, ContainerStateTerminated, Pod};

use super::common::{bytes_per_min, dedupe_by, log_evidence, minutes_between, pods_of, regex};
use crate::analysis::memshape::{self, Instance, Shape};
use crate::analysis::quantity::format_bytes;
use crate::analysis::timeseries::{
    Point, coefficient_of_variation, correlation, linear_fit, max, mean, median, peak_to_median,
};
use crate::analysis::{pod, selector};
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::metrics::{self, CONTAINER_MEMORY, Series};
use crate::snapshot::{ClusterSnapshot, LogRecord, name_of, revision};

const DOC_MEMORY: &str =
    "https://kubernetes.io/docs/tasks/configure-pod-container/assign-memory-resource/";
const DOC_HPA: &str = "https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/";
const DOC_SIDECAR: &str = "https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/";

/// A container that dies this soon after starting never reached a steady state.
const FAST_OOM_SECS: f64 = 30.0;
/// Containers of one pod killed within this window died "together".
const TOGETHER_SECS: i64 = 10;

/// Log lines that mean "the instance has started serving traffic".
fn serving_re() -> &'static regex::Regex {
    regex!(
        r"(?i)(listening on|listening at|server listening|now listening|server started|ready to accept|accepting connections|startup complete|started in \d|application started|serving on|http server started)"
    )
}

/// Log lines that mean "still initializing".
fn init_re() -> &'static regex::Regex {
    regex!(r"(?i)(loading|warming|migrat|initializ|starting|downloading|compil|allocat|bootstrap)")
}

pub fn rule() -> DifferentialRule<OomSymptom> {
    let meta = RuleMeta::new(
        "oom-killed",
        "Container OOMKilled",
        Severity::High,
        Category::Resources,
    )
    .describe(
        "Detects containers whose last termination was `OOMKilled` (exit code 137) and \
         discriminates between a memory leak, a memory limit that is too low, a traffic \
         spike and a bloated sidecar using the shape of memory over each container lifetime, \
         request rate, rollout history, time-to-OOM from container status, startup logs, \
         HPA configuration and which containers were killed.",
    )
    .docs([DOC_MEMORY]);
    DifferentialRule::new(meta, OomSymptom)
        .with(MemoryLeak)
        .with(LimitTooLow)
        .with(TrafficSpike)
        .with(SidecarBloat)
}

/// One OOMKilled container (deduplicated per workload + container).
#[derive(Debug, Clone)]
pub struct OomCase {
    pub pod: Pod,
    pub container: String,
    pub workload: ResourceRef,
    pub restarts: i32,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub is_main: bool,
    /// Other containers of the same pod OOMKilled at (about) the same moment.
    pub co_killed: Vec<String>,
}

fn oom_termination(
    st: &k8s_openapi::api::core::v1::ContainerStatus,
) -> Option<&ContainerStateTerminated> {
    st.last_state
        .as_ref()
        .and_then(|s| s.terminated.as_ref())
        .filter(|t| t.reason.as_deref() == Some("OOMKilled"))
        .or_else(|| {
            st.state
                .as_ref()
                .and_then(|s| s.terminated.as_ref())
                .filter(|t| t.reason.as_deref() == Some("OOMKilled"))
        })
}

/// Seconds a terminated container instance lived.
fn lifetime(t: &ContainerStateTerminated) -> Option<f64> {
    let (s, f) = (t.started_at.as_ref()?.0, t.finished_at.as_ref()?.0);
    Some((f.as_second() - s.as_second()) as f64)
}

impl OomCase {
    fn spec(&self) -> Option<&Container> {
        pod::container(&self.pod, &self.container)
    }

    fn ns(&self) -> &str {
        pod::ns(&self.pod)
    }

    fn pod_name(&self) -> &str {
        name_of(&self.pod.metadata)
    }

    fn limit(&self) -> Option<f64> {
        self.spec().and_then(pod::memory_limit)
    }

    fn lifetime_secs(&self) -> Option<f64> {
        let (s, f) = (self.started_at?, self.finished_at?);
        Some((f.as_second() - s.as_second()) as f64)
    }

    fn pod_prefix(&self) -> String {
        format!("{}-", self.workload.name)
    }

    /// Compact selector naming the killed container's memory series.
    fn memory_selector(&self, pod: &str) -> String {
        format!(
            "{CONTAINER_MEMORY}{{namespace=\"{}\",pod=\"{pod}\",container=\"{}\"}}",
            self.ns(),
            self.container
        )
    }

    /// Every observed lifetime of the killed container: this pod first, then
    /// sibling pods of the same workload. Returns `(pod, points)` per lifetime.
    fn lifetimes(&self, snap: &ClusterSnapshot) -> Vec<(String, Vec<Point>)> {
        let own = metrics::container_instances(
            &snap.metrics,
            CONTAINER_MEMORY,
            self.ns(),
            self.pod_name(),
            &self.container,
        );
        if !own.is_empty() {
            return own
                .into_iter()
                .map(|seg| (self.pod_name().to_owned(), seg))
                .collect();
        }
        let prefix = self.pod_prefix();
        let mut pods: Vec<&str> = snap
            .metrics
            .iter()
            .filter(|s| {
                s.matches(
                    CONTAINER_MEMORY,
                    &[("namespace", self.ns()), ("container", &self.container)],
                )
            })
            .filter_map(|s| s.label("pod"))
            .filter(|p| p.starts_with(&prefix))
            .collect();
        pods.sort_unstable();
        pods.dedup();
        pods.into_iter()
            .flat_map(|p| {
                metrics::container_instances(
                    &snap.metrics,
                    CONTAINER_MEMORY,
                    self.ns(),
                    p,
                    &self.container,
                )
                .into_iter()
                .map(move |seg| (p.to_owned(), seg))
            })
            .collect()
    }

    /// Analysed lifetimes (pods that run at a steady state are excluded when
    /// another pod of the workload is the one dying: see `sibling_working_set`).
    fn instances(&self, snap: &ClusterSnapshot) -> (Vec<Instance>, Option<String>) {
        let lifetimes = self.lifetimes(snap);
        let selector = lifetimes.first().map(|(p, _)| self.memory_selector(p));
        let instances = lifetimes
            .iter()
            .filter_map(|(_, seg)| memshape::analyse(seg))
            .collect();
        (instances, selector)
    }

    /// All memory points of the killed container (for correlation).
    fn memory_points(&self, snap: &ClusterSnapshot) -> Vec<Point> {
        let mut pts: Vec<Point> = self
            .lifetimes(snap)
            .into_iter()
            .flat_map(|(_, s)| s)
            .collect();
        pts.sort_by(|a, b| a.0.total_cmp(&b.0));
        pts
    }

    /// Memory series for another container of the same pod.
    fn memory_of<'a>(&self, snap: &'a ClusterSnapshot, container: &str) -> Option<&'a Series> {
        metrics::find(
            &snap.metrics,
            CONTAINER_MEMORY,
            &[
                ("namespace", self.ns()),
                ("pod", self.pod_name()),
                ("container", container),
            ],
        )
    }

    /// Median working set of *other* pods of the same workload (e.g. the
    /// previous ReplicaSet still running) that are not being OOMKilled and hold
    /// a flat working set: `(pod, bytes)`.
    fn sibling_working_set(&self, snap: &ClusterSnapshot) -> Option<(String, f64)> {
        let prefix = self.pod_prefix();
        snap.metrics
            .iter()
            .filter(|s| {
                s.matches(
                    CONTAINER_MEMORY,
                    &[("namespace", self.ns()), ("container", &self.container)],
                )
            })
            .filter_map(|s| {
                let p = s.label("pod")?;
                if p == self.pod_name() || !p.starts_with(&prefix) {
                    return None;
                }
                // A sibling that is itself OOMKilled is not a healthy reference.
                let dying = snap.pod(self.ns(), p).is_some_and(|sp| {
                    pod::status(sp, &self.container).is_some_and(|st| oom_termination(st).is_some())
                });
                let values = s.values();
                // Only a long, flat series is a steady working set.
                let flat = values.len() >= 5
                    && coefficient_of_variation(&values).is_some_and(|cv| cv < 0.1);
                (!dying && flat).then(|| Some((p.to_owned(), median(&values)?)))?
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }

    /// Request-rate series for the workload (by workload or Service name, or
    /// summed over its pods).
    fn request_rate(&self, snap: &ClusterSnapshot) -> Option<Series> {
        let labels = self.pod.metadata.labels.clone().unwrap_or_default();
        let mut names = vec![self.workload.name.as_str()];
        names.extend(self.services(snap));
        metrics::request_rate(&snap.metrics, self.ns(), &names, &[self.pod_prefix()])
            .filter(|s| s.points.len() >= 2)
            .or_else(|| {
                // Some apps label by `app` only.
                labels.get("app").and_then(|app| {
                    metrics::request_rate(&snap.metrics, self.ns(), &[app.as_str()], &[])
                })
            })
    }

    /// Services selecting the pod.
    fn services<'a>(&self, snap: &'a ClusterSnapshot) -> Vec<&'a str> {
        let labels = self.pod.metadata.labels.clone().unwrap_or_default();
        snap.k8s
            .services
            .iter()
            .filter(|s| s.metadata.namespace.as_deref() == Some(self.ns()))
            .filter(|s| {
                s.spec
                    .as_ref()
                    .and_then(|sp| sp.selector.as_ref())
                    .is_some_and(|sel| !sel.is_empty() && selector::map_matches(sel, &labels))
            })
            .filter_map(|s| s.metadata.name.as_deref())
            .collect()
    }

    /// Lifetimes (seconds) of the last OOMKilled instance of this container in
    /// every pod of the workload, from container status (no metrics needed).
    fn status_lifetimes(&self, snap: &ClusterSnapshot) -> Vec<f64> {
        let mut out: Vec<f64> = pods_of(snap, &self.workload)
            .iter()
            .filter_map(|p| pod::status(p, &self.container))
            .filter_map(oom_termination)
            .filter_map(lifetime)
            .collect();
        if out.is_empty()
            && let Some(l) = self.lifetime_secs()
        {
            out.push(l);
        }
        out
    }

    /// Log lines of the killed instance: records flagged `previous`, or
    /// records timestamped within its lifetime.
    fn killed_instance_logs<'a>(&'a self, snap: &'a ClusterSnapshot) -> Vec<&'a LogRecord> {
        let all: Vec<&LogRecord> = snap
            .logs_for(self.ns(), self.pod_name(), Some(&self.container))
            .collect();
        let previous: Vec<&LogRecord> = all
            .iter()
            .copied()
            .filter(|l| l.extra.get("previous").and_then(|v| v.as_bool()) == Some(true))
            .collect();
        if !previous.is_empty() {
            return previous;
        }
        match (self.started_at, self.finished_at) {
            (Some(s), Some(f)) => all
                .into_iter()
                .filter(|l| {
                    l.ts.is_some_and(|t| {
                        t.as_second() >= s.as_second() - 1 && t.as_second() <= f.as_second() + 1
                    })
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// How the killed instance spent its life, from its logs:
    /// `Some(Some(secs))` = began serving `secs` before it was killed,
    /// `Some(None)` = logs show it still initializing (never served),
    /// `None` = logs do not say.
    fn serving_before_death(&self, snap: &ClusterSnapshot) -> Option<Option<f64>> {
        let logs = self.killed_instance_logs(snap);
        if logs.is_empty() {
            return None;
        }
        if let Some(ready) = logs.iter().find(|l| serving_re().is_match(&l.message)) {
            let secs = match (ready.ts, self.finished_at) {
                (Some(r), Some(f)) => (f.as_second() - r.as_second()).max(0) as f64,
                _ => f64::NAN,
            };
            return Some(Some(secs));
        }
        logs.iter()
            .any(|l| init_re().is_match(&l.message))
            .then_some(None)
    }
}

pub struct OomSymptom;

impl Symptom for OomSymptom {
    type Case = OomCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<OomCase> {
        let mut cases = Vec::new();
        for p in &snap.k8s.pods {
            let main = pod::main_container(p).map(str::to_owned);
            let killed: Vec<(&str, i32, &ContainerStateTerminated)> = pod::statuses(p)
                .filter_map(|st| Some((st.name.as_str(), st.restart_count, oom_termination(st)?)))
                .collect();
            let finished = |t: &ContainerStateTerminated| t.finished_at.as_ref().map(|t| t.0);
            for (name, restarts, t) in &killed {
                let together: Vec<String> = killed
                    .iter()
                    .filter(|(other, _, ot)| {
                        other != name
                            && match (finished(t), finished(ot)) {
                                (Some(a), Some(b)) => {
                                    (a.as_second() - b.as_second()).abs() <= TOGETHER_SECS
                                }
                                _ => false,
                            }
                    })
                    .map(|(o, _, _)| (*o).to_owned())
                    .collect();
                let is_main = main.as_deref() == Some(*name);
                // When the app container died together with others, report one
                // finding on the app container instead of one per container.
                if !is_main
                    && main
                        .as_deref()
                        .is_some_and(|m| together.iter().any(|o| o == m))
                {
                    continue;
                }
                cases.push(OomCase {
                    pod: p.clone(),
                    container: (*name).to_owned(),
                    workload: snap.owner_workload(p),
                    restarts: *restarts,
                    started_at: t.started_at.as_ref().map(|t| t.0),
                    finished_at: finished(t),
                    is_main,
                    co_killed: together,
                });
            }
        }
        dedupe_by(
            cases,
            |c| (c.workload.clone(), c.container.clone()),
            |c| c.restarts,
        )
    }

    fn subject(&self, case: &OomCase) -> (ResourceRef, Vec<ResourceRef>) {
        (case.workload.clone(), vec![pod::pod_ref(&case.pod)])
    }

    fn headline(&self, case: &OomCase) -> String {
        if case.co_killed.is_empty() {
            format!(
                "Container `{}` OOMKilled ({} restarts)",
                case.container, case.restarts
            )
        } else {
            format!(
                "Containers `{}`, `{}` OOMKilled together ({} restarts)",
                case.container,
                case.co_killed.join("`, `"),
                case.restarts
            )
        }
    }

    fn symptom_evidence(&self, case: &OomCase) -> Vec<Evidence> {
        let pr = pod::pod_ref(&case.pod);
        let path = pod::status_path(&case.pod, &case.container);
        let mut ev = vec![
            Evidence::field(
                &pr,
                &format!("{path}.lastState.terminated.reason"),
                "OOMKilled (exit code 137)",
            ),
            Evidence::field(&pr, &format!("{path}.restartCount"), case.restarts),
        ];
        if let Some(limit) = case.limit() {
            ev.push(Evidence::field(
                &pr,
                &format!(
                    "spec.containers[{}].resources.limits.memory",
                    case.container
                ),
                format_bytes(limit),
            ));
        }
        if let Some(l) = case.lifetime_secs() {
            ev.push(Evidence::field(
                &pr,
                &format!("{path}.lastState.terminated.startedAt -> finishedAt"),
                format!("{l:.0}s"),
            ));
        }
        for other in &case.co_killed {
            ev.push(
                Evidence::field(
                    &pr,
                    &format!(
                        "{}.lastState.terminated.reason",
                        pod::status_path(&case.pod, other)
                    ),
                    "OOMKilled",
                )
                .note(format!("`{other}` was OOMKilled at the same moment")),
            );
        }
        ev
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &OomCase) -> Option<Assessment> {
        Some(
            Assessment::new(
                RootCause::Undetermined,
                0.3,
                format!(
                    "`{}` is being OOMKilled but there is not enough evidence (memory/RPS metrics, \
                     rollout history, startup logs) to tell a leak from an undersized limit or a traffic spike.",
                    case.container
                ),
            )
            .remediation([
                "Collect container_memory_working_set_bytes and request-rate metrics (re-run with --prometheus)",
                "Compare the memory limit to observed p95 working set; check recent rollouts with `kubectl rollout history`",
            ]),
        )
    }
}

/// Shapes of the judged (non-sparse) instances, most common first.
fn dominant_shape(instances: &[Instance]) -> Option<(Shape, usize, usize)> {
    let judged: Vec<Shape> = instances
        .iter()
        .map(|i| i.shape)
        .filter(|s| *s != Shape::Sparse)
        .collect();
    let mut best: Option<(Shape, usize)> = None;
    for s in &judged {
        let n = judged.iter().filter(|x| *x == s).count();
        if best.is_none_or(|(_, bn)| n > bn) {
            best = Some((*s, n));
        }
    }
    best.map(|(s, n)| (s, n, judged.len()))
}

// ---------------------------------------------------------------------------

struct MemoryLeak;

impl Hypothesis<OomCase> for MemoryLeak {
    fn root_cause(&self) -> RootCause {
        RootCause::ApplicationMemoryLeak
    }

    fn looks_for(&self) -> &'static str {
        "Working set grows at a steady, roughly linear rate through each container lifetime \
         (no plateau, no deceleration), consistently across restarts, while request rate is \
         flat or uncorrelated. Lifetimes may be short: a fast leak still has the linear shape. \
         Without request-rate metrics the hypothesis still applies at lower confidence."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &OomCase) -> Option<Assessment> {
        if !case.is_main && case.spec().is_some_and(pod::looks_like_sidecar) {
            return Some(Assessment::ruled_out(
                RootCause::ApplicationMemoryLeak,
                format!(
                    "`{}` is a sidecar; its growth is a buffering problem, not an application leak",
                    case.container
                ),
            ));
        }
        let (instances, selector) = case.instances(snap);
        let selector = selector?;
        let steady: Vec<&Instance> = instances
            .iter()
            .filter(|i| i.shape == Shape::SteadyGrowth)
            .collect();
        let Some((dominant, dom_n, judged)) = dominant_shape(&instances) else {
            return Some(Assessment::ruled_out(
                RootCause::ApplicationMemoryLeak,
                "too few memory samples per container lifetime to see a growth pattern",
            ));
        };
        if steady.is_empty() {
            return Some(Assessment::ruled_out(
                RootCause::ApplicationMemoryLeak,
                format!(
                    "memory {} in {dom_n} of {judged} observed lifetime(s); a leak grows steadily until the limit",
                    dominant.describe()
                ),
            ));
        }
        if steady.len() * 2 < judged {
            return Some(Assessment::new(
                RootCause::ApplicationMemoryLeak,
                0.2,
                format!(
                    "only {} of {judged} lifetimes grow steadily; most {}",
                    steady.len(),
                    dominant.describe()
                ),
            ));
        }
        let best = steady
            .iter()
            .max_by(|a, b| a.duration().total_cmp(&b.duration()))
            .copied()?;
        let slopes: Vec<f64> = steady
            .iter()
            .filter_map(|i| i.fit.map(|f| f.slope))
            .collect();
        let slope = median(&slopes).unwrap_or(0.0);
        let r2 = best.fit.map_or(0.0, |f| f.r2);
        let mut conf: f64 = 0.45 + ((r2 - 0.85) * 0.5).clamp(0.0, 0.05);
        let mut evidence = vec![
            Evidence::metric(
                selector.clone(),
                format!(
                    "{} -> {} over {:.0} min (~{}, r²={r2:.2})",
                    format_bytes(best.first),
                    format_bytes(best.peak),
                    best.duration() / 60.0,
                    bytes_per_min(slope),
                ),
            )
            .note("memory grows steadily through the container lifetime, with no plateau"),
        ];
        let mut summary = format!(
            "Memory of `{}` grows at a steady ~{} through {} of {judged} observed lifetime(s) (r²={r2:.2}), \
             from {} to {}",
            case.container,
            bytes_per_min(slope),
            steady.len(),
            format_bytes(best.first),
            format_bytes(best.peak),
        );
        if steady.len() >= 2 {
            conf += 0.1;
            let durations: Vec<f64> = steady.iter().map(|i| i.duration()).collect();
            evidence.push(Evidence::metric(
                selector.clone(),
                format!(
                    "{} consecutive lifetimes show the same linear growth (median lifetime {:.0}s)",
                    steady.len(),
                    median(&durations).unwrap_or(0.0)
                ),
            ));
        }
        if steady.len() >= 4 {
            conf += 0.05;
        }
        if let Some(limit) = case.limit()
            && steady.iter().any(|i| i.peak >= 0.85 * limit)
        {
            conf += 0.1;
            summary.push_str(&format!(", right up to its {} limit,", format_bytes(limit)));
        }
        if steady.iter().all(|i| i.samples < 4) {
            // Three samples cannot tell a straight line from a fast ramp.
            conf -= 0.1;
            summary.push_str(" (few samples per lifetime, so the shape is uncertain)");
        }
        // A healthy pod of the same workload holding a *flat* working set above
        // this limit contradicts a leak: the same code does not grow there.
        if let Some(limit) = case.limit()
            && let Some((sibling, ws)) = case.sibling_working_set(snap)
            && ws > limit
        {
            conf -= 0.35;
            summary.push_str(&format!(
                ". However, sibling pod `{sibling}` holds a steady ~{} without growing, above this {} limit",
                format_bytes(ws),
                format_bytes(limit)
            ));
        }

        match case.request_rate(snap) {
            Some(rps) => {
                let values = rps.values();
                let cv = coefficient_of_variation(&values).unwrap_or(1.0);
                let corr = correlation(&case.memory_points(snap), &rps.points, 90.0);
                if cv > 0.15 && corr.unwrap_or(0.0) >= 0.6 {
                    return Some(Assessment::new(
                        RootCause::ApplicationMemoryLeak,
                        0.25,
                        "memory grows, but it tracks request rate, which fits a load-driven cause better than a leak",
                    ));
                }
                if cv <= 0.15 {
                    conf += 0.2;
                    summary.push_str(&format!(
                        " while request rate stays flat (~{:.0} rps, CV {:.0}%)",
                        mean(&values).unwrap_or(0.0),
                        cv * 100.0
                    ));
                    evidence.push(
                        Evidence::metric(
                            rps.selector(),
                            format!(
                                "flat: mean {:.1} rps, coefficient of variation {:.0}%",
                                mean(&values).unwrap_or(0.0),
                                cv * 100.0
                            ),
                        )
                        .note("memory grows while request rate is flat"),
                    );
                } else if corr.is_some_and(|c| c.abs() < 0.3) {
                    conf += 0.12;
                    summary.push_str(&format!(
                        " and does not follow request rate (r={:.2})",
                        corr.unwrap_or_default()
                    ));
                    evidence.push(
                        Evidence::metric(
                            rps.selector(),
                            format!(
                                "varies (CV {:.0}%) but memory does not follow it (r={:.2})",
                                cv * 100.0,
                                corr.unwrap_or_default()
                            ),
                        )
                        .note("memory growth is independent of load"),
                    );
                } else {
                    conf -= 0.05;
                }
            }
            None => {
                summary.push_str(
                    ". No request-rate metric was found, so independence from load could not be checked \
                     (confidence reduced)",
                );
                evidence.push(Evidence::metric(
                    "request rate",
                    "not available (no http request counter for this workload)",
                ));
            }
        }
        let logs = log_evidence(
            snap.logs_for(case.ns(), case.pod_name(), Some(&case.container)),
            regex!(r"(?i)(cache size|cache entries|heap|gc pause|allocat|retained|leak)"),
            3,
        );
        if !logs.is_empty() {
            conf += 0.03;
            evidence.extend(logs);
        }
        summary.push_str(
            ". Growth at a constant rate with no plateau points to a leak (e.g. an unbounded in-process cache) — \
             a bigger limit only delays the next OOMKill.",
        );

        Some(
            Assessment::new(RootCause::ApplicationMemoryLeak, conf, summary)
                .evidence(evidence)
                .remediation([
                    "Capture a heap profile from a pod near its limit (pprof, jmap/JFR, tracemalloc, heapdump) and fix the leak",
                    "Bound in-process caches (max entries + TTL/LRU eviction)",
                    "Short-term: raise the limit to buy time and alert when working set > 80% of the limit",
                    "Do not just raise the limit: the growth rate stays the same, only the crash interval changes",
                ])
                .docs([DOC_MEMORY]),
        )
    }
}

// ---------------------------------------------------------------------------

struct LimitTooLow;

impl LimitTooLow {
    /// `(current revision, previous revision, current limit, previous limit,
    /// rollout time)` when the newest ReplicaSet lowered the memory limit.
    fn limit_change(
        snap: &ClusterSnapshot,
        case: &OomCase,
    ) -> Option<(u64, u64, f64, f64, Option<Timestamp>)> {
        if case.workload.kind != "Deployment" {
            return None;
        }
        let sets = snap.replica_sets_of(case.ns(), &case.workload.name);
        let limit_of = |rs: &k8s_openapi::api::apps::v1::ReplicaSet| {
            rs.spec
                .as_ref()?
                .template
                .as_ref()?
                .spec
                .as_ref()?
                .containers
                .iter()
                .find(|c| c.name == case.container)
                .and_then(pod::memory_limit)
        };
        let current = sets.first()?;
        let cur_limit = limit_of(current)?;
        let prev = sets
            .iter()
            .skip(1)
            .find(|rs| limit_of(rs).is_some_and(|l| l != cur_limit))?;
        let prev_limit = limit_of(prev)?;
        (prev_limit > cur_limit).then(|| {
            (
                revision(&current.metadata),
                revision(&prev.metadata),
                cur_limit,
                prev_limit,
                current.metadata.creation_timestamp.as_ref().map(|t| t.0),
            )
        })
    }
}

impl Hypothesis<OomCase> for LimitTooLow {
    fn root_cause(&self) -> RootCause {
        RootCause::MemoryLimitTooLow
    }

    fn looks_for(&self) -> &'static str {
        "Any of: a rollout lowered resources.limits.memory; memory ramps up and plateaus at or \
         near the limit with no further growth; the container is OOMKilled seconds after start \
         while still initializing (logs show no 'listening/ready' line); every instance dies at \
         about the same uptime without a growth phase; every container of the pod is killed \
         together; healthy sibling pods run above the limit."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &OomCase) -> Option<Assessment> {
        let limit = case.limit()?;
        let mut conf: f64 = 0.0;
        let mut evidence = Vec::new();
        let mut summary: Vec<String> = Vec::new();
        let raise = |conf: &mut f64, base: f64, inc: f64| {
            *conf = if *conf > 0.0 { *conf + inc } else { base };
        };

        if let Some((cur_rev, prev_rev, cur, prev, rolled_at)) = Self::limit_change(snap, case) {
            conf = 0.6;
            summary.push(format!(
                "Revision {cur_rev} of {} lowered the `{}` memory limit from {} to {}.",
                case.workload,
                case.container,
                format_bytes(prev),
                format_bytes(cur)
            ));
            evidence.push(
                Evidence::field(
                    &case.workload,
                    &format!(
                        "replicaset revision {prev_rev} -> {cur_rev}: spec.template.spec.containers[{}].resources.limits.memory",
                        case.container
                    ),
                    format!("{} -> {}", format_bytes(prev), format_bytes(cur)),
                )
                .note("memory limit was lowered by the latest rollout"),
            );
            let first_oom = pods_of(snap, &case.workload)
                .iter()
                .flat_map(|p| pod::statuses(p))
                .filter_map(oom_termination)
                .filter_map(|t| t.finished_at.as_ref().map(|t| t.0))
                .min()
                .or(case.finished_at);
            if let (Some(rolled), Some(oom)) = (rolled_at, first_oom) {
                let mins = minutes_between(rolled, oom);
                if (0.0..=360.0).contains(&mins) {
                    conf += 0.1;
                    evidence.push(Evidence::field(
                        &case.workload,
                        "rollout -> first OOMKill",
                        format!("{mins:.0} min after the rollout at {rolled}"),
                    ));
                }
            }
        }

        // Shape: the working set fills up right after start and stays there.
        let (instances, selector) = case.instances(snap);
        let fills: Vec<&Instance> = instances
            .iter()
            .filter(|i| matches!(i.shape, Shape::RampPlateau | Shape::Saturating))
            .filter(|i| i.peak >= 0.85 * limit)
            .filter(|i| i.t90_secs <= (i.duration() / 3.0).max(90.0))
            .collect();
        let steady = instances
            .iter()
            .filter(|i| i.shape == Shape::SteadyGrowth)
            .count();
        let judged = instances
            .iter()
            .filter(|i| i.shape != Shape::Sparse)
            .count();
        if let (false, Some(sel)) = (fills.is_empty(), selector.as_ref()) {
            raise(&mut conf, 0.55, 0.2);
            let t90: Vec<f64> = fills.iter().map(|i| i.t90_secs).collect();
            let peaks: Vec<f64> = fills.iter().map(|i| i.peak).collect();
            evidence.push(
                Evidence::metric(
                    sel.clone(),
                    format!(
                        "reaches {} ({:.0}% of the {} limit) {:.0}s after start, then stops growing, in {} of {judged} lifetimes",
                        format_bytes(median(&peaks).unwrap_or_default()),
                        100.0 * median(&peaks).unwrap_or_default() / limit,
                        format_bytes(limit),
                        median(&t90).unwrap_or_default(),
                        fills.len()
                    ),
                )
                .note("memory plateaus near the limit right after startup, with no growth phase"),
            );
            summary.push(if summary.is_empty() {
                format!(
                    "`{}` fills its {} limit right after start and plateaus there, so the limit is below the normal working set.",
                    case.container,
                    format_bytes(limit)
                )
            } else {
                "Memory plateaus at the new limit right after startup: the steady-state working set no longer fits.".to_owned()
            });
        }

        // Time-to-OOM from container status: dead within seconds of starting.
        let lifetimes = case.status_lifetimes(snap);
        let serving = case.serving_before_death(snap);
        let mut served_then_died = false;
        if let Some(med) = median(&lifetimes)
            && med <= FAST_OOM_SECS
        {
            raise(&mut conf, 0.5, 0.1);
            evidence.push(
                Evidence::field(
                    &pod::pod_ref(&case.pod),
                    &format!(
                        "{}.lastState.terminated.startedAt -> finishedAt",
                        pod::status_path(&case.pod, &case.container)
                    ),
                    format!(
                        "OOMKilled {med:.0}s after start ({} instance(s) observed)",
                        lifetimes.len()
                    ),
                )
                .note("killed within seconds of starting: no time for a leak to accumulate"),
            );
            match serving {
                Some(None) => {
                    conf += 0.1;
                    summary.push(format!(
                        "`{}` is OOMKilled {med:.0}s after start, while its logs still show it initializing: \
                         the startup working set does not fit in {}.",
                        case.container,
                        format_bytes(limit)
                    ));
                    evidence.extend(
                        log_evidence(case.killed_instance_logs(snap).into_iter(), init_re(), 2)
                            .into_iter()
                            .map(|e| e.note("last lines before the kill are startup steps")),
                    );
                }
                Some(Some(secs)) => {
                    served_then_died = true;
                    conf -= 0.25;
                    summary.push(format!(
                        "It is killed {secs:.0}s after it started serving, which points at load rather than the startup working set."
                    ));
                }
                None => summary.push(format!(
                    "`{}` is OOMKilled {med:.0}s after start, before a steady state.",
                    case.container
                )),
            }
            if lifetimes.len() >= 2 {
                let spread = lifetimes.iter().copied().fold(0.0_f64, f64::max)
                    - lifetimes.iter().copied().fold(f64::INFINITY, f64::min);
                if spread <= 10.0 {
                    conf += 0.05;
                    evidence.push(Evidence::field(
                        &case.workload,
                        "pods[*].lastState.terminated (OOMKilled)",
                        format!(
                            "{} pods all died {:.0}-{:.0}s after start",
                            lifetimes.len(),
                            lifetimes.iter().copied().fold(f64::INFINITY, f64::min),
                            lifetimes.iter().copied().fold(0.0_f64, f64::max)
                        ),
                    ));
                }
            }
        }

        // Every instance dies at the same uptime *without* a growth phase.
        let complete: &[Instance] = if instances.len() > 3 {
            &instances[..instances.len() - 1]
        } else {
            &instances
        };
        if steady == 0
            && conf > 0.0
            && let (Some(cv), Some(sel)) = (memshape::duration_cv(complete), selector.as_ref())
            && cv < 0.2
        {
            conf += 0.05;
            evidence.push(Evidence::metric(
                sel.clone(),
                format!(
                    "{} lifetimes of near-identical length (CV {:.0}%)",
                    complete.len(),
                    cv * 100.0
                ),
            ));
        }

        if !case.co_killed.is_empty() && conf > 0.0 && !served_then_died {
            conf += 0.1;
            summary.push(format!(
                "Every container of the pod (`{}`, `{}`) is OOMKilled at the same moment, so it is the \
                 pod's memory budget, not one sidecar, that is too small.",
                case.container,
                case.co_killed.join("`, `")
            ));
        }

        // Healthy siblings (e.g. the previous ReplicaSet) show the real working set.
        if let Some((sibling, ws)) = case.sibling_working_set(snap)
            && ws > limit
        {
            raise(&mut conf, 0.45, 0.1);
            evidence.push(
                Evidence::metric(
                    format!(
                        "{CONTAINER_MEMORY}{{pod=\"{sibling}\",container=\"{}\"}}",
                        case.container
                    ),
                    format!("steady working set ~{} (median)", format_bytes(ws)),
                )
                .note(format!(
                    "normal working set is above the {} limit",
                    format_bytes(limit)
                )),
            );
            summary.push(format!(
                "Pods of the previous revision run at a steady ~{}.",
                format_bytes(ws)
            ));
        }

        // Steady growth through each lifetime contradicts a fixed working set.
        if steady > 0
            && steady * 2 >= judged
            && fills.is_empty()
            && Self::limit_change(snap, case).is_none()
        {
            return Some(Assessment::ruled_out(
                RootCause::MemoryLimitTooLow,
                format!(
                    "memory grows steadily through {steady} of {judged} lifetimes instead of plateauing at a working set"
                ),
            ));
        }

        if conf <= 0.0 {
            let checked = selector.is_some() || case.workload.kind == "Deployment";
            return checked.then(|| {
                Assessment::ruled_out(
                    RootCause::MemoryLimitTooLow,
                    "no rollout lowered the memory limit, usage does not plateau at the limit, and the container is not killed during startup",
                )
            });
        }
        Some(
            Assessment::new(RootCause::MemoryLimitTooLow, conf.max(0.05), summary.join(" "))
                .evidence(evidence)
                .remediation([
                    "Raise the memory limit above the observed working set (p95 + headroom) and set requests to the typical usage",
                    "If a values change lowered it, roll back (`kubectl rollout undo` / revert the Helm values)",
                    "Add a policy check that rejects memory limits below observed p95 usage",
                ])
                .docs([DOC_MEMORY]),
        )
    }
}

// ---------------------------------------------------------------------------

struct TrafficSpike;

impl TrafficSpike {
    /// HPA evidence shared by both paths: `(confidence bonus, summary, evidence)`.
    fn hpa(snap: &ClusterSnapshot, case: &OomCase) -> (f64, String, Vec<Evidence>) {
        let mut conf = 0.0;
        let mut summary = String::new();
        let mut evidence = Vec::new();
        match snap.hpa_for(&case.workload.kind, case.ns(), &case.workload.name) {
            Some(hpa) => {
                let Some(spec) = hpa.spec.as_ref() else {
                    return (conf, summary, evidence);
                };
                let resources: Vec<String> = spec
                    .metrics
                    .iter()
                    .flatten()
                    .map(|m| match (&m.resource, &m.container_resource) {
                        (Some(r), _) => r.name.clone(),
                        (_, Some(r)) => r.name.clone(),
                        _ => m.type_.to_ascii_lowercase(),
                    })
                    .collect();
                let cpu_only = resources.is_empty() || resources.iter().all(|r| r == "cpu");
                let hpa_ref = ResourceRef::namespaced(
                    "HorizontalPodAutoscaler",
                    case.ns(),
                    name_of(&hpa.metadata),
                );
                if cpu_only {
                    conf += 0.1;
                    summary.push_str(
                        " The HPA scales on CPU only, so it did not add replicas for a memory-bound burst.",
                    );
                    evidence.push(
                        Evidence::field(
                            &hpa_ref,
                            "spec.metrics[*].resource.name",
                            if resources.is_empty() {
                                "<none> (defaults to cpu)".to_owned()
                            } else {
                                resources.join(",")
                            },
                        )
                        .note("HPA configured on CPU only"),
                    );
                }
                let current = hpa.status.as_ref().and_then(|s| s.current_replicas);
                if current.is_some_and(|c| c >= spec.max_replicas) {
                    conf += 0.05;
                    evidence.push(Evidence::field(
                        &hpa_ref,
                        "status.currentReplicas",
                        format!("{} (= maxReplicas)", current.unwrap_or_default()),
                    ));
                }
            }
            None => {
                conf += 0.05;
                summary.push_str(" There is no HPA, so replicas stayed fixed during the burst.");
            }
        }
        (conf, summary, evidence)
    }

    fn remediation(a: Assessment) -> Assessment {
        a.remediation([
            "Scale on the signal that actually saturates: add memory or requests-per-second (custom/external metric) to the HPA",
            "Raise the memory limit to cover per-request memory at peak load",
            "Add backpressure: request-size limits, concurrency limits or load shedding",
        ])
        .docs([DOC_HPA, DOC_MEMORY])
    }

    /// No request-rate metric: the instance OOMs right after it starts
    /// serving, from a working set well below the limit.
    fn without_rps(snap: &ClusterSnapshot, case: &OomCase) -> Option<Assessment> {
        let limit = case.limit()?;
        let Some(Some(serving_secs)) = case.serving_before_death(snap) else {
            return None;
        };
        let lifetimes = case.status_lifetimes(snap);
        let med = median(&lifetimes)?;
        if med > 120.0 || !(serving_secs <= FAST_OOM_SECS || serving_secs.is_nan()) {
            return None;
        }
        if case.services(snap).is_empty() {
            return None;
        }
        // The last memory sample before death, if any, must be far from the limit.
        let (instances, selector) = case.instances(snap);
        let last_seen = instances.iter().map(|i| i.last).fold(0.0_f64, f64::max);
        if last_seen > 0.6 * limit {
            return None;
        }
        let mut conf = 0.4;
        let mut evidence = vec![
            Evidence::field(
                &pod::pod_ref(&case.pod),
                &format!(
                    "{}.lastState.terminated",
                    pod::status_path(&case.pod, &case.container)
                ),
                format!(
                    "OOMKilled {med:.0}s after start, {serving_secs:.0}s after it began serving"
                ),
            )
            .note("killed right after it started accepting traffic, not during startup"),
        ];
        evidence.extend(log_evidence(
            case.killed_instance_logs(snap).into_iter(),
            serving_re(),
            1,
        ));
        if let (Some(sel), true) = (selector, last_seen > 0.0) {
            evidence.push(
                Evidence::metric(
                    sel,
                    format!(
                        "last sample before the kill {} ({:.0}% of the {} limit)",
                        format_bytes(last_seen),
                        100.0 * last_seen / limit,
                        format_bytes(limit)
                    ),
                )
                .note("the steady working set fits; something allocated a burst"),
            );
        }
        let mut summary = format!(
            "`{}` starts fine (memory {} of a {} limit) and is OOMKilled {serving_secs:.0}s after it begins \
             serving. A working set that fits at startup and explodes as soon as traffic arrives points at \
             per-request memory under load. No request-rate metric was found, so the burst itself could not \
             be measured (confidence reduced).",
            case.container,
            if last_seen > 0.0 {
                format_bytes(last_seen)
            } else {
                "unknown".to_owned()
            },
            format_bytes(limit)
        );
        let (bonus, hpa_summary, hpa_ev) = Self::hpa(snap, case);
        conf += bonus;
        summary.push_str(&hpa_summary);
        evidence.extend(hpa_ev);
        Some(Self::remediation(
            Assessment::new(RootCause::TrafficSpike, conf, summary).evidence(evidence),
        ))
    }
}

impl Hypothesis<OomCase> for TrafficSpike {
    fn root_cause(&self) -> RootCause {
        RootCause::TrafficSpike
    }

    fn looks_for(&self) -> &'static str {
        "Request rate spiked (peak >= 2x median) and memory moves with it (correlation >= 0.6); \
         or, without request metrics, the instance is OOMKilled right after it starts serving \
         while its memory was well below the limit; the HPA scales on CPU only or is at maxReplicas."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &OomCase) -> Option<Assessment> {
        let Some(rps) = case.request_rate(snap) else {
            return Self::without_rps(snap, case);
        };
        let mem = case.memory_points(snap);
        if mem.is_empty() {
            return Self::without_rps(snap, case);
        }
        let values = rps.values();
        let spike = peak_to_median(&values)?;
        if spike < 2.0 {
            return Some(Assessment::ruled_out(
                RootCause::TrafficSpike,
                format!("request rate has no spike (peak {spike:.1}x median)"),
            ));
        }
        let corr = correlation(&mem, &rps.points, 90.0).unwrap_or(0.0);
        if corr < 0.6 {
            return Some(Assessment::new(
                RootCause::TrafficSpike,
                0.3,
                format!(
                    "Request rate spiked ({spike:.1}x median) but memory does not follow it (r={corr:.2})."
                ),
            ));
        }
        let mut conf = 0.55 + 0.2 * ((corr - 0.6) / 0.3).min(1.0);
        if spike >= 3.0 {
            conf += 0.05;
        }
        let selector = case
            .lifetimes(snap)
            .first()
            .map(|(p, _)| case.memory_selector(p))
            .unwrap_or_else(|| CONTAINER_MEMORY.to_owned());
        let mut evidence = vec![
            Evidence::metric(
                rps.selector(),
                format!(
                    "peak {:.0} rps vs median {:.0} rps ({spike:.1}x)",
                    max(&values).unwrap_or(0.0),
                    median(&values).unwrap_or(0.0)
                ),
            )
            .note("request rate spiked"),
            Evidence::metric(
                selector,
                format!("correlation with request rate r={corr:.2}"),
            )
            .note("memory rises in step with request rate"),
        ];
        let mut summary = format!(
            "Request rate jumped to {spike:.1}x its median and `{}` memory rose in step with it (r={corr:.2}) until the limit.",
            case.container
        );
        let (bonus, hpa_summary, hpa_ev) = Self::hpa(snap, case);
        conf += bonus;
        summary.push_str(&hpa_summary);
        evidence.extend(hpa_ev);
        Some(Self::remediation(
            Assessment::new(RootCause::TrafficSpike, conf, summary).evidence(evidence),
        ))
    }
}

// ---------------------------------------------------------------------------

struct SidecarBloat;

impl Hypothesis<OomCase> for SidecarBloat {
    fn root_cause(&self) -> RootCause {
        RootCause::SidecarMemoryBloat
    }

    fn looks_for(&self) -> &'static str {
        "Only the sidecar (log shipper, proxy, agent) is OOMKilled while the app container is \
         alive and flat, or the sidecar's memory grows while the app's stays flat. Not when \
         every container of the pod is killed together."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &OomCase) -> Option<Assessment> {
        if !case.co_killed.is_empty() {
            return Some(Assessment::ruled_out(
                RootCause::SidecarMemoryBloat,
                format!(
                    "every container (`{}`, `{}`) was OOMKilled at the same moment; sidecar bloat needs the sidecar to die alone",
                    case.container,
                    case.co_killed.join("`, `")
                ),
            ));
        }
        if case.is_main {
            let containers = pod::spec(&case.pod).map_or(0, |s| s.containers.len());
            return (containers > 1).then(|| {
                Assessment::ruled_out(
                    RootCause::SidecarMemoryBloat,
                    format!(
                        "the OOMKilled container `{}` is the main application container",
                        case.container
                    ),
                )
            });
        }
        let c = case.spec()?;
        let main = pod::main_container(&case.pod)?.to_owned();
        let pr = pod::pod_ref(&case.pod);
        // The app container being OOMKilled too (at another time) means this is
        // not sidecar-specific.
        if pod::status(&case.pod, &main).is_some_and(|st| oom_termination(st).is_some()) {
            return Some(Assessment::new(
                RootCause::SidecarMemoryBloat,
                0.25,
                format!(
                    "`{}` is OOMKilled, but so is the app container `{main}`: the pod as a whole lacks memory",
                    case.container
                ),
            ));
        }
        let mut conf: f64 = 0.6;
        let mut evidence = vec![
            Evidence::field(
                &pr,
                &format!("{}.name", pod::status_path(&case.pod, &case.container)),
                format!(
                    "{} (image {})",
                    case.container,
                    c.image.as_deref().unwrap_or("?")
                ),
            )
            .note(format!(
                "OOMKilled container is the sidecar `{}`, not the app container `{main}`",
                case.container
            )),
        ];
        if pod::looks_like_sidecar(c) {
            conf += 0.15;
        }
        if let Some(st) = pod::status(&case.pod, &main)
            && st.restart_count == 0
        {
            conf += 0.1;
            evidence.push(Evidence::field(
                &pr,
                &format!("{}.restartCount", pod::status_path(&case.pod, &main)),
                "0",
            ));
        }
        if let Some(app_mem) = case.memory_of(snap, &main) {
            let cv = coefficient_of_variation(&app_mem.values()).unwrap_or(1.0);
            if cv < 0.1 {
                conf += 0.05;
                evidence.push(
                    Evidence::metric(app_mem.selector(), format!("flat (CV {:.0}%)", cv * 100.0))
                        .note("app container memory is flat"),
                );
            }
        }
        let side = case.memory_points(snap);
        if let Some(fit) = linear_fit(&side)
            && fit.slope > 0.0
        {
            evidence.push(Evidence::metric(
                case.memory_selector(case.pod_name()),
                format!("growing {}", bytes_per_min(fit.slope)),
            ));
        }
        let logs = log_evidence(
            snap.logs_for(case.ns(), case.pod_name(), Some(&case.container)),
            regex!(r"(?i)(buffer|retry|backpressure|chunk|flush|timed? ?out|slow)"),
            3,
        );
        if !logs.is_empty() {
            conf += 0.08;
            evidence.extend(logs);
        }
        let summary = format!(
            "The container being OOMKilled is the sidecar `{}`, not the application (`{main}`). \
             Sidecars that buffer in memory (log shippers, proxies) grow without bound when their \
             destination is slow or unreachable.",
            case.container
        );
        Some(
            Assessment::new(RootCause::SidecarMemoryBloat, conf, summary)
                .evidence(evidence)
                .remediation([
                    "Bound the sidecar's in-memory buffer (e.g. Fluent Bit `Mem_Buf_Limit`) and enable filesystem buffering",
                    "Give the sidecar its own realistic memory request/limit",
                    "Investigate the sidecar's destination latency/availability (the real trigger)",
                ])
                .docs([DOC_SIDECAR]),
        )
    }
}

#[cfg(test)]
mod tests;
