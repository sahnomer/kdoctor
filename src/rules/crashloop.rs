//! `crashloop-backoff`: a container keeps restarting. Why?
//!
//! | Hypothesis          | Distinguishing evidence                                          |
//! |---------------------|------------------------------------------------------------------|
//! | missing config      | `CreateContainerConfigError`, `secret "x" not found`, env errors |
//! | liveness too strict | `Liveness probe failed` + `Killing`, no startupProbe, slow start |
//! | liveness checks dep | probe target/logs name a dependency; established replicas all    |
//! |                     | restart together; probe answers 5xx; dependency failed meanwhile |
//! | arch mismatch       | `exec format error`; node arch vs image                         |
//! | invalid command     | exit 126/127, `executable file not found in $PATH`              |
//!
//! OOMKilled restarts are excluded here; `oom-killed` owns them.

use k8s_openapi::api::core::v1::{Container, Pod};

use super::common::{dedupe_by, event_evidence, log_evidence, pod_events, regex, similar};
use crate::analysis::pod;
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::{ClusterSnapshot, labels, name_of};

const DOC_DEBUG: &str = "https://kubernetes.io/docs/tasks/debug/debug-application/debug-pods/";
const DOC_PROBES: &str = "https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/";
const DOC_SECRETS: &str = "https://kubernetes.io/docs/concepts/configuration/secret/";

const RESTARTING_REASONS: &[&str] = &[
    "CrashLoopBackOff",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

pub fn rule() -> DifferentialRule<CrashSymptom> {
    let meta = RuleMeta::new(
        "crashloop-backoff",
        "Container restarting (CrashLoopBackOff)",
        Severity::High,
        Category::Reliability,
    )
    .describe(
        "Detects containers in CrashLoopBackOff / CreateContainerConfigError (excluding \
         OOMKills) and discriminates missing Secrets/ConfigMaps/env, liveness probes that kill \
         a slow start, CPU architecture mismatches and invalid commands using container \
         state, events, probe configuration and logs.",
    )
    .docs([DOC_DEBUG]);
    DifferentialRule::new(meta, CrashSymptom)
        .with(MissingConfig)
        .with(LivenessTooAggressive)
        .with(LivenessChecksDependency)
        .with(ArchMismatch)
        .with(InvalidCommand)
}

#[derive(Debug, Clone)]
pub struct CrashCase {
    pub pod: Pod,
    pub container: String,
    pub workload: ResourceRef,
    pub restarts: i32,
    pub waiting_reason: Option<String>,
    pub waiting_message: Option<String>,
    pub exit_code: Option<i32>,
    pub term_reason: Option<String>,
    pub term_message: Option<String>,
}

impl CrashCase {
    fn spec(&self) -> Option<&Container> {
        pod::container(&self.pod, &self.container)
    }

    fn ns(&self) -> &str {
        pod::ns(&self.pod)
    }

    /// All free-text status messages for the container.
    fn messages(&self) -> impl Iterator<Item = &str> {
        self.waiting_message
            .as_deref()
            .into_iter()
            .chain(self.term_message.as_deref())
    }
}

pub struct CrashSymptom;

impl Symptom for CrashSymptom {
    type Case = CrashCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<CrashCase> {
        let mut cases = Vec::new();
        for p in &snap.k8s.pods {
            for st in pod::statuses(p) {
                let waiting = st.state.as_ref().and_then(|s| s.waiting.as_ref());
                let last = st.last_state.as_ref().and_then(|s| s.terminated.as_ref());
                if last.is_some_and(|t| t.reason.as_deref() == Some("OOMKilled")) {
                    continue;
                }
                let waiting_hit = waiting
                    .and_then(|w| w.reason.as_deref())
                    .is_some_and(|r| RESTARTING_REASONS.contains(&r));
                let restart_hit = st.restart_count >= 3 && last.is_some_and(|t| t.exit_code != 0);
                // Liveness kills are a restart symptom even at a low count:
                // a dependency outage restarts every replica a couple of times
                // and then they recover.
                let liveness_hit = st.restart_count >= 2
                    && last.is_some_and(|t| t.exit_code != 0)
                    && !pod_events(
                        snap,
                        p,
                        regex!(r"(?i)(liveness probe failed|failed liveness probe)"),
                    )
                    .is_empty();
                if !(waiting_hit || restart_hit || liveness_hit) {
                    continue;
                }
                cases.push(CrashCase {
                    pod: p.clone(),
                    container: st.name.clone(),
                    workload: snap.owner_workload(p),
                    restarts: st.restart_count,
                    waiting_reason: waiting.and_then(|w| w.reason.clone()),
                    waiting_message: waiting.and_then(|w| w.message.clone()),
                    exit_code: last.map(|t| t.exit_code),
                    term_reason: last.and_then(|t| t.reason.clone()),
                    term_message: last.and_then(|t| t.message.clone()),
                });
            }
        }
        dedupe_by(
            cases,
            |c| (c.workload.clone(), c.container.clone()),
            |c| c.restarts,
        )
    }

    fn subject(&self, case: &CrashCase) -> (ResourceRef, Vec<ResourceRef>) {
        (case.workload.clone(), vec![pod::pod_ref(&case.pod)])
    }

    fn headline(&self, case: &CrashCase) -> String {
        match case.waiting_reason.as_deref() {
            Some(r) if r != "CrashLoopBackOff" => {
                format!("Container `{}` cannot start ({r})", case.container)
            }
            _ => format!(
                "Container `{}` in CrashLoopBackOff ({} restarts)",
                case.container, case.restarts
            ),
        }
    }

    fn symptom_evidence(&self, case: &CrashCase) -> Vec<Evidence> {
        let pr = pod::pod_ref(&case.pod);
        let path = pod::status_path(&case.pod, &case.container);
        let mut ev = Vec::new();
        if let Some(r) = &case.waiting_reason {
            let v = match &case.waiting_message {
                Some(m) => format!("{r}: {m}"),
                None => r.clone(),
            };
            ev.push(Evidence::field(&pr, &format!("{path}.state.waiting"), v));
        }
        if let Some(code) = case.exit_code {
            ev.push(Evidence::field(
                &pr,
                &format!("{path}.lastState.terminated"),
                format!(
                    "exitCode {code}{}",
                    case.term_reason
                        .as_ref()
                        .map(|r| format!(", reason {r}"))
                        .unwrap_or_default()
                ),
            ));
        }
        ev
    }

    fn fallback(&self, snap: &ClusterSnapshot, case: &CrashCase) -> Option<Assessment> {
        let logs = log_evidence(
            snap.logs_for(
                case.ns(),
                name_of(&case.pod.metadata),
                Some(&case.container),
            ),
            regex!(r"(?i)(error|exception|panic|fatal|traceback)"),
            3,
        );
        let conf = if logs.is_empty() { 0.35 } else { 0.45 };
        Some(
            Assessment::new(
                RootCause::ApplicationCrash,
                conf,
                format!(
                    "`{}` exits on its own{}; no configuration, probe, architecture or command problem was found, so the application itself is failing.",
                    case.container,
                    case.exit_code.map(|c| format!(" (exit code {c})")).unwrap_or_default()
                ),
            )
            .evidence(logs)
            .remediation([
                "Read the crashed instance's logs: `kubectl logs <pod> -c <container> --previous`",
                "Check recent image/config changes and roll back if the crash started with a rollout",
            ]),
        )
    }
}

// ---------------------------------------------------------------------------

struct MissingConfig;

/// A Secret/ConfigMap reference that does not resolve.
struct MissingRef {
    kind: &'static str,
    name: String,
    path: String,
    optional: bool,
}

impl MissingConfig {
    /// Secret/ConfigMap references that do not exist in the snapshot. Optional
    /// references are included: `optional: true` on a ref the app actually
    /// needs turns a loud CreateContainerConfigError into a silent crash.
    fn missing_refs(snap: &ClusterSnapshot, case: &CrashCase) -> Vec<MissingRef> {
        let Some(c) = case.spec() else {
            return Vec::new();
        };
        let ns = case.ns();
        let mut out = Vec::new();
        let mut check = |kind: &'static str, name: &str, optional: Option<bool>, path: String| {
            if !snap.has_kind(kind) {
                return; // Not collected: absence means nothing.
            }
            let exists = match kind {
                "Secret" => snap.secret_exists(ns, name),
                _ => snap.config_map_exists(ns, name),
            };
            if !exists {
                out.push(MissingRef {
                    kind,
                    name: name.to_owned(),
                    path,
                    optional: optional == Some(true),
                });
            }
        };
        for (i, env) in c.env.iter().flatten().enumerate() {
            if let Some(src) = &env.value_from {
                if let Some(s) = &src.secret_key_ref {
                    check(
                        "Secret",
                        &s.name,
                        s.optional,
                        format!("env[{i}].valueFrom.secretKeyRef"),
                    );
                }
                if let Some(s) = &src.config_map_key_ref {
                    check(
                        "ConfigMap",
                        &s.name,
                        s.optional,
                        format!("env[{i}].valueFrom.configMapKeyRef"),
                    );
                }
            }
        }
        for (i, src) in c.env_from.iter().flatten().enumerate() {
            if let Some(s) = &src.secret_ref {
                check(
                    "Secret",
                    &s.name,
                    s.optional,
                    format!("envFrom[{i}].secretRef"),
                );
            }
            if let Some(s) = &src.config_map_ref {
                check(
                    "ConfigMap",
                    &s.name,
                    s.optional,
                    format!("envFrom[{i}].configMapRef"),
                );
            }
        }
        out
    }

    /// An existing object of the same kind with a similar name (typo detection).
    fn near_miss<'a>(snap: &'a ClusterSnapshot, ns: &str, r: &MissingRef) -> Option<&'a str> {
        let names: Vec<&str> = match r.kind {
            "Secret" => snap
                .k8s
                .secrets
                .iter()
                .filter(|s| s.metadata.namespace.as_deref() == Some(ns))
                .map(|s| name_of(&s.metadata))
                .collect(),
            _ => snap
                .k8s
                .config_maps
                .iter()
                .filter(|s| s.metadata.namespace.as_deref() == Some(ns))
                .map(|s| name_of(&s.metadata))
                .collect(),
        };
        names.into_iter().find(|n| similar(n, &r.name))
    }
}

impl Hypothesis<CrashCase> for MissingConfig {
    fn root_cause(&self) -> RootCause {
        RootCause::MissingSecretOrConfig
    }

    fn looks_for(&self) -> &'static str {
        "CreateContainerConfigError with `secret \"x\" not found` / `couldn't find key`, env or \
         envFrom references to Secrets/ConfigMaps that do not exist (including `optional: true` \
         refs with a near-miss name), or startup logs about a missing required environment variable."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &CrashCase) -> Option<Assessment> {
        let explicit_re = regex!(
            r#"(?i)((secret|configmap)s? "?([\w.-]+)"? not found|couldn't find key \S+ in (Secret|ConfigMap) \S+)"#
        );
        // Each independent signal: (base confidence, description).
        let mut signals: Vec<(f64, String)> = Vec::new();
        let mut evidence = Vec::new();

        if let Some(m) = case.messages().find(|m| explicit_re.is_match(m)) {
            signals.push((0.92, m.to_owned()));
        }
        if let Some((reason, msg, count, _)) =
            pod_events(snap, &case.pod, explicit_re).into_iter().next()
        {
            evidence.push(event_evidence(&case.pod, reason, msg, count));
            signals.push((0.9, msg.to_owned()));
        }
        let pr = pod::pod_ref(&case.pod);
        let mut near_misses = Vec::new();
        for r in Self::missing_refs(snap, case) {
            let near = Self::near_miss(snap, case.ns(), &r);
            let mut note = format!(
                "{} {} does not exist in namespace {}",
                r.kind,
                r.name,
                case.ns()
            );
            if r.optional {
                note.push_str(" (marked optional, so the pod starts without it)");
            }
            if let Some(n) = near {
                note.push_str(&format!("; {} `{n}` does exist", r.kind));
                near_misses.push((r.name.clone(), n.to_owned()));
            }
            evidence.push(
                Evidence::field(
                    &pr,
                    &format!("spec.containers[{}].{}", case.container, r.path),
                    format!("{} `{}`", r.kind, r.name),
                )
                .note(note),
            );
            signals.push((
                if r.optional { 0.55 } else { 0.75 },
                format!(
                    "{} `{}` referenced by {} does not exist",
                    r.kind, r.name, r.path
                ),
            ));
        }
        let logs = log_evidence(
            snap.logs_for(
                case.ns(),
                name_of(&case.pod.metadata),
                Some(&case.container),
            ),
            regex!(
                r"(?i)((env(ironment)? var(iable)?|config(uration)?( key| value)?)\b.{0,60}\b(not set|missing|required|undefined|is empty)|missing required (env|config)|KeyError: '[A-Z0-9_]+'|required key \S+ missing)"
            ),
            3,
        );
        if let Some(first) = logs.first() {
            signals.push((0.65, first.value.clone()));
            evidence.extend(logs);
        }
        signals.sort_by(|a, b| b.0.total_cmp(&a.0));
        let (base, _) = signals.first()?.clone();
        // Corroboration: every additional independent signal adds a little.
        let mut conf = base + 0.08 * (signals.len() - 1) as f64;
        if !near_misses.is_empty() {
            conf += 0.05;
        }
        let mut summary = format!(
            "`{}` cannot start because configuration it depends on is missing: {}.",
            case.container,
            signals
                .iter()
                .map(|(_, d)| d.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        );
        for (wanted, existing) in &near_misses {
            summary.push_str(&format!(
                " `{wanted}` looks like a typo of the existing `{existing}`."
            ));
        }
        let mut remediation = vec![
            "Create the missing Secret/ConfigMap/key in the pod's namespace, or fix the reference (typos, namespace)".to_owned(),
            "If it is synced externally (External Secrets, Sealed Secrets, CSI driver), check that controller's status".to_owned(),
            "Only mark references `optional: true` when the app genuinely works without them".to_owned(),
        ];
        if let Some((wanted, existing)) = near_misses.first() {
            remediation.insert(0, format!("Point the reference at `{existing}` instead of `{wanted}` (or roll back the chart change)"));
        }
        Some(
            Assessment::new(RootCause::MissingSecretOrConfig, conf, summary)
                .evidence(evidence)
                .remediation(remediation)
                .docs([DOC_SECRETS]),
        )
    }
}

// ---------------------------------------------------------------------------

struct LivenessTooAggressive;

impl Hypothesis<CrashCase> for LivenessTooAggressive {
    fn root_cause(&self) -> RootCause {
        RootCause::LivenessProbeTooAggressive
    }

    fn looks_for(&self) -> &'static str {
        "`Liveness probe failed` + `Killing ... failed liveness probe` events, no startupProbe, \
         and a startup that takes longer than initialDelaySeconds + periodSeconds x \
         failureThreshold (logs show initialization still running when killed)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &CrashCase) -> Option<Assessment> {
        let c = case.spec()?;
        let probe = c.liveness_probe.as_ref()?;
        let events = pod_events(
            snap,
            &case.pod,
            regex!(r"(?i)(liveness probe failed|failed liveness probe)"),
        );
        if events.is_empty() {
            return None;
        }
        let mut conf: f64 = 0.55;
        let mut evidence: Vec<Evidence> = events
            .iter()
            .take(2)
            .map(|(r, m, n, _)| event_evidence(&case.pod, r, m, *n))
            .collect();
        let pr = pod::pod_ref(&case.pod);
        let budget = i64::from(probe.initial_delay_seconds.unwrap_or(0))
            + i64::from(probe.period_seconds.unwrap_or(10))
                * i64::from(probe.failure_threshold.unwrap_or(3));
        evidence.push(Evidence::field(
            &pr,
            &format!("spec.containers[{}].livenessProbe", case.container),
            format!(
                "initialDelaySeconds={} periodSeconds={} failureThreshold={} => killed after ~{budget}s",
                probe.initial_delay_seconds.unwrap_or(0),
                probe.period_seconds.unwrap_or(10),
                probe.failure_threshold.unwrap_or(3)
            ),
        ));
        if c.startup_probe.is_none() {
            conf += 0.15;
            evidence.push(
                Evidence::field(
                    &pr,
                    &format!("spec.containers[{}].startupProbe", case.container),
                    "<not set>",
                )
                .note("liveness probe is active from the first second of a slow start"),
            );
        }
        if matches!(case.exit_code, Some(137 | 143)) {
            conf += 0.05;
        }
        // Counter-evidence: the probe got an HTTP 5xx answer (the server is up
        // and *reports* itself unhealthy), or the replicas ran healthily for a
        // long time before the kills started. Neither fits a slow start.
        let mut against = Vec::new();
        if events.iter().any(|(_, m, _, _)| probe_answered_5xx(m)) {
            conf -= 0.2;
            against.push("the probe received an HTTP 5xx answer, so the server was up");
        }
        if !established_failing_pods(snap, case, budget).is_empty() {
            conf -= 0.2;
            against.push("replicas had been running long before the kills started");
        }
        // Startup duration from logs: first line -> "ready/listening", or still
        // initializing when killed.
        let logs: Vec<_> = snap
            .logs_for(
                case.ns(),
                name_of(&case.pod.metadata),
                Some(&case.container),
            )
            .collect();
        let init_re = regex!(r"(?i)(loading|warming|migrat|initializ|starting|downloading|compil)");
        let ready_re = regex!(
            r"(?i)(listening on|server started|ready to accept|startup complete|started in)"
        );
        let started = logs.iter().filter_map(|l| l.ts).min();
        let ready = logs
            .iter()
            .filter(|l| ready_re.is_match(&l.message))
            .filter_map(|l| l.ts)
            .min();
        let mut startup_note = String::new();
        if let (Some(s), Some(r)) = (started, ready) {
            let secs = r.as_second() - s.as_second();
            if secs > budget {
                conf += 0.15;
                startup_note =
                    format!(" Startup takes ~{secs}s but the probe gives up after ~{budget}s.");
                evidence.push(
                    Evidence::log(
                        format!("{}/{}", case.ns(), name_of(&case.pod.metadata)),
                        format!("first log at {s}, ready at {r} ({secs}s)"),
                    )
                    .note("startup is slower than the liveness budget"),
                );
            }
        } else if ready.is_none() && logs.iter().any(|l| init_re.is_match(&l.message)) {
            conf += 0.1;
            startup_note = " Logs show the app still initializing when it is killed.".into();
            evidence.extend(log_evidence(logs.iter().copied(), init_re, 2));
        }
        let against_note = if against.is_empty() {
            String::new()
        } else {
            format!(" However, {}.", against.join(" and "))
        };
        Some(
            Assessment::new(
                RootCause::LivenessProbeTooAggressive,
                conf,
                format!(
                    "The kubelet kills `{}` for failing its liveness probe before startup completes.{startup_note} \
                     The restart begins the slow start again, so it never becomes healthy.{against_note}",
                    case.container
                ),
            )
            .evidence(evidence)
            .remediation([
                "Add a startupProbe sized to the worst-case startup (failureThreshold x periodSeconds > startup time)",
                "Keep the livenessProbe cheap and lenient; never point it at downstream dependencies",
                "Alternatively raise initialDelaySeconds, but a startupProbe is the correct tool",
            ])
            .docs([DOC_PROBES]),
        )
    }
}

/// A liveness failure message that shows an HTTP answer with a 5xx status.
fn probe_answered_5xx(msg: &str) -> bool {
    regex!(r"(?i)status ?code:? ?5\d\d").is_match(msg)
}

/// Seconds between two timestamps.
fn secs(a: jiff::Timestamp, b: jiff::Timestamp) -> i64 {
    b.as_second() - a.as_second()
}

/// Pods of the workload that had been running for a long time (well beyond
/// the liveness budget) before their first liveness failure:
/// `(pod, first failure)`.
fn established_failing_pods<'a>(
    snap: &'a ClusterSnapshot,
    case: &CrashCase,
    budget: i64,
) -> Vec<(&'a Pod, jiff::Timestamp)> {
    let re = regex!(r"(?i)(liveness probe failed|failed liveness probe)");
    super::common::pods_of(snap, &case.workload)
        .into_iter()
        .filter_map(|p| {
            let created = p.metadata.creation_timestamp.as_ref()?.0;
            let first = snap
                .events_for("Pod", pod::ns(p), name_of(&p.metadata))
                .into_iter()
                .filter(|e| {
                    re.is_match(e.message.as_deref().unwrap_or_default())
                        || re.is_match(e.reason.as_deref().unwrap_or_default())
                })
                .filter_map(|e| {
                    e.first_timestamp
                        .as_ref()
                        .map(|t| t.0)
                        .or_else(|| e.event_time.as_ref().map(|t| t.0))
                        .or_else(|| crate::snapshot::event_time(e))
                })
                .min()?;
            (secs(created, first) > (5 * budget).max(300)).then_some((p, first))
        })
        .collect()
}

struct LivenessChecksDependency;

impl LivenessChecksDependency {
    /// The probe target as text (HTTP path, exec command, gRPC service).
    fn probe_target(probe: &k8s_openapi::api::core::v1::Probe) -> Option<String> {
        if let Some(h) = &probe.http_get {
            return Some(format!("httpGet {}", h.path.as_deref().unwrap_or("/")));
        }
        if let Some(e) = &probe.exec {
            return Some(format!(
                "exec {}",
                e.command
                    .iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        if let Some(g) = &probe.grpc {
            return Some(format!("grpc {}", g.service.as_deref().unwrap_or("")));
        }
        None
    }
}

impl Hypothesis<CrashCase> for LivenessChecksDependency {
    fn root_cause(&self) -> RootCause {
        RootCause::LivenessProbeChecksDependency
    }

    fn looks_for(&self) -> &'static str {
        "The liveness probe target names a dependency (/health/db, /deep, aggregate Spring \
         `/actuator/health`, exec `pg_isready`/`redis-cli`), liveness failures carry an HTTP 5xx \
         answer (server up, reporting unhealthy), replicas that had run for a long time all \
         start failing within minutes of each other, and logs or AWS/k8s events show the \
         dependency (database, cache, broker) failing at that moment."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &CrashCase) -> Option<Assessment> {
        let c = case.spec()?;
        let probe = c.liveness_probe.as_ref()?;
        let live_re = regex!(r"(?i)(liveness probe failed|failed liveness probe)");
        let pods = super::common::pods_of(snap, &case.workload);
        let failures: Vec<(&Pod, &str, &str, i32)> = pods
            .iter()
            .flat_map(|p| {
                pod_events(snap, p, live_re)
                    .into_iter()
                    .map(move |(r, m, n, _)| (*p, r, m, n))
            })
            .collect();
        if failures.is_empty() {
            return None;
        }
        let budget = i64::from(probe.initial_delay_seconds.unwrap_or(0))
            + i64::from(probe.period_seconds.unwrap_or(10))
                * i64::from(probe.failure_threshold.unwrap_or(3));
        let pr = pod::pod_ref(&case.pod);
        let mut conf: f64 = 0.3;
        let mut dependency_signal = false;
        let mut evidence = Vec::new();
        let mut why = Vec::new();

        // (a) What the probe checks.
        let target = Self::probe_target(probe).unwrap_or_default();
        let dep_word = regex!(
            r"(?i)(\bdb\b|database|sql|postgres|mysql|maria|mongo|redis|cache|kafka|rabbit|amqp|queue|elastic|opensearch|dependenc|downstream|upstream|deep|backend|pg_isready|redis-cli|/health/(all|full)|full=true)"
        );
        let actuator_aggregate =
            regex!(r"/actuator/health/?$").is_match(target.trim_start_matches("httpGet "));
        if dep_word.is_match(&target) {
            conf += 0.25;
            dependency_signal = true;
            why.push(format!(
                "the liveness probe (`{target}`) checks a dependency"
            ));
            evidence.push(
                Evidence::field(
                    &pr,
                    &format!("spec.containers[{}].livenessProbe", case.container),
                    &target,
                )
                .note("liveness probe target names a downstream dependency"),
            );
        } else if actuator_aggregate {
            conf += 0.2;
            dependency_signal = true;
            why.push(format!(
                "the liveness probe uses the aggregate `{target}` endpoint, which includes database and other dependency health indicators"
            ));
            evidence.push(
                Evidence::field(&pr, &format!("spec.containers[{}].livenessProbe", case.container), &target)
                    .note("aggregate health endpoint includes dependency checks (use /actuator/health/liveness)"),
            );
        }

        // (b) The server answered, but said "unhealthy".
        if let Some((p, r, m, n)) = failures.iter().find(|(_, _, m, _)| probe_answered_5xx(m)) {
            conf += 0.12;
            why.push("the probe gets an HTTP 5xx answer, so the process is up and reports a failed check".to_owned());
            evidence.push(
                event_evidence(p, r, m, *n)
                    .note("server answered with 5xx: alive but reporting a failed check"),
            );
        }

        // (c) Established replicas all started failing together.
        let established = established_failing_pods(snap, case, budget);
        if established.len() >= 2 {
            let first = established.iter().map(|(_, t)| *t).min()?;
            let last = established.iter().map(|(_, t)| *t).max()?;
            let spread = secs(first, last);
            if spread <= 180 {
                conf += 0.2;
                why.push(format!(
                    "{} replicas that had been healthy for a long time all started failing within {spread}s of each other",
                    established.len()
                ));
                evidence.push(
                    Evidence::field(
                        &case.workload,
                        "pods[*]: first liveness failure",
                        format!(
                            "{} established pods, first failures between {first} and {last}",
                            established.len()
                        ),
                    )
                    .note("all replicas restart together"),
                );
            }
        } else if established.len() == 1 && pods.len() == 1 {
            conf += 0.05;
        }

        // (d) Logs say the dependency is failing.
        let dep_log_re = regex!(
            r"(?i)(HikariPool|Connection is not available|could not connect to (server|database)|connection to .{0,60}(refused|timed out|reset)|(postgres|mysql|redis|mongo|kafka|rabbit|database|db)\b.{0,60}(refused|timed? ?out|unavailable|unreachable|down|failover|failed|error)|ECONNREFUSED|SQLSTATE|jdbc|psycopg|unable to acquire (a )?connection|timeout acquiring|dial tcp [^ ]+:(5432|3306|6379|27017|9092|5672|11211))"
        );
        let dep_logs = log_evidence(
            pods.iter().flat_map(|p| {
                snap.logs_for(pod::ns(p), name_of(&p.metadata), Some(&case.container))
            }),
            dep_log_re,
            2,
        );
        if !dep_logs.is_empty() {
            conf += 0.15;
            dependency_signal = true;
            why.push("application logs show a dependency failing at the same time".to_owned());
            evidence.extend(dep_logs);
        }

        // (e) The dependency itself failed: AWS events (RDS/ElastiCache
        // failover, reboot) or a dependency pod in the cluster restarting.
        let aws_re = regex!(
            r"(?i)(failover|reboot|restart|not available|unavailable|maintenance|promot|switchover)"
        );
        let aws_hit = [
            "rds:DescribeEvents",
            "elasticache:DescribeEvents",
            "docdb:DescribeEvents",
            "health:DescribeEvents",
        ]
        .iter()
        .flat_map(|op| snap.aws.responses(op).map(move |r| (op, r)))
        .flat_map(|(op, r)| {
            r.get("Events")
                .or_else(|| r.get("events"))
                .and_then(|e| e.as_array())
                .into_iter()
                .flatten()
                .filter_map(move |e| {
                    let msg = e.get("Message").or_else(|| e.get("message"))?.as_str()?;
                    let src = e
                        .get("SourceIdentifier")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    aws_re.is_match(msg).then(|| {
                        (
                            op,
                            src.to_owned(),
                            msg.to_owned(),
                            e.get("Date").and_then(|d| d.as_str()).map(str::to_owned),
                        )
                    })
                })
        })
        .next();
        if let Some((op, src, msg, date)) = aws_hit {
            conf += 0.15;
            dependency_signal = true;
            why.push(format!(
                "AWS reports the dependency `{src}` failing over / restarting ({msg})"
            ));
            evidence.push(
                Evidence::aws(
                    format!("{op} {src}"),
                    format!("{}{msg}", date.map(|d| format!("{d} ")).unwrap_or_default()),
                )
                .note("the dependency failed around the time the restarts began"),
            );
        } else {
            let dep_pod_re = regex!(
                r"(?i)(postgres|mysql|maria|mongo|redis|valkey|memcache|kafka|rabbit|elastic|opensearch|zookeeper|etcd|\bdb\b|-db-|database)"
            );
            let dep_pod = snap
                .k8s
                .pods
                .iter()
                .filter(|p| snap.owner_workload(p) != case.workload)
                .filter(|p| dep_pod_re.is_match(name_of(&p.metadata)))
                .find(|p| {
                    pod::statuses(p).any(|s| s.restart_count > 0 || !s.ready)
                        || !pod_events(
                            snap,
                            p,
                            regex!(r"(?i)(killing|unhealthy|backoff|failed|evicted|oomkilled)"),
                        )
                        .is_empty()
                });
            if let Some(p) = dep_pod {
                conf += 0.12;
                dependency_signal = true;
                why.push(format!(
                    "dependency pod `{}` was itself restarting or unready",
                    name_of(&p.metadata)
                ));
                evidence.push(
                    Evidence::field(
                        &pod::pod_ref(p),
                        "status.containerStatuses",
                        "restarted / not ready",
                    )
                    .note("the dependency failed while the app's liveness probe was failing"),
                );
            }
        }

        if !dependency_signal {
            return Some(Assessment::ruled_out(
                RootCause::LivenessProbeChecksDependency,
                "neither the probe target, the logs nor dependency events point at a downstream dependency",
            ));
        }
        Some(
            Assessment::new(
                RootCause::LivenessProbeChecksDependency,
                conf,
                format!(
                    "`{}` is restarted by its liveness probe because the probe depends on a downstream dependency: {}. \
                     When the dependency blips, every replica fails liveness at once and the kubelet restarts them all, \
                     turning a dependency incident into a full outage (and a reconnect storm).",
                    case.container,
                    why.join("; ")
                ),
            )
            .evidence(evidence)
            .remediation([
                "Make the liveness probe check only the process itself (e.g. /actuator/health/liveness, a static /livez); never databases, caches or other services",
                "Put dependency checks in the readiness probe (or nowhere), so a dependency outage removes pods from load balancing instead of restarting them",
                "Handle dependency loss in the app: retry with backoff, circuit breakers, bounded connection pools",
            ])
            .docs([DOC_PROBES]),
        )
    }
}

// ---------------------------------------------------------------------------

struct ArchMismatch;

impl Hypothesis<CrashCase> for ArchMismatch {
    fn root_cause(&self) -> RootCause {
        RootCause::ImageArchitectureMismatch
    }

    fn looks_for(&self) -> &'static str {
        "`exec format error` in the termination message or logs; node `kubernetes.io/arch` \
         differs from the architecture the image was built for (e.g. amd64 image on Graviton)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &CrashCase) -> Option<Assessment> {
        let re = regex!(r"(?i)exec format error");
        let mut evidence = Vec::new();
        let in_status = case.messages().any(|m| re.is_match(m));
        let logs = log_evidence(
            snap.logs_for(
                case.ns(),
                name_of(&case.pod.metadata),
                Some(&case.container),
            ),
            re,
            2,
        );
        let events = pod_events(snap, &case.pod, re);
        if !in_status && logs.is_empty() && events.is_empty() {
            return None;
        }
        evidence.extend(logs);
        evidence.extend(
            events
                .iter()
                .take(1)
                .map(|(r, m, n, _)| event_evidence(&case.pod, r, m, *n)),
        );
        let node_arch = pod::spec(&case.pod)
            .and_then(|s| s.node_name.as_deref())
            .and_then(|n| snap.node(n))
            .and_then(|n| {
                let arch = labels(&n.metadata).get("kubernetes.io/arch")?;
                Some((name_of(&n.metadata).to_owned(), arch.clone()))
            });
        let mut summary = format!(
            "`{}` fails with `exec format error`: the image's binaries were built for a different CPU architecture",
            case.container
        );
        if let Some((node, arch)) = &node_arch {
            summary.push_str(&format!(" than node `{node}` ({arch})"));
            evidence.push(Evidence::field(
                &ResourceRef::new("Node", None, node.clone()),
                "metadata.labels[kubernetes.io/arch]",
                arch,
            ));
        }
        summary.push('.');
        Some(
            Assessment::new(RootCause::ImageArchitectureMismatch, 0.92, summary)
                .evidence(evidence)
                .remediation([
                    "Build and push a multi-arch image (`docker buildx build --platform linux/amd64,linux/arm64`)",
                    "Or pin the workload to matching nodes with nodeSelector `kubernetes.io/arch`",
                    "In CI, verify the manifest list with `docker buildx imagetools inspect <image>`",
                ]),
        )
    }
}

// ---------------------------------------------------------------------------

struct InvalidCommand;

impl Hypothesis<CrashCase> for InvalidCommand {
    fn root_cause(&self) -> RootCause {
        RootCause::InvalidContainerCommand
    }

    fn looks_for(&self) -> &'static str {
        "Exit code 127 (not found) or 126 (not executable), reason StartError / \
         ContainerCannotRun, or `executable file not found in $PATH` in the message."
    }

    fn assess(&self, _snap: &ClusterSnapshot, case: &CrashCase) -> Option<Assessment> {
        if case.messages().any(|m| m.contains("exec format error")) {
            return None; // ArchMismatch owns this.
        }
        let msg_re = regex!(
            r"(?i)(executable file not found|no such file or directory|permission denied|not executable)"
        );
        let msg = case.messages().find(|m| msg_re.is_match(m));
        let code_hit = matches!(case.exit_code, Some(126 | 127));
        let reason_hit = matches!(
            case.term_reason.as_deref(),
            Some("StartError" | "ContainerCannotRun")
        );
        if msg.is_none() && !code_hit {
            return None;
        }
        let conf = match (msg.is_some(), code_hit || reason_hit) {
            (true, true) => 0.9,
            (true, false) => 0.8,
            _ => 0.7,
        };
        let pr = pod::pod_ref(&case.pod);
        let mut evidence = Vec::new();
        if let Some(c) = case.spec() {
            let cmd: Vec<String> = c
                .command
                .iter()
                .flatten()
                .chain(c.args.iter().flatten())
                .cloned()
                .collect();
            evidence.push(Evidence::field(
                &pr,
                &format!("spec.containers[{}].command/args", case.container),
                if cmd.is_empty() {
                    "<image default ENTRYPOINT/CMD>".to_owned()
                } else {
                    format!("{cmd:?}")
                },
            ));
        }
        Some(
            Assessment::new(
                RootCause::InvalidContainerCommand,
                conf,
                format!(
                    "The runtime cannot execute `{}`'s entrypoint{}{}.",
                    case.container,
                    case.exit_code.map(|c| format!(" (exit code {c})")).unwrap_or_default(),
                    msg.map(|m| format!(": {m}")).unwrap_or_default()
                ),
            )
            .evidence(evidence)
            .remediation([
                "Fix `command`/`args` to a path that exists in the image (check with `docker run --entrypoint sh <image>`)",
                "Make sure the binary is executable (chmod +x in the Dockerfile) and that a distroless image is not given a shell command",
            ]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use serde_json::json;

    fn snap_with(
        status: serde_json::Value,
        extra: Vec<serde_json::Value>,
        container: serde_json::Value,
    ) -> ClusterSnapshot {
        let mut items = vec![json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "w-1", "namespace": "a"},
            "spec": {"nodeName": "n1", "containers": [container]},
            "status": {"phase": "Running", "containerStatuses": [status]}})];
        items.extend(extra);
        ClusterSnapshot::from_k8s_json(json!({ "items": items }))
    }

    #[test]
    fn missing_secret_from_waiting_message() {
        let snap = snap_with(
            json!({"name": "app", "ready": false, "restartCount": 0, "image": "", "imageID": "",
                "state": {"waiting": {"reason": "CreateContainerConfigError", "message": "secret \"db-creds\" not found"}}}),
            vec![],
            json!({"name": "app"}),
        );
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(f.root_cause, RootCause::MissingSecretOrConfig);
        assert!(f.title.contains("CreateContainerConfigError"));
    }

    #[test]
    fn exec_format_error_beats_invalid_command() {
        let snap = snap_with(
            json!({"name": "app", "ready": false, "restartCount": 5, "image": "", "imageID": "",
                "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                "lastState": {"terminated": {"exitCode": 1, "reason": "Error", "message": "exec /app/server: exec format error"}}}),
            vec![
                json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1", "labels": {"kubernetes.io/arch": "arm64"}}}),
            ],
            json!({"name": "app"}),
        );
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(f.root_cause, RootCause::ImageArchitectureMismatch);
        assert!(f.summary.contains("arm64"));
    }

    #[test]
    fn exit_127_is_invalid_command() {
        let snap = snap_with(
            json!({"name": "app", "ready": false, "restartCount": 4, "image": "", "imageID": "",
                "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                "lastState": {"terminated": {"exitCode": 127, "reason": "StartError",
                    "message": "exec: \"/bin/start.sh\": stat /bin/start.sh: no such file or directory"}}}),
            vec![],
            json!({"name": "app", "command": ["/bin/start.sh"]}),
        );
        assert_eq!(
            rule().evaluate(&snap)[0].root_cause,
            RootCause::InvalidContainerCommand
        );
    }

    fn storm_pod(name: &str, created: &str, restarts: i32) -> serde_json::Value {
        json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "a", "creationTimestamp": created, "labels": {"app": "orders"},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "orders-7d9", "uid": "u"}]},
            "spec": {"containers": [{"name": "app",
                "livenessProbe": {"httpGet": {"path": "/health/deep", "port": 8080}, "periodSeconds": 10, "failureThreshold": 3}}]},
            "status": {"phase": "Running", "containerStatuses": [{"name": "app", "ready": true, "restartCount": restarts,
                "image": "", "imageID": "", "state": {"running": {}},
                "lastState": {"terminated": {"exitCode": 137, "reason": "Error"}}}]}})
    }

    fn liveness_event(pod: &str, first: &str, msg: &str) -> serde_json::Value {
        json!({"apiVersion": "v1", "kind": "Event", "metadata": {"name": format!("{pod}.1"), "namespace": "a"},
            "involvedObject": {"kind": "Pod", "name": pod, "namespace": "a"},
            "reason": "Unhealthy", "message": msg, "type": "Warning", "count": 6,
            "firstTimestamp": first, "lastTimestamp": "2026-12-01T10:09:00Z"})
    }

    #[test]
    fn all_replicas_restart_together_when_liveness_checks_a_dependency() {
        let msg = "Liveness probe failed: HTTP probe failed with statuscode: 503";
        let mut items = vec![json!({"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "orders", "namespace": "a"}, "spec": {"selector": {}, "template": {}}})];
        for (i, first) in [
            "2026-12-01T10:02:05Z",
            "2026-12-01T10:02:20Z",
            "2026-12-01T10:02:41Z",
        ]
        .iter()
        .enumerate()
        {
            let name = format!("orders-7d9-{i}");
            items.push(storm_pod(&name, "2026-11-28T08:00:00Z", 3));
            items.push(liveness_event(&name, first, msg));
        }
        let snap = ClusterSnapshot::from_k8s_json(json!({ "items": items }));
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(
            f.root_cause,
            RootCause::LivenessProbeChecksDependency,
            "{f:#?}"
        );
        assert!(f.summary.contains("within"), "{}", f.summary);
        let slow = f
            .alternatives
            .iter()
            .find(|a| a.root_cause == RootCause::LivenessProbeTooAggressive)
            .unwrap();
        assert!(slow.confidence.value() < f.confidence.value());
    }

    #[test]
    fn new_pods_killed_during_startup_are_not_a_dependency_probe() {
        // Same probe path, but the pods are brand new and the probe cannot connect.
        let msg = "Liveness probe failed: Get \"http://10.0.0.1:8080/health/deep\": dial tcp 10.0.0.1:8080: connect: connection refused";
        let mut items = vec![];
        for i in 0..2 {
            let name = format!("orders-7d9-{i}");
            items.push(storm_pod(&name, "2026-12-01T10:00:00Z", 4));
            items.push(liveness_event(&name, "2026-12-01T10:00:40Z", msg));
        }
        let snap = ClusterSnapshot::from_k8s_json(json!({ "items": items }));
        let f = &rule().evaluate(&snap)[0];
        assert_eq!(
            f.root_cause,
            RootCause::LivenessProbeTooAggressive,
            "{f:#?}"
        );
    }

    #[test]
    fn oomkilled_restarts_are_not_crashloop_findings() {
        let snap = snap_with(
            json!({"name": "app", "ready": false, "restartCount": 6, "image": "", "imageID": "",
                "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}),
            vec![],
            json!({"name": "app"}),
        );
        assert!(rule().evaluate(&snap).is_empty());
    }
}
