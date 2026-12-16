# kdoctor

**Differential diagnosis for Kubernetes and EKS.** kdoctor sees the symptom
(`OOMKilled`, `CrashLoopBackOff`, `Pending`, "the service is unreachable",
`AccessDenied` from AWS), lines up the root causes that could produce it, scores
each one against the evidence, and reports the winner. It shows the evidence it
used, which alternatives are less likely or ruled out and why, and the fix.

```
HIGH     Container `app` OOMKilled (9 restarts)  [oom-killed]
  resource:    shop/deployment/checkout-api
  root cause:  memory-limit-too-low (confidence 80% high)
  why:         Revision 8 of deployment/checkout-api lowered the `app` memory limit from 512Mi to
               128Mi. Pods of the previous revision run at a steady ~181.5Mi.
  evidence:
    - [k8s] deployment/checkout-api: replicaset revision 7 -> 8: ...resources.limits.memory = 512Mi -> 128Mi
    - [k8s] deployment/checkout-api: rollout -> first OOMKill = 27 min after the rollout
    ...
  less likely:
    - application-memory-leak (50%): memory of `app` grows at a steady rate up to its 128Mi limit (few
      samples per lifetime, so the shape is uncertain). However, sibling pod holds a steady ~181.5Mi ...
  ruled out:
    - traffic-spike (0%): request rate has no spike (peak 1.1x median)
  fix:
    1. Raise the memory limit above the observed working set (p95 + headroom) ...
```

Most linters stop at "pod is OOMKilled". kdoctor is built around **one symptom,
many root causes**. An OOMKill can be a leak, a limit that is too low, a traffic
spike or a bloated sidecar. Each of those needs a different fix, and the wrong one
(raising the limit on a leak, for example) only buys a few hours.

## Quickstart

```bash
cargo build --release

# Offline: diagnose a recorded snapshot (no cluster, no AWS).
./target/release/kdoctor diagnose -f scenarios/kubernetes/pod-oomkilled/fixtures/memory-leak
./target/release/kdoctor diagnose -f scenarios/aws/irsa-access-denied/fixtures/trust-policy-sub-mismatch -o markdown

# Live: read-only list calls against the current kubeconfig context, optional Prometheus.
./target/release/kdoctor diagnose --context my-eks --prometheus http://localhost:9090

# Capture a live cluster into a fixture directory (Secret values are never stored).
./target/release/kdoctor snapshot --context my-eks --out ./incident-2026-12-01

# What does a rule check, and how does it tell root causes apart?
./target/release/kdoctor explain service-unreachable

# Score kdoctor against the shared scenario catalog.
./target/release/kdoctor eval --scenarios scenarios
```

Build without the live client (no kube/tokio/TLS dependencies) with
`cargo build --no-default-features`.

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        K[kube-rs<br/>read-only list] --> C
        P[Prometheus<br/>query_range] --> C
        F[(Fixture dir<br/>k8s.json · metrics.json<br/>logs.jsonl · aws.json)]
    end
    C[collect<br/>ClusterApi / MetricsApi traits] --> S
    F --> S[ClusterSnapshot<br/>typed index + raw objects<br/>metrics · logs · AWS responses]
    S -->|kdoctor snapshot| F

    S --> R{Registry}
    subgraph Rules
        D1[DifferentialRule&lt;Symptom&gt;<br/>oom · crashloop · pending<br/>image-pull · service · irsa]
        D2[Hygiene rules<br/>requests · probes · :latest<br/>PDB · deprecated APIs]
        D3[Declarative YAML rules<br/>builtin + --rules-dir]
    end
    R --> D1 & D2 & D3
    D1 -->|Symptom::detect| H[Hypotheses<br/>assess → confidence + evidence]
    H --> RK[rank: best wins,<br/>rest = alternatives / ruled out]
    RK --> RP[Report]
    D2 --> RP
    D3 --> RP
    RP --> O[pretty · json · markdown · sarif<br/>exit code for CI]
    RP --> E[eval: scorecard vs<br/>scenarios/**/expected.json]
```

The central design is split into **symptoms** and **hypotheses**
(`src/engine/differential.rs`):

```rust
pub trait Symptom: Send + Sync {
    type Case;
    fn detect(&self, snap: &ClusterSnapshot) -> Vec<Self::Case>;   // e.g. every OOMKilled container
    fn subject(&self, case: &Self::Case) -> (ResourceRef, Vec<ResourceRef>);
    fn headline(&self, case: &Self::Case) -> String;
    fn symptom_evidence(&self, case: &Self::Case) -> Vec<Evidence>;
    fn fallback(&self, case: &Self::Case) -> Option<Assessment>;    // when no hypothesis fits
}

pub trait Hypothesis<C>: Send + Sync {
    fn root_cause(&self) -> RootCause;                              // documented slug
    fn looks_for(&self) -> &'static str;                            // shown by `kdoctor explain`
    fn assess(&self, snap: &ClusterSnapshot, case: &C) -> Option<Assessment>;
}

let rule = DifferentialRule::new(meta, OomSymptom)
    .with(MemoryLeak)
    .with(LimitTooLow)
    .with(TrafficSpike)
    .with(SidecarBloat);
```

Adding a root cause means adding one `Hypothesis` impl. Adding a symptom means
adding one `Symptom` plus its hypotheses. Anything else implements the plain
`Rule` trait. Hypotheses return evidence that a person can check (a field path,
an event, a metric selector, a log line, an AWS API path). A hypothesis can also
return an explicit **ruled out** verdict, so the report can say *why* the
obvious suspect is innocent.

| Module | Role |
|---|---|
| `snapshot/` | `ClusterSnapshot`: typed k8s-openapi index over raw JSON, metric series, log records, AWS API responses; fixture load/write; live collection behind `ClusterApi` / `MetricsApi` traits (mocked in tests) |
| `analysis/` | Pure helpers: time-series fits and reset detection, quantities, label selectors, NetworkPolicy evaluation, scheduler message parsing, taint/affinity semantics, IAM policy and IRSA trust evaluation |
| `engine/` | `Rule` trait, `Registry`, `DifferentialRule`, `Finding` / `Evidence` / `Confidence` model, ranking |
| `rules/` | Built-in differential rules, hygiene rules, declarative YAML rules |
| `report/` | Terminal, JSON, Markdown and SARIF 2.1.0 renderers |
| `eval.rs` | Scenario discovery and scorecard |
| `live.rs` | kube-rs and Prometheus HTTP implementations of the collection traits |

## What it diagnoses

| Symptom (rule id) | Competing root causes | Key discriminators |
|---|---|---|
| OOMKilled (`oom-killed`) | `application-memory-leak`, `memory-limit-too-low`, `traffic-spike`, `sidecar-memory-bloat` | The **shape** of memory in each container instance (one cAdvisor series per restart): sustained near-linear growth (r², rise spread over the lifetime) means a leak, a fast ramp to a plateau or saturation near the limit means the limit is too low. Time-to-OOM from `lastState.terminated`, all instances dying at the same uptime, OOM while still initializing (no "listening" line yet) versus OOM right after it starts serving, RPS correlation when a request metric exists, ReplicaSet revision diff on `limits.memory`. Containers killed together are one event, never "sidecar bloat" |
| CrashLoopBackOff (`crashloop-backoff`) | `missing-secret-or-config`, `liveness-probe-too-aggressive`, `liveness-probe-checks-dependency`, `image-architecture-mismatch`, `invalid-container-command`, fallback `application-crash` | `secret "x" not found`, refs to absent Secrets/ConfigMaps; liveness kills while still starting (connection refused, init logs, no startupProbe) **versus** long-running replicas failing liveness together with HTTP 5xx answers, a probe that checks a dependency (`/actuator/health`, db/redis paths), dependency errors in logs, an RDS/ElastiCache failover event or a restarting dependency pod; `exec format error`; exit 127/128 |
| Pending (`pod-pending`) | `insufficient-node-resources`, `vpc-cni-ip-exhaustion`, `untolerated-taint`, `node-selector-mismatch`, `volume-zone-mismatch`, `pvc-unbound` | FailedScheduling clauses classified with a wording table that covers k8s 1.2x-1.3x (`volume node affinity conflict` and `didn't match PersistentVolume's node affinity`, `had taint {..}` and `had untolerated taint(s)`), plus structural checks that do not need the message: node selector/affinity against node labels, bound PV `nodeAffinity` against nodes, taints against tolerations; VPC CNI / ipamd IP exhaustion wording |
| Service unreachable (`service-unreachable`) | `service-selector-mismatch`, `service-target-port-mismatch`, `no-ready-endpoints`, `networkpolicy-deny` | Walks selector → pods → readiness → Endpoints → targetPort → NetworkPolicy; near-miss label matching; declared vs logged listen ports; ingress and egress policy evaluation for the actual client pods; refused vs timeout in client logs |
| ImagePullBackOff (`image-pull-backoff`) | `registry-auth-failure`, `image-not-found`, `registry-rate-limit` | Registry error text (ECR `403`/`no basic auth credentials`, `manifest unknown`, `toomanyrequests`) with ECR-specific fixes |
| AWS AccessDenied (`aws-access-denied`) | `irsa-missing-sa-annotation`, `irsa-invalid-role-annotation`, `irsa-trust-policy-mismatch`, `irsa-oidc-provider-missing`, `iam-policy-missing-permission` | The denied principal (node role vs IRSA role); injected `AWS_ROLE_ARN`; trust policy `sub`/`aud` vs `system:serviceaccount:<ns>:<sa>`; `eks:DescribeCluster` issuer vs `iam:ListOpenIDConnectProviders`; evaluation of inline and attached policies against the denied action and resource |
| CPU throttling (`cpu-throttling`) | `cpu-cfs-throttling` | `container_cpu_cfs_throttled_periods_total / container_cpu_cfs_periods_total` (counters or rates) ≥ 20%; average CPU well below the limit (bursty quota exhaustion); runtime parallelism above the limit (`GOMAXPROCS` env, `go_sched_gomaxprocs_threads`, startup logs, node CPU count); p99 latency and timeout logs |
| Drain / node group upgrade blocked (`drain-blocked`) | `pdb-blocks-eviction`, `wildcard-toleration-blocks-drain` | Cordoned nodes still running evictable pods, `eks:DescribeUpdate` `PodEvictionFailure`, apiserver audit evictions: a PDB at `disruptionsAllowed: 0` selecting the stranded pods with repeated 429s, **versus** a non-DaemonSet workload with a key-less `operator: Exists` toleration whose pod was created on the cordoned node after the cordon while its evictions keep succeeding |
| DNS failures (`dns-failures`) | `dns-ndots-amplification`, `coredns-capacity`, `dns-resolver-throttling` | Client lookup errors across runtimes (Go, glibc, Java, Node, Python); CoreDNS query log with external names plus cluster search suffixes answered NXDOMAIN, NXDOMAIN share by rcode, clients on default ndots:5; CoreDNS replicas on one node, CoreDNS throttled, `forward` max-concurrent rejects; `node_ethtool_linklocal_allowance_exceeded` on CoreDNS nodes and upstream i/o timeouts |
| Hygiene | `missing-resources`, `missing-probes`, `latest-image-tag`, `single-replica-no-pdb`, `wildcard-toleration`, `deprecated-api`, plus YAML rules `privileged-container`, `host-namespaces`, `irsa-annotation-format`, `service-account-token-automount` | Reported in a separate "Hygiene & risk (latent risks, not root causes)" section, after diagnoses |

**No diagnosis is an answer.** When no diagnostic rule matches an active
problem, the report says "No diagnosis" (`status: no-diagnosis` in JSON) and
lists hygiene findings separately as latent risks. A hygiene finding is never
shown as the root cause. When a symptom is detected but no hypothesis fits, the
finding is `undetermined` (`status: undetermined`) and always ranks below a
concrete root cause.

**Request-rate discovery (live).** Request rate is optional evidence. kdoctor
tries, in order: `--rps-query` / `KDOCTOR_RPS_QUERY`, a service-level
`http_requests_total`, then per-pod `http_requests_total`,
`http_server_requests_seconds_count` and
`http_server_request_duration_seconds_count`. Per-pod counters are summed per
workload. If nothing returns data, one warning is printed and the hypotheses
that use traffic say "request rate: not available" and lower their confidence
instead of giving up.

Root-cause slugs are a closed, documented enum (`src/categories.rs`). Print them
with `kdoctor categories` (`-o json` for tools). Aliases map more specific slugs
used by other tools' ground truth (for example `memory-limit-below-working-set`)
onto the canonical one.

## Scenarios covered

The harness (`tests/scenarios.rs`, also `kdoctor eval`) walks `scenarios/**`
and runs every variant whose `scenario.yaml` lists `kdoctor` as a consumer. It
compares the top **diagnosis** (hygiene never counts) with `expected.json`. It
also checks that the finding names an expected resource, does not blame a listed
red herring, and counts keyword hits. Outcomes:

| Outcome | Meaning | Counts as |
|---|---|---|
| `PASS` | top diagnosis has the expected category (or an alias) | pass |
| `PASS (abstained)` | expected is `undetermined` or a category kdoctor does not know, and kdoctor reported no diagnosis / `undetermined` | pass |
| `FAIL (forced label)` | expected category is unknown to kdoctor, but it named a concrete root cause anyway | fail |
| `FAIL (no diagnosis)` | expected a known category, kdoctor found nothing | fail |
| `FAIL` | wrong category | fail |

| Scenario | Variants | Notes |
|---|---|---|
| `kubernetes/pod-oomkilled` | memory-leak, limit-too-low, traffic-spike, sidecar-bloat | from a local k3d fault-injection lab |
| `kubernetes/crashloop-startup` | missing-secret-env, slow-dependency-liveness-kill, exec-format-error, bad-command | from a local k3d fault-injection lab |
| `kubernetes/pods-pending` | insufficient-cpu, vpc-cni-ip-exhaustion, taint-selector-mismatch, pvc-az-mismatch | from a local k3d fault-injection lab |
| `kubernetes/service-unreachable` | selector-mismatch, wrong-target-port, no-ready-endpoints, networkpolicy-deny | authored with kdoctor. Red herrings: a recent ConfigMap change, a permissive-looking NetworkPolicy, a cordoned node, an old restart, CoreDNS upstream timeouts |
| `aws/irsa-access-denied` | missing-sa-annotation, trust-policy-sub-mismatch, missing-oidc-provider, policy-missing-action | authored with kdoctor. Real boto3 response shapes |
| `kubernetes/latency-cpu-throttling` | cfs-throttling-low-average-cpu, slow-downstream-not-throttling | authored with kdoctor. The second variant is a control whose cause is outside the rule set: the correct answer is "no diagnosis". Red herrings: a ConfigMap change, a CPU HPA with headroom |
| `kubernetes/restart-storm-dependency` | liveness-probe-includes-database, slow-startup-after-rollout | authored with kdoctor. Red herrings: an unrelated scale-up, a GC pause, a benign RDS backup event, a PDB at 0 |
| `kubernetes/drain-blocked` | pdb-min-available-equals-replicas, wildcard-toleration-reschedules | authored with kdoctor. Apiserver audit events in CloudWatch shape, `eks:DescribeUpdate`. Red herrings: a DaemonSet tolerating everything, a transient PDB refusal, a single-replica Deployment |
| `kubernetes/dns-latency` | ndots-search-path-amplification, coredns-replicas-on-one-node, vpc-resolver-packet-allowance | authored with kdoctor. Red herrings: an egress NetworkPolicy that allows DNS, a Karpenter consolidation, linklocal drops caused by amplification |

The tests require every variant of these scenarios to pass.

## Validation

Numbers from 2026-12-11. Read them with their caveats.

| Set | Before this round | Now | Caveat |
|---|---|---|---|
| Offline scenarios (`kdoctor eval --scenarios scenarios`) | 20/20 | 29/29 | The 9 new variants were written by the same author as the rules, so they pass by construction. They are regression tests, not evidence of accuracy |
| Live k3d fault-injection lab (11 `t-*` namespaces, read-only) | 5/11 | 9/11 | Scored against the label each namespace is meant to reproduce. The 2 misses are lab reproduction gaps, and kdoctor's answer matches what the cluster actually shows: `exec-format-error` never pulls its image in k3d (kdoctor: `image-not-found`), and `taint-selector-mismatch` produces a selector mismatch, not a taint (kdoctor: `node-selector-mismatch`) |
| Held-out set (a separate blind held-out set, not included in this repo) | 3/8 | 8/8 | **No longer blind.** The fixtures were read while building the new rules, so 8/8 is a fit, not a generalisation measure. A fresh blind set is needed |
| Second held-out set (blind when measured, not included in this repo) | - | 2 correct, 3 `undetermined`, 5 wrong of 10 | **The only unbiased number in this table.** On incidents the rules were not written for, kdoctor is often wrong. Treat its answer as a ranked hypothesis with evidence, not a verdict |
| Live lab, second run (11 variants, same k3d lab after its gaps were fixed) | 9/11 | 10/11 | The miss is traffic-spike, diagnosed as `memory-limit-too-low`: kdoctor saw the restarted container die right after start and missed the request-rate step |

Live failures fixed in this round, now pinned by `tests/live_fixtures.rs` on
snapshots captured from the lab (`tests/fixtures/live/`):

- memory-leak, limit-too-low and traffic-spike were `undetermined`. Cause: cAdvisor
  emits one series per container instance (~3 min each), and the request metric
  only had per-pod labels. Now: leak 0.70, limit-too-low 0.60, traffic-spike 0.50
  (the last one is heuristic without a request metric).
- pvc-az-mismatch was `undetermined` because k8s 1.29+ says "didn't match
  PersistentVolume's node affinity". Now it is matched both from the message and
  structurally from the PV `nodeAffinity` (0.93).

## Output and CI

```bash
kdoctor diagnose -f DIR                      # pretty, grouped by severity (colour unless --no-color / NO_COLOR)
kdoctor diagnose -f DIR -o json              # full report model
kdoctor diagnose -f DIR -o markdown          # PR comments, incident docs
kdoctor diagnose -f DIR -o sarif > k.sarif   # GitHub code scanning et al.
kdoctor diagnose --fail-on critical --min-severity medium --diagnoses-only --only oom-killed,pod-pending
```

| Exit code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `high`) |
| 1 | At least one finding at or above `--fail-on`, or a required `eval` variant failed |
| 2 | Usage or runtime error (unreadable fixture, unknown rule, cluster unreachable) |

## Snapshot and fixture format

`ClusterSnapshot` keeps every object as raw JSON (the source of truth, which is
what `snapshot --out` writes back) plus a typed `k8s-openapi` index for rules.
Fixture directories follow the shared scenario schema (`scenarios/SCHEMA.md`):

| File | Content |
|---|---|
| `k8s.json` | `{"items": [...]}` of any Kubernetes objects, including Events |
| `metrics.json` | `{"series": [{"name", "labels", "points": [[unix_ts, value], ...]}]}` |
| `logs.jsonl` | `{"ts", "source": "ns/pod/container", "level", "message", ...}` per line |
| `aws.json` | AWS API responses keyed `service:Operation`, optionally `service:Operation?Param=value` (e.g. `iam:ListAttachedRolePolicies?RoleName=x`). A value is one response or an array of responses; errors use `{"Error": {"Code", "Message"}}` |

Canonical metric names used by rules: `container_memory_working_set_bytes`,
`container_cpu_usage_cores` and `http_requests_per_second` (labels `namespace`,
`pod`, `container`, or `service` for request rate). Raw request counters
(`http_requests_total` and friends), `container_cpu_cfs_*_total`,
`go_sched_gomaxprocs_threads`, `coredns_dns_responses_total`,
`coredns_forward_max_concurrent_rejects_total` and
`node_ethtool_linklocal_allowance_exceeded` are read as recorded, either as counters or as rates. In live mode, kdoctor maps
the default PromQL queries onto these names. Override request rate with
`--rps-query`.

Live collection is read-only (`list` plus pod `logs`). Secret objects are
fetched as metadata only, `managedFields` are stripped, and logs are fetched for
unhealthy pods first (including `--previous` for restarted containers). A kind
that cannot be listed (RBAC) becomes a snapshot warning, and rules treat it as
unknown rather than absent.

## Declarative rules

Simple, single-object checks do not need Rust. Put YAML files in a directory and
pass `--rules-dir`:

```yaml
- id: no-host-path
  title: hostPath volume
  severity: medium
  category: security
  root_cause: security-misconfiguration
  description: hostPath mounts expose the node filesystem.
  match:
    kinds: [Pod, Deployment, StatefulSet, DaemonSet]
    scope: podSpec            # resolve pod templates for workloads
    exclude_namespaces: [kube-system]
    any:
      - path: volumes[*].hostPath.path
        exists: true
  message: "{kind} {name} mounts hostPath ({path} = {value})"
  remediation:
    - Use a PersistentVolume or an emptyDir instead
```

Operators: `equals`, `not_equals`, `exists`, `matches`, `not_matches`, `in`,
`greater_than`, `less_than`. Paths support `a.b`, `a[0]`, `a[*]` and
`metadata.annotations[eks.amazonaws.com/role-arn]`. The built-in YAML rules live
in `rules/builtin.yaml`.

## Development

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test                       # unit + CLI + scenario scorecard
cargo test --test scenarios -- --nocapture   # print the scorecard
KDOCTOR_SCENARIOS_DIR=/path/to/scenarios cargo test --test scenarios
```

Tests never touch a cluster or AWS. Live collection is tested through mock
`ClusterApi` / `MetricsApi` implementations.

## Roadmap

Known weaknesses, roughly by priority:

- **Traffic spike without a request metric is a heuristic.** It relies on "died
  within seconds of logging that it serves, at low memory". Pass `--rps-query`
  when the app exposes a request counter under another name.
- **Short instances are ambiguous.** With fewer than 4 memory samples per
  instance, a leak and a startup ramp look the same. kdoctor lowers leak
  confidence in that case. A 15s scrape interval or a longer window helps.
- **CPU throttling needs cAdvisor CFS counters.** Without
  `container_cpu_cfs_*` (missing in the k3d lab) the rule cannot fire.
  Runtime parallelism is read only from env, the Go runtime metric and logs.
  JVM/Node thread counts are not modelled.
- **DNS rules need CoreDNS query logs (`log` plugin) or rcode metrics** to see
  search-path amplification, and ethtool metrics (node-exporter `--collector.ethtool`)
  to see resolver throttling. Without them, DNS errors stay `undetermined`.
- **Drain analysis needs audit logs or `eks:DescribeUpdate`** to tell "evictions
  refused" from "evictions succeed but the pod comes back". Karpenter
  disruption events are not parsed yet.
- **Registry connectivity** (`dial tcp ... i/o timeout` to the registry) has no
  category of its own and can be reported as `image-not-found` when a later
  attempt says "repository does not exist".
- **AWS data is fixture-only.** No live AWS collection yet. `aws.json` must be
  recorded separately. Next: an `AwsApi` trait with an SDK implementation for
  the handful of read-only calls the rules use.
- **IAM evaluation is simplified.** It covers Allow/Deny, `Action`/`NotAction`,
  `Resource` and wildcards. It ignores conditions, resource policies, SCPs,
  permission boundaries and session policies.
- **No CloudTrail correlation** yet, although `cloudtrail.jsonl` exists in the
  scenario schema.
- **Prometheus only, no SigV4.** Amazon Managed Prometheus needs a SigV4 proxy.
- **Endpoints, not EndpointSlices.** Dual-stack and >1000-endpoint services
  are not modelled. NetworkPolicy `ipBlock` handles IPv4 only.
- **Declarative rules** evaluate each `[*]` condition independently, with no
  correlated "same element" matching.

## License

[MIT](LICENSE)
