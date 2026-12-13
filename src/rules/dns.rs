//! `dns-failures`: pods fail or slow down resolving names. Why?
//!
//! | Hypothesis              | Distinguishing evidence                                              |
//! |-------------------------|----------------------------------------------------------------------|
//! | ndots amplification     | CoreDNS sees external names with cluster search suffixes appended    |
//! |                         | (`api.example.com.shop.svc.cluster.local`), NXDOMAIN-dominated       |
//! |                         | answers, clients on default `ndots:5` looking up external FQDNs      |
//! | CoreDNS capacity        | all CoreDNS replicas on one node / a single replica, CoreDNS CPU     |
//! |                         | throttled, `forward` max-concurrent rejects                          |
//! | resolver throttling     | node `linklocal_allowance_exceeded` (EC2 per-ENI packet allowance to |
//! |                         | the VPC resolver) rising, CoreDNS upstream i/o timeouts             |
//!
//! When amplification is visible it is reported as the root cause and the
//! throttling/capacity evidence as the mechanism: removing the extra queries
//! fixes both.

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::Pod;

use super::common::regex;
use crate::analysis::pod;
use crate::analysis::timeseries::mean;
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::metrics::{
    self, CFS_PERIODS, CFS_THROTTLED_PERIODS, COREDNS_RESPONSES, Series,
};
use crate::snapshot::{ClusterSnapshot, LogRecord, labels, name_of};

const DOC_DNS: &str =
    "https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/#pod-dns-config";
const DOC_EKS_DNS: &str =
    "https://docs.aws.amazon.com/eks/latest/best-practices/scale-cluster-services.html";

/// Fewer client-side DNS errors than this is background noise.
const MIN_ERRORS: usize = 3;

/// Client-side DNS failure messages across runtimes (Go, glibc, musl, Node,
/// JVM, Python, curl, CoreDNS-forwarded SERVFAIL).
fn dns_error_re() -> &'static regex::Regex {
    regex!(
        r"(?i)(lookup [a-z0-9._-]+( on [0-9a-f.:\[\]]+)?: (read udp|dial udp|i/o timeout|no such host|server misbehaving|write udp)|i/o timeout.{0,60}:53\b|:53: (i/o timeout|read: connection refused)|temporary failure in name resolution|name or service not known|getaddrinfo (EAI_AGAIN|ENOTFOUND)|\bEAI_AGAIN\b|UnknownHostException|NameResolutionError|failed to resolve|could not resolve host|dns (resolution|lookup|query) (failed|timed? ?out|error)|resolv.{0,20}timed? ?out|SERVFAIL)"
    )
}

/// Hostname inside a DNS error line.
fn looked_up_name(line: &str) -> Option<String> {
    let re = regex!(
        r#"(?i)(?:lookup |UnknownHostException: |EAI_AGAIN |ENOTFOUND |resolve host:? |resolve '?|host '?)([a-z0-9-]+(?:\.[a-z0-9-]+)+)"#
    );
    re.captures(line)
        .map(|c| c[1].trim_end_matches('.').to_ascii_lowercase())
}

fn is_cluster_name(name: &str) -> bool {
    name.ends_with(".cluster.local") || name.ends_with(".svc") || !name.contains('.')
}

fn is_coredns(p: &Pod) -> bool {
    let l = labels(&p.metadata);
    l.get("k8s-app")
        .is_some_and(|v| v == "kube-dns" || v == "coredns")
        || name_of(&p.metadata).starts_with("coredns")
}

fn coredns_pods(snap: &ClusterSnapshot) -> Vec<&Pod> {
    snap.k8s.pods.iter().filter(|p| is_coredns(p)).collect()
}

fn coredns_logs(snap: &ClusterSnapshot) -> impl Iterator<Item = &LogRecord> {
    snap.logs.iter().filter(|l| {
        let o = l.origin();
        o.pod.is_some_and(|p| p.starts_with("coredns")) || l.source.contains("coredns")
    })
}

/// Total over the window of every series whose name contains `needle`, by a
/// label (`node`/`instance`/`pod`).
fn increase_by(series: &[Series], needle: &str, label: &str) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for s in series.iter().filter(|s| s.name.contains(needle)) {
        let inc = if s.is_counter() || s.name.ends_with("_exceeded") {
            metrics::counter_increase(&s.points)
        } else {
            s.points
                .windows(2)
                .map(|w| w[1].1 * (w[1].0 - w[0].0))
                .sum()
        };
        let key = s
            .label(label)
            .or_else(|| s.label("node"))
            .or_else(|| s.label("instance"))
            .unwrap_or("?")
            .to_owned();
        *out.entry(key).or_default() += inc;
    }
    out
}

#[derive(Debug, Clone)]
pub struct DnsCase {
    /// Client workloads with DNS errors: `(workload, count, sample line)`, most first.
    pub clients: Vec<(ResourceRef, usize, String)>,
    /// External names the clients failed to resolve.
    pub names: BTreeSet<String>,
    /// Client pods (for dnsConfig inspection).
    pub client_pods: Vec<(String, String)>,
}

impl DnsCase {
    fn total_errors(&self) -> usize {
        self.clients.iter().map(|c| c.1).sum()
    }
}

pub fn rule() -> DifferentialRule<DnsSymptom> {
    let meta = RuleMeta::new(
        "dns-failures",
        "DNS lookups failing or timing out",
        Severity::Medium,
        Category::Networking,
    )
    .describe(
        "Detects DNS resolution failures in application logs (timeouts, EAI_AGAIN, \
         UnknownHostException, SERVFAIL) and discriminates ndots:5 search-path amplification, \
         under-provisioned or co-located CoreDNS, and upstream resolver packet throttling, using \
         CoreDNS query logs and metrics, pod dnsConfig, CoreDNS placement and node ethtool counters.",
    )
    .docs([DOC_DNS]);
    DifferentialRule::new(meta, DnsSymptom)
        .with(NdotsAmplification)
        .with(CorednsCapacity)
        .with(ResolverThrottling)
}

pub struct DnsSymptom;

impl Symptom for DnsSymptom {
    type Case = DnsCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<DnsCase> {
        let mut by_workload: BTreeMap<ResourceRef, (usize, String)> = BTreeMap::new();
        let mut names = BTreeSet::new();
        let mut client_pods = BTreeSet::new();
        for l in &snap.logs {
            let o = l.origin();
            let (Some(ns), Some(p)) = (o.namespace, o.pod) else {
                continue;
            };
            if p.starts_with("coredns") || !dns_error_re().is_match(&l.message) {
                continue;
            }
            let workload = snap
                .pod(ns, p)
                .map(|po| snap.owner_workload(po))
                .unwrap_or_else(|| {
                    // Pod gone: strip the ReplicaSet/pod hash suffixes.
                    let base = p.rsplitn(3, '-').last().unwrap_or(p);
                    ResourceRef::namespaced("Deployment", ns, base)
                });
            let e = by_workload.entry(workload).or_insert((0, l.excerpt(220)));
            e.0 += 1;
            if let Some(n) = looked_up_name(&l.message) {
                names.insert(n);
            }
            client_pods.insert((ns.to_owned(), p.to_owned()));
        }
        let mut clients: Vec<(ResourceRef, usize, String)> = by_workload
            .into_iter()
            .map(|(w, (n, s))| (w, n, s))
            .collect();
        clients.sort_by_key(|c| std::cmp::Reverse(c.1));
        let case = DnsCase {
            clients,
            names,
            client_pods: client_pods.into_iter().collect(),
        };
        if case.total_errors() < MIN_ERRORS {
            return Vec::new();
        }
        vec![case]
    }

    fn subject(&self, case: &DnsCase) -> (ResourceRef, Vec<ResourceRef>) {
        let main = case.clients[0].0.clone();
        let mut related: Vec<ResourceRef> = case
            .clients
            .iter()
            .skip(1)
            .take(4)
            .map(|c| c.0.clone())
            .collect();
        related.push(ResourceRef::namespaced(
            "Deployment",
            "kube-system",
            "coredns",
        ));
        (main, related)
    }

    fn headline(&self, case: &DnsCase) -> String {
        format!(
            "DNS lookups failing ({} errors from {} workload(s))",
            case.total_errors(),
            case.clients.len()
        )
    }

    fn symptom_evidence(&self, case: &DnsCase) -> Vec<Evidence> {
        case.clients
            .iter()
            .take(2)
            .map(|(w, n, sample)| {
                Evidence::log(format!("{w} ({n} DNS errors)"), sample.clone())
                    .note("application cannot resolve names")
            })
            .collect()
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &DnsCase) -> Option<Assessment> {
        // A handful of transient lookup errors (a CoreDNS pod restart, a deploy)
        // is not worth a finding without a cause.
        (case.total_errors() >= 10).then(|| {
            Assessment::new(
                RootCause::Undetermined,
                0.2,
                "DNS lookups are failing, but neither search-path amplification, CoreDNS capacity nor resolver throttling is visible in the data.",
            )
            .remediation([
                "Check CoreDNS logs and metrics (coredns_dns_responses_total by rcode, coredns_forward_*), and node conntrack/ethtool counters",
            ])
        })
    }
}

/// Search-path expansions CoreDNS saw: `(external name, expanded query)`.
fn search_expansions(snap: &ClusterSnapshot) -> Vec<(String, String)> {
    let q = regex!(r#"(?i)"?(?:A|AAAA|SRV|CNAME) IN ([a-z0-9-]+(?:\.[a-z0-9-]+)+)\.?\s"#);
    let suffix = regex!(
        r"(?i)\.((?:[a-z0-9-]+\.)?svc\.cluster\.local|cluster\.local|[a-z0-9-]+\.compute\.internal|ec2\.internal)$"
    );
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for l in coredns_logs(snap) {
        if !l.message.contains("NXDOMAIN") {
            continue;
        }
        let Some(c) = q.captures(&l.message) else {
            continue;
        };
        let qname = c[1].to_ascii_lowercase();
        let Some(m) = suffix.find(&qname) else {
            continue;
        };
        let base = &qname[..m.start()];
        // `svc-name.ns` is a normal in-cluster miss; an expanded external name
        // has a public-looking TLD part before the suffix.
        let parts: Vec<&str> = base.split('.').collect();
        let external = parts.len() >= 2
            && parts.last().is_some_and(|tld| {
                tld.len() >= 2
                    && tld.chars().all(|ch| ch.is_ascii_alphabetic())
                    && !matches!(*tld, "svc" | "local" | "internal")
            });
        if external && seen.insert(qname.clone()) {
            out.push((base.to_owned(), qname));
        }
    }
    out
}

/// NXDOMAIN share of CoreDNS answers: from metrics (rcode label), else logs.
fn nxdomain_share(snap: &ClusterSnapshot) -> Option<(f64, &'static str)> {
    let mut total = 0.0;
    let mut nx = 0.0;
    for s in snap
        .metrics
        .iter()
        .filter(|s| s.name == COREDNS_RESPONSES || s.name.starts_with("coredns_dns_responses"))
    {
        let inc = if s.is_counter() {
            metrics::counter_increase(&s.points)
        } else {
            mean(&s.values()).unwrap_or(0.0)
        };
        total += inc;
        if s.label("rcode") == Some("NXDOMAIN") {
            nx += inc;
        }
    }
    if total > 0.0 {
        return Some((nx / total, "coredns_dns_responses_total by rcode"));
    }
    let (mut n, mut all) = (0usize, 0usize);
    for l in coredns_logs(snap) {
        if regex!(r#"(?i)\b(NOERROR|NXDOMAIN|SERVFAIL|REFUSED)\b"#).is_match(&l.message) {
            all += 1;
            n += usize::from(l.message.contains("NXDOMAIN"));
        }
    }
    (all >= 10).then(|| (n as f64 / all as f64, "CoreDNS query log"))
}

/// `ndots` effective for a pod (5 unless dnsConfig lowers it).
fn ndots(p: &Pod) -> u32 {
    pod::spec(p)
        .and_then(|s| s.dns_config.as_ref())
        .and_then(|c| c.options.as_ref())
        .and_then(|o| o.iter().find(|o| o.name.as_deref() == Some("ndots")))
        .and_then(|o| o.value.as_deref()?.parse().ok())
        .unwrap_or(5)
}

/// Nodes with linklocal allowance drops: `(node, packets dropped)`.
fn linklocal_drops(snap: &ClusterSnapshot) -> Vec<(String, f64)> {
    increase_by(&snap.metrics, "linklocal_allowance_exceeded", "node")
        .into_iter()
        .filter(|(_, v)| *v > 0.0)
        .collect()
}

fn coredns_nodes(snap: &ClusterSnapshot) -> BTreeSet<String> {
    coredns_pods(snap)
        .iter()
        .filter_map(|p| pod::spec(p)?.node_name.clone())
        .collect()
}

/// Node name matches a metric label that may be a node name, an IP or `ip:port`.
fn node_matches(snap: &ClusterSnapshot, node: &str, label: &str) -> bool {
    if node == label {
        return true;
    }
    let ip = label.split(':').next().unwrap_or(label);
    snap.node(node).is_some_and(|n| {
        n.status
            .as_ref()
            .and_then(|s| s.addresses.as_ref())
            .is_some_and(|a| a.iter().any(|a| a.address == ip))
    }) || node.contains(&ip.replace('.', "-"))
}

// ---------------------------------------------------------------------------

struct NdotsAmplification;

impl Hypothesis<DnsCase> for NdotsAmplification {
    fn root_cause(&self) -> RootCause {
        RootCause::DnsNdotsAmplification
    }

    fn looks_for(&self) -> &'static str {
        "CoreDNS answers NXDOMAIN for external names with cluster search domains appended \
         (`api.example.com.<ns>.svc.cluster.local`), NXDOMAIN dominates CoreDNS responses, and the \
         failing clients use the default ndots:5 while resolving external FQDNs without a trailing dot."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &DnsCase) -> Option<Assessment> {
        let expansions = search_expansions(snap);
        let nx = nxdomain_share(snap);
        let amplified = !expansions.is_empty() || nx.is_some_and(|(s, _)| s >= 0.4);
        if !amplified {
            return Some(Assessment::ruled_out(
                RootCause::DnsNdotsAmplification,
                "no search-path expansion of external names and no NXDOMAIN-dominated CoreDNS traffic",
            ));
        }
        let mut conf: f64 = 0.35;
        let mut evidence = Vec::new();
        let mut why = Vec::new();
        if !expansions.is_empty() {
            conf += 0.25;
            let (base, q) = &expansions[0];
            why.push(format!(
                "CoreDNS receives external names with cluster search suffixes appended ({} distinct, e.g. `{q}` for `{base}`)",
                expansions.len()
            ));
            evidence.push(
                Evidence::log(
                    "kube-system/coredns (query log)",
                    format!("{q} -> NXDOMAIN"),
                )
                .note("ndots:5 search-path expansion of an external name"),
            );
        }
        if let Some((share, src)) = nx
            && share >= 0.4
        {
            conf += 0.15;
            why.push(format!(
                "{:.0}% of CoreDNS answers are NXDOMAIN",
                share * 100.0
            ));
            evidence.push(
                Evidence::metric(src, format!("NXDOMAIN share {:.0}%", share * 100.0))
                    .note("most queries are doomed search-path candidates"),
            );
        }
        let default_ndots: Vec<&(String, String)> = case
            .client_pods
            .iter()
            .filter(|(ns, p)| snap.pod(ns, p).is_none_or(|po| ndots(po) >= 5))
            .collect();
        let external: Vec<&String> = case.names.iter().filter(|n| !is_cluster_name(n)).collect();
        if !default_ndots.is_empty() && !external.is_empty() {
            conf += 0.1;
            let dots = external[0].matches('.').count();
            why.push(format!(
                "clients resolve external names such as `{}` ({dots} dot(s), fewer than ndots:5) without a trailing dot, so each lookup first tries every search domain",
                external[0]
            ));
            let (ns, p) = default_ndots[0];
            evidence.push(
                Evidence::field(
                    &ResourceRef::namespaced("Pod", ns, p.clone()),
                    "spec.dnsConfig.options[ndots]",
                    "<unset> (ndots:5 default)",
                )
                .note("every name with < 5 dots is tried with each search domain first"),
            );
        }
        let drops = linklocal_drops(snap);
        if !drops.is_empty() {
            conf += 0.1;
            let total: f64 = drops.iter().map(|d| d.1).sum();
            why.push(format!(
                "the multiplied queries exceed the per-ENI packet allowance to the VPC resolver ({total:.0} packets dropped on {} node(s))",
                drops.len()
            ));
            evidence.push(
                Evidence::metric(
                    format!(
                        "node_ethtool_linklocal_allowance_exceeded{{node=\"{}\"}}",
                        drops[0].0
                    ),
                    format!("+{:.0} dropped packets", drops[0].1),
                )
                .note("resolver throttling: the mechanism, amplified by search-path expansion"),
            );
        }
        let nodes = coredns_nodes(snap);
        let replicas = coredns_pods(snap).len();
        if replicas >= 2 && nodes.len() == 1 {
            conf += 0.05;
            why.push(format!(
                "all {replicas} CoreDNS replicas run on `{}`, concentrating the load on one ENI",
                nodes.iter().next().cloned().unwrap_or_default()
            ));
        }
        Some(
            Assessment::new(
                RootCause::DnsNdotsAmplification,
                conf,
                format!(
                    "{}. With the default ndots:5, every external lookup becomes several NXDOMAIN queries before the real one, \
                     multiplying DNS load until queries time out.",
                    why.join("; ")
                ),
            )
            .evidence(evidence)
            .remediation([
                "Lower ndots for clients that call external names (`dnsConfig.options: [{name: ndots, value: \"2\"}]`) or use fully qualified names with a trailing dot",
                "Run NodeLocal DNSCache to absorb repeated queries and spread upstream traffic over all nodes",
                "Spread CoreDNS replicas across nodes/zones (topologySpreadConstraints, podAntiAffinity) and autoscale them (cluster-proportional-autoscaler)",
            ])
            .docs([DOC_DNS, DOC_EKS_DNS])
            .related(ResourceRef::namespaced("Deployment", "kube-system", "coredns")),
        )
    }
}

// ---------------------------------------------------------------------------

struct CorednsCapacity;

impl Hypothesis<DnsCase> for CorednsCapacity {
    fn root_cause(&self) -> RootCause {
        RootCause::CorednsCapacity
    }

    fn looks_for(&self) -> &'static str {
        "CoreDNS runs a single replica or all replicas on one node, is CPU-throttled or near its \
         CPU limit, or rejects queries (coredns_forward_max_concurrent_rejects_total)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &DnsCase) -> Option<Assessment> {
        let pods = coredns_pods(snap);
        if pods.is_empty() {
            return None;
        }
        let nodes = coredns_nodes(snap);
        let mut conf: f64 = 0.3;
        let mut signals = 0;
        let mut evidence = Vec::new();
        let mut why = Vec::new();
        if pods.len() == 1 {
            conf += 0.15;
            signals += 1;
            why.push("CoreDNS runs a single replica".to_owned());
        } else if nodes.len() == 1 {
            conf += 0.2;
            signals += 1;
            let node = nodes.iter().next().cloned().unwrap_or_default();
            why.push(format!(
                "all {} CoreDNS replicas run on the same node `{node}`",
                pods.len()
            ));
            evidence.push(
                Evidence::field(
                    &ResourceRef::namespaced("Deployment", "kube-system", "coredns"),
                    "pods[*].spec.nodeName",
                    format!("{} replicas, all on {node}", pods.len()),
                )
                .note("no spread: one node's network and CPU carry all cluster DNS"),
            );
        }
        // CoreDNS throttled.
        let throttled: Vec<(String, f64)> = snap
            .metrics
            .iter()
            .filter(|s| {
                s.name == CFS_THROTTLED_PERIODS
                    && s.label("pod").is_some_and(|p| p.starts_with("coredns"))
            })
            .filter_map(|t| {
                let p = t.label("pod")?;
                let periods = snap
                    .metrics
                    .iter()
                    .find(|s| s.name == CFS_PERIODS && s.label("pod") == Some(p))?;
                let (a, b) = (
                    metrics::counter_increase(&t.points),
                    metrics::counter_increase(&periods.points),
                );
                (b > 0.0 && a / b >= 0.2).then(|| (p.to_owned(), a / b))
            })
            .collect();
        if let Some((p, r)) = throttled.first() {
            conf += 0.15;
            signals += 1;
            why.push(format!(
                "CoreDNS pod `{p}` is CPU-throttled in {:.0}% of periods",
                r * 100.0
            ));
        }
        let rejects = increase_by(&snap.metrics, "max_concurrent_rejects", "pod");
        let rejected: f64 = rejects.values().sum();
        if rejected > 0.0 {
            conf += 0.2;
            signals += 1;
            why.push(format!(
                "CoreDNS rejected {rejected:.0} queries at its forward concurrency limit"
            ));
            evidence.push(Evidence::metric(
                "coredns_forward_max_concurrent_rejects_total",
                format!("+{rejected:.0}"),
            ));
        }
        if signals == 0 {
            return Some(Assessment::ruled_out(
                RootCause::CorednsCapacity,
                format!(
                    "{} CoreDNS replicas on {} node(s), not throttled, no rejected queries",
                    pods.len(),
                    nodes.len()
                ),
            ));
        }
        // When search-path amplification is visible, capacity is the amplifier.
        if !search_expansions(snap).is_empty() {
            conf -= 0.1;
            why.push("(but the load itself comes from search-path amplification)".to_owned());
        }
        let _ = case;
        Some(
            Assessment::new(
                RootCause::CorednsCapacity,
                conf,
                format!("{}: cluster DNS does not have the capacity or spread to answer in time.", why.join("; ")),
            )
            .evidence(evidence)
            .remediation([
                "Run at least 2 CoreDNS replicas spread across nodes and zones (topologySpreadConstraints / podAntiAffinity)",
                "Autoscale CoreDNS with the cluster-proportional-autoscaler and remove or raise its CPU limit",
                "Deploy NodeLocal DNSCache",
            ])
            .docs([DOC_EKS_DNS])
            .related(ResourceRef::namespaced("Deployment", "kube-system", "coredns")),
        )
    }
}

// ---------------------------------------------------------------------------

struct ResolverThrottling;

impl Hypothesis<DnsCase> for ResolverThrottling {
    fn root_cause(&self) -> RootCause {
        RootCause::DnsResolverThrottling
    }

    fn looks_for(&self) -> &'static str {
        "Node ethtool `linklocal_allowance_exceeded` rising (EC2 drops packets to the VPC resolver \
         beyond ~1024 pps per ENI), especially on the nodes that host CoreDNS; CoreDNS logs upstream \
         i/o timeouts to the VPC resolver."
    }

    fn assess(&self, snap: &ClusterSnapshot, _case: &DnsCase) -> Option<Assessment> {
        let drops = linklocal_drops(snap);
        let upstream: Vec<&LogRecord> = coredns_logs(snap)
            .filter(|l| {
                regex!(r"(?i)(\[ERROR\].*(i/o timeout|read udp|SERVFAIL)|upstream.*timeout)")
                    .is_match(&l.message)
            })
            .collect();
        if drops.is_empty() {
            return Some(Assessment::ruled_out(
                RootCause::DnsResolverThrottling,
                "no node reports linklocal allowance drops",
            ));
        }
        let mut conf: f64 = 0.55;
        let total: f64 = drops.iter().map(|d| d.1).sum();
        let cnodes = coredns_nodes(snap);
        let on_coredns = drops
            .iter()
            .filter(|(n, _)| cnodes.iter().any(|c| node_matches(snap, c, n)))
            .count();
        let mut evidence = vec![
            Evidence::metric(
                format!(
                    "node_ethtool_linklocal_allowance_exceeded{{node=\"{}\"}}",
                    drops[0].0
                ),
                format!("+{total:.0} packets dropped across {} node(s)", drops.len()),
            )
            .note("EC2 drops DNS packets to the VPC resolver beyond the per-ENI allowance"),
        ];
        if on_coredns > 0 {
            conf += 0.1;
        }
        if let Some(l) = upstream.first() {
            conf += 0.1;
            evidence.push(
                Evidence::log(l.source.clone(), l.excerpt(200)).note("CoreDNS upstream timeouts"),
            );
        }
        if !search_expansions(snap).is_empty() {
            conf -= 0.15;
        }
        Some(
            Assessment::new(
                RootCause::DnsResolverThrottling,
                conf,
                format!(
                    "Packets to the upstream resolver are being dropped ({total:.0} linklocal allowance drops{}). \
                     Above ~1024 packets/s per ENI, EC2 silently drops DNS traffic to the VPC resolver, so lookups time out.",
                    if on_coredns > 0 { " on the nodes hosting CoreDNS" } else { "" }
                ),
            )
            .evidence(evidence)
            .remediation([
                "Cut the packet rate: NodeLocal DNSCache, CoreDNS cache tuning, fewer search-path queries (ndots)",
                "Spread CoreDNS over more nodes so the per-ENI allowance is shared",
            ])
            .docs([DOC_EKS_DNS]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use crate::snapshot::{AwsData, SnapshotMeta};
    use serde_json::json;

    fn log(source: &str, msg: &str) -> LogRecord {
        LogRecord::new(source, msg)
    }

    fn coredns_pod(name: &str, node: &str) -> serde_json::Value {
        json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "kube-system", "labels": {"k8s-app": "kube-dns"}},
            "spec": {"nodeName": node, "containers": [{"name": "coredns"}]}, "status": {"phase": "Running"}})
    }

    fn client_logs(n: usize) -> Vec<LogRecord> {
        (0..n)
            .map(|_| log("shop/checkout-7d-x/app", "payment call failed: dial tcp: lookup api.payments.example.com on 172.20.0.10:53: read udp 10.0.1.5:40000->172.20.0.10:53: i/o timeout"))
            .collect()
    }

    fn snap(
        items: Vec<serde_json::Value>,
        logs: Vec<LogRecord>,
        metrics: Vec<Series>,
    ) -> ClusterSnapshot {
        ClusterSnapshot::from_parts(
            SnapshotMeta::default(),
            items,
            metrics,
            logs,
            AwsData::default(),
        )
    }

    #[test]
    fn search_path_expansion_is_ndots_amplification() {
        let mut logs = client_logs(6);
        for d in [
            "shop.svc.cluster.local",
            "svc.cluster.local",
            "cluster.local",
            "eu-west-1.compute.internal",
        ] {
            logs.push(log(
                "kube-system/coredns-5d-a/coredns",
                &format!("[INFO] 10.0.1.5:40000 - 1 \"A IN api.payments.example.com.{d}. udp 60 false 512\" NXDOMAIN qr,aa,rd 150 0.0001s"),
            ));
        }
        let s = snap(
            vec![
                coredns_pod("coredns-5d-a", "n1"),
                coredns_pod("coredns-5d-b", "n1"),
            ],
            logs,
            vec![],
        );
        let f = &rule().evaluate(&s)[0];
        assert_eq!(f.root_cause, RootCause::DnsNdotsAmplification, "{f:#?}");
        assert!(
            f.summary.contains("api.payments.example.com"),
            "{}",
            f.summary
        );
    }

    #[test]
    fn colocated_coredns_without_amplification_is_capacity() {
        let s = snap(
            vec![
                coredns_pod("coredns-5d-a", "n1"),
                coredns_pod("coredns-5d-b", "n1"),
            ],
            client_logs(8),
            vec![Series {
                name: "coredns_forward_max_concurrent_rejects_total".into(),
                labels: [("pod".to_owned(), "coredns-5d-a".to_owned())].into(),
                points: vec![(0.0, 0.0), (60.0, 120.0), (120.0, 400.0)],
            }],
        );
        let f = &rule().evaluate(&s)[0];
        assert_eq!(f.root_cause, RootCause::CorednsCapacity, "{f:#?}");
    }

    #[test]
    fn a_few_transient_errors_are_ignored() {
        let s = snap(
            vec![coredns_pod("coredns-5d-a", "n1")],
            client_logs(2),
            vec![],
        );
        assert!(rule().evaluate(&s).is_empty());
    }
}
