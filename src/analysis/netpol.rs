//! NetworkPolicy evaluation: is traffic from pod A to pod B on port P allowed?
//!
//! Implements the Kubernetes semantics that matter for diagnosis: policies are
//! additive allow-lists; a pod is isolated for a direction once any policy
//! selecting it lists that direction; peers combine `podSelector`,
//! `namespaceSelector` (incl. the automatic `kubernetes.io/metadata.name`
//! label) and `ipBlock`; ports match by number, range or name.

use std::net::Ipv4Addr;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicyPeer, NetworkPolicyPort};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use super::selector::{self, Labels};
use crate::snapshot::{ClusterSnapshot, labels, name_of};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Ingress,
    Egress,
}

/// The destination port of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortRef {
    pub number: Option<i32>,
    pub name: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No policy selects the pod for this direction: everything is allowed.
    NotIsolated,
    Allowed {
        policy: String,
    },
    /// Isolated, and none of these selecting policies admits the peer.
    Denied {
        policies: Vec<String>,
    },
}

impl Verdict {
    pub fn is_denied(&self) -> bool {
        matches!(self, Verdict::Denied { .. })
    }
}

fn ns_of(pod: &Pod) -> &str {
    pod.metadata.namespace.as_deref().unwrap_or("default")
}

/// Namespace labels, always including `kubernetes.io/metadata.name`.
pub fn namespace_labels(snap: &ClusterSnapshot, ns: &str) -> Labels {
    let mut l = snap
        .k8s
        .namespaces
        .iter()
        .find(|n| name_of(&n.metadata) == ns)
        .map(|n| labels(&n.metadata).clone())
        .unwrap_or_default();
    l.insert("kubernetes.io/metadata.name".into(), ns.to_owned());
    l
}

fn policy_types(p: &NetworkPolicy) -> (bool, bool) {
    let Some(spec) = &p.spec else {
        return (false, false);
    };
    match &spec.policy_types {
        Some(types) => (
            types.iter().any(|t| t == "Ingress"),
            types.iter().any(|t| t == "Egress"),
        ),
        None => (true, spec.egress.is_some()),
    }
}

/// Policies that select `pod` and isolate it in `dir`.
pub fn selecting<'a>(
    snap: &'a ClusterSnapshot,
    pod: &Pod,
    dir: Direction,
) -> Vec<&'a NetworkPolicy> {
    let pod_labels = labels(&pod.metadata);
    snap.k8s
        .network_policies
        .iter()
        .filter(|p| p.metadata.namespace.as_deref() == Some(ns_of(pod)))
        .filter(|p| {
            let sel = p
                .spec
                .as_ref()
                .and_then(|s| s.pod_selector.clone())
                .unwrap_or_default();
            selector::matches(&sel, pod_labels)
        })
        .filter(|p| {
            let (ing, eg) = policy_types(p);
            match dir {
                Direction::Ingress => ing,
                Direction::Egress => eg,
            }
        })
        .collect()
}

fn ip_in_cidr(ip: &str, cidr: &str) -> bool {
    let (Ok(ip), Some((net, bits))) = (ip.parse::<Ipv4Addr>(), cidr.split_once('/')) else {
        return false;
    };
    let (Ok(net), Ok(bits)) = (net.parse::<Ipv4Addr>(), bits.parse::<u32>()) else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn peer_matches(
    snap: &ClusterSnapshot,
    policy_ns: &str,
    peer: &NetworkPolicyPeer,
    other: &Pod,
) -> bool {
    if let Some(block) = &peer.ip_block {
        let Some(ip) = other.status.as_ref().and_then(|s| s.pod_ip.as_deref()) else {
            return false;
        };
        return ip_in_cidr(ip, &block.cidr)
            && !block.except.iter().flatten().any(|e| ip_in_cidr(ip, e));
    }
    let ns_ok = match &peer.namespace_selector {
        Some(sel) => selector::matches(sel, &namespace_labels(snap, ns_of(other))),
        None => ns_of(other) == policy_ns,
    };
    let pod_ok = peer
        .pod_selector
        .as_ref()
        .is_none_or(|sel| selector::matches(sel, labels(&other.metadata)));
    ns_ok && pod_ok
}

fn port_matches(rule_ports: Option<&Vec<NetworkPolicyPort>>, port: &PortRef) -> bool {
    let Some(ports) = rule_ports.filter(|p| !p.is_empty()) else {
        return true;
    };
    ports.iter().any(|p| {
        let proto_ok = p.protocol.as_deref().unwrap_or("TCP") == port.protocol;
        let port_ok = match &p.port {
            None => true,
            Some(IntOrString::Int(n)) => port.number.is_some_and(|num| match p.end_port {
                Some(end) => (*n..=end).contains(&num),
                None => num == *n,
            }),
            Some(IntOrString::String(name)) => port.name.as_deref() == Some(name.as_str()),
        };
        proto_ok && port_ok
    })
}

/// Evaluates one direction of a connection from `client` to `server`.
pub fn verdict(
    snap: &ClusterSnapshot,
    client: &Pod,
    server: &Pod,
    port: &PortRef,
    dir: Direction,
) -> Verdict {
    let (subject, peer) = match dir {
        Direction::Ingress => (server, client),
        Direction::Egress => (client, server),
    };
    let policies = selecting(snap, subject, dir);
    if policies.is_empty() {
        return Verdict::NotIsolated;
    }
    for p in &policies {
        let ns = p.metadata.namespace.as_deref().unwrap_or_default();
        let spec = p
            .spec
            .as_ref()
            .expect("selecting() filters out spec-less policies");
        let admitted = match dir {
            Direction::Ingress => spec.ingress.iter().flatten().any(|r| {
                let from_ok = r
                    .from
                    .as_ref()
                    .filter(|f| !f.is_empty())
                    .is_none_or(|from| {
                        from.iter()
                            .any(|peer_sel| peer_matches(snap, ns, peer_sel, peer))
                    });
                from_ok && port_matches(r.ports.as_ref(), port)
            }),
            Direction::Egress => spec.egress.iter().flatten().any(|r| {
                let to_ok = r.to.as_ref().filter(|t| !t.is_empty()).is_none_or(|to| {
                    to.iter()
                        .any(|peer_sel| peer_matches(snap, ns, peer_sel, peer))
                });
                to_ok && port_matches(r.ports.as_ref(), port)
            }),
        };
        if admitted {
            return Verdict::Allowed {
                policy: name_of(&p.metadata).to_owned(),
            };
        }
    }
    Verdict::Denied {
        policies: policies
            .iter()
            .map(|p| name_of(&p.metadata).to_owned())
            .collect(),
    }
}

/// Human summary of who a policy admits on ingress: `app=checkout (ns shop); 10.0.0.0/8`.
pub fn describe_ingress_peers(p: &NetworkPolicy) -> String {
    let rules = p.spec.as_ref().and_then(|s| s.ingress.as_ref());
    let Some(rules) = rules.filter(|r| !r.is_empty()) else {
        return "nothing (deny all ingress)".into();
    };
    let mut parts = Vec::new();
    for r in rules {
        match r.from.as_ref().filter(|f| !f.is_empty()) {
            None => parts.push("everyone".to_owned()),
            Some(from) => {
                for peer in from {
                    let mut s = Vec::new();
                    if let Some(ns) = &peer.namespace_selector {
                        s.push(format!("namespaces[{}]", selector::render(ns)));
                    }
                    if let Some(ps) = &peer.pod_selector {
                        s.push(format!("pods[{}]", selector::render(ps)));
                    }
                    if let Some(ip) = &peer.ip_block {
                        s.push(format!("ipBlock {}", ip.cidr));
                    }
                    parts.push(s.join(" & "));
                }
            }
        }
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snap() -> ClusterSnapshot {
        ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop", "labels": {"team": "shop"}}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "api", "namespace": "pay", "labels": {"app": "api"}}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web", "namespace": "shop", "labels": {"app": "web"}},
             "status": {"podIP": "10.0.5.7"}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "worker", "namespace": "pay", "labels": {"app": "worker"}}},
            {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "default-deny", "namespace": "pay"},
             "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}},
            {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "api-from-shop", "namespace": "pay"},
             "spec": {"podSelector": {"matchLabels": {"app": "api"}}, "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {"team": "shop"}}, "podSelector": {"matchLabels": {"app": "web"}}}],
                             "ports": [{"port": 8080, "protocol": "TCP"}]}]}}
        ]}))
    }

    fn port(n: i32) -> PortRef {
        PortRef {
            number: Some(n),
            name: None,
            protocol: "TCP".into(),
        }
    }

    #[test]
    fn evaluates_namespace_and_pod_selectors() {
        let s = snap();
        let api = s.pod("pay", "api").unwrap();
        let web = s.pod("shop", "web").unwrap();
        let worker = s.pod("pay", "worker").unwrap();
        assert!(matches!(
            verdict(&s, web, api, &port(8080), Direction::Ingress),
            Verdict::Allowed { .. }
        ));
        assert!(verdict(&s, web, api, &port(9090), Direction::Ingress).is_denied());
        assert!(verdict(&s, worker, api, &port(8080), Direction::Ingress).is_denied());
        assert_eq!(
            verdict(&s, api, web, &port(80), Direction::Ingress),
            Verdict::NotIsolated
        );
    }

    #[test]
    fn cidr_math() {
        assert!(ip_in_cidr("10.0.5.7", "10.0.0.0/16"));
        assert!(!ip_in_cidr("10.1.5.7", "10.0.0.0/16"));
        assert!(ip_in_cidr("1.2.3.4", "0.0.0.0/0"));
    }

    #[test]
    fn describes_peers() {
        let s = snap();
        let p = s
            .k8s
            .network_policies
            .iter()
            .find(|p| name_of(&p.metadata) == "api-from-shop")
            .unwrap();
        assert_eq!(
            describe_ingress_peers(p),
            "namespaces[team=shop] & pods[app=web]"
        );
    }
}
