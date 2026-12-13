//! Stable root-cause category slugs.
//!
//! Every finding is classified into exactly one [`RootCause`]. The slugs are a
//! public contract: the shared scenario catalog (`scenarios/**/expected.json`,
//! field `root_cause_category`) and any other tool that uses the catalog scores against
//! them with an exact string match. Add new variants freely; never rename an
//! existing slug (add an alias instead).
//!
//! Run `kdoctor categories` to print the list, or `--output json` to consume it
//! from another tool.
//!
//! Aliases exist so that ground truth written with a more specific slug (e.g.
//! the fault-injection lab's `memory-limit-below-working-set`) scores against the same
//! category. Prefer the canonical slug in new scenarios.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! root_causes {
    ($(
        $(#[$doc:meta])*
        $variant:ident => $slug:literal, $group:literal, $desc:literal $(, aliases = [$($alias:literal),*])?;
    )*) => {
        /// Root-cause category. See the module docs for the stability contract.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum RootCause {
            $( $(#[$doc])* $variant, )*
        }

        impl RootCause {
            /// Every known category, in documentation order.
            pub const ALL: &'static [RootCause] = &[$(RootCause::$variant),*];

            /// The stable kebab-case slug.
            pub const fn slug(self) -> &'static str {
                match self { $(RootCause::$variant => $slug,)* }
            }

            /// The symptom family this category belongs to.
            pub const fn group(self) -> &'static str {
                match self { $(RootCause::$variant => $group,)* }
            }

            /// One-line human description.
            pub const fn description(self) -> &'static str {
                match self { $(RootCause::$variant => $desc,)* }
            }

            /// Deprecated or alternative spellings accepted when parsing.
            pub fn aliases(self) -> &'static [&'static str] {
                match self { $(RootCause::$variant => &[$($($alias),*)?],)* }
            }
        }
    };
}

root_causes! {
    // --- OOMKilled -------------------------------------------------------
    /// Usage grows without bound until the limit, independent of load.
    ApplicationMemoryLeak => "application-memory-leak", "oomkilled",
        "Application leaks memory; usage grows until the limit regardless of traffic", aliases = ["memory-leak"];
    /// The memory limit is below the normal working set (often after a change).
    MemoryLimitTooLow => "memory-limit-too-low", "oomkilled",
        "Memory limit is below the steady-state working set (often after a recent change)", aliases = ["limit-too-low", "memory-limit-below-working-set"];
    /// Memory follows request rate and a burst pushed it over the limit.
    TrafficSpike => "traffic-spike", "oomkilled",
        "A burst of traffic pushed per-request memory over the limit; autoscaling did not react", aliases = ["traffic-spike-memory", "traffic-spike-per-request-memory"];
    /// A sidecar, not the main container, is the one being OOMKilled.
    SidecarMemoryBloat => "sidecar-memory-bloat", "oomkilled",
        "A sidecar container (log shipper, proxy) is the one exhausting memory", aliases = ["sidecar-bloat", "sidecar-unbounded-buffer"];

    // --- CrashLoopBackOff --------------------------------------------------
    /// A referenced Secret/ConfigMap/key or required env var is missing.
    MissingSecretOrConfig => "missing-secret-or-config", "crashloop",
        "A referenced Secret, ConfigMap, key or required environment variable is missing", aliases = ["missing-config", "missing-secret", "missing-secret-env-var"];
    /// The liveness probe kills the container before a slow start completes.
    LivenessProbeTooAggressive => "liveness-probe-too-aggressive", "crashloop",
        "Liveness probe kills the container before its (slow) startup completes", aliases = ["liveness-kills-slow-start", "liveness-probe-kills-slow-startup"];
    /// Image built for another CPU architecture (exec format error).
    ImageArchitectureMismatch => "image-architecture-mismatch", "crashloop",
        "Image was built for a different CPU architecture than the node (exec format error)", aliases = ["arch-mismatch"];
    /// command/args point at a binary that does not exist or is not executable.
    InvalidContainerCommand => "invalid-container-command", "crashloop",
        "Container command/entrypoint does not exist or is not executable", aliases = ["bad-command"];
    /// The process itself exits with an error (generic application crash).
    ApplicationCrash => "application-crash", "crashloop",
        "The application process exits with an error on its own";
    /// The liveness probe checks a downstream dependency, so a dependency
    /// outage restarts every replica at once.
    LivenessProbeChecksDependency => "liveness-probe-checks-dependency", "crashloop",
        "Liveness probe checks a downstream dependency (DB, cache, API); when it fails, every replica is restarted together", aliases = ["liveness-checks-dependency", "liveness-probe-checks-database", "liveness-depends-on-dependency"];

    // --- Latency / degradation ---------------------------------------------
    /// CFS quota throttling stalls the process even though average CPU is low.
    CpuCfsThrottling => "cpu-cfs-throttling", "latency",
        "CPU limit causes CFS quota throttling: bursts stall for the rest of each 100ms period, inflating tail latency at low average CPU", aliases = ["cpu-throttling", "cfs-throttling", "cpu-limit-throttling"];
    /// Search-path expansion (ndots:5) multiplies DNS queries per lookup.
    DnsNdotsAmplification => "dns-ndots-amplification", "latency",
        "ndots:5 search-path expansion multiplies every external lookup into several NXDOMAIN queries, overloading CoreDNS or the upstream resolver", aliases = ["dns-ndots-amplification-resolver-throttling", "ndots-amplification", "dns-search-path-amplification"];
    /// CoreDNS lacks capacity (too few replicas, co-located on one node, throttled).
    CorednsCapacity => "coredns-capacity", "latency",
        "CoreDNS is under-provisioned or concentrated (too few replicas, all on one node, CPU-throttled), so lookups time out", aliases = ["coredns-overload", "coredns-overloaded", "coredns-replicas-colocated"];
    /// Packets to the VPC resolver exceed the per-ENI link-local allowance.
    DnsResolverThrottling => "dns-resolver-throttling", "latency",
        "Upstream resolver throttles DNS packets (e.g. the EC2 per-ENI link-local packet allowance to the VPC resolver)", aliases = ["vpc-resolver-throttling", "linklocal-allowance-exceeded"];

    // --- Node drain / upgrade ---------------------------------------------
    /// A PodDisruptionBudget allows zero disruptions, so eviction is refused.
    PdbBlocksEviction => "pdb-blocks-eviction", "drain",
        "A PodDisruptionBudget currently allows 0 disruptions, so evictions are refused and the node drain/upgrade cannot finish", aliases = ["pdb-blocks-drain", "pdb-blocking-drain", "pod-eviction-failure"];
    /// A wildcard toleration lets evicted pods land back on the draining node.
    WildcardTolerationBlocksDrain => "wildcard-toleration-blocks-drain", "drain",
        "A workload tolerates every taint (`operator: Exists` without a key), so its evicted pods are rescheduled onto the cordoned node and the drain never finishes", aliases = ["toleration-reschedules-onto-draining-node", "tolerate-all-reschedules-pod", "toleration-reschedules-pod"];

    // --- Pending -----------------------------------------------------------
    /// No node has enough allocatable CPU/memory/GPU/pod slots.
    InsufficientNodeResources => "insufficient-node-resources", "pending",
        "No node has enough allocatable CPU, memory, GPU or pod slots", aliases = ["insufficient-resources", "insufficient-cpu-capacity", "insufficient-memory-capacity"];
    /// The VPC CNI cannot assign pod IPs (subnet or ENI exhaustion).
    VpcCniIpExhaustion => "vpc-cni-ip-exhaustion", "pending",
        "Amazon VPC CNI cannot assign pod IPs: subnet or ENI/IP capacity exhausted", aliases = ["ip-exhaustion", "vpc-cni-subnet-ip-exhaustion"];
    /// Nodes carry taints the pod does not tolerate.
    UntoleratedTaint => "untolerated-taint", "pending",
        "Every candidate node has a taint the pod does not tolerate", aliases = ["taint-mismatch", "missing-toleration-for-node-taint"];
    /// nodeSelector/affinity matches no node.
    NodeSelectorMismatch => "node-selector-mismatch", "pending",
        "nodeSelector or node affinity matches no schedulable node", aliases = ["selector-mismatch"];
    /// The bound volume lives in an AZ with no eligible node.
    VolumeZoneMismatch => "volume-zone-mismatch", "pending",
        "The pod's PersistentVolume is pinned to an availability zone with no eligible node", aliases = ["pvc-az-mismatch", "pvc-zone-mismatch", "pv-zone-affinity-conflict"];
    /// The PVC never bound (no StorageClass / provisioner failure).
    PvcUnbound => "pvc-unbound", "pending",
        "PersistentVolumeClaim is not bound (missing StorageClass or provisioner failure)";

    // --- Service unreachable ----------------------------------------------
    /// Service selector matches no pods.
    ServiceSelectorMismatch => "service-selector-mismatch", "service-unreachable",
        "Service selector does not match the labels of any pod";
    /// Service targetPort is not a port the container listens on.
    ServiceTargetPortMismatch => "service-target-port-mismatch", "service-unreachable",
        "Service targetPort does not match the port the container listens on", aliases = ["wrong-target-port"];
    /// Backends exist but none are Ready.
    NoReadyEndpoints => "no-ready-endpoints", "service-unreachable",
        "Service has matching pods but none are Ready, so there are no ready endpoints";
    /// A NetworkPolicy blocks the client from reaching the backends.
    NetworkPolicyDeny => "networkpolicy-deny", "service-unreachable",
        "A NetworkPolicy isolates the backends and does not admit the calling client", aliases = ["network-policy-deny"];

    // --- ImagePullBackOff ---------------------------------------------------
    /// Registry rejected credentials (ECR auth, missing imagePullSecret).
    RegistryAuthFailure => "registry-auth-failure", "image-pull",
        "Registry rejected the pull credentials (ECR permissions, missing imagePullSecret)", aliases = ["ecr-auth"];
    /// Repository or tag does not exist.
    ImageNotFound => "image-not-found", "image-pull",
        "The image repository or tag does not exist", aliases = ["missing-tag"];
    /// Registry throttled pulls (Docker Hub rate limit).
    RegistryRateLimit => "registry-rate-limit", "image-pull",
        "The registry is throttling pulls (e.g. Docker Hub anonymous rate limit)", aliases = ["rate-limit"];

    // --- IAM / IRSA ----------------------------------------------------------
    /// ServiceAccount lacks the eks.amazonaws.com/role-arn annotation.
    IrsaMissingSaAnnotation => "irsa-missing-sa-annotation", "aws-access-denied",
        "ServiceAccount has no eks.amazonaws.com/role-arn annotation (or pods predate it); SDK falls back to the node role";
    /// The role-arn annotation is malformed or points at a non-existent role.
    IrsaInvalidRoleAnnotation => "irsa-invalid-role-annotation", "aws-access-denied",
        "The eks.amazonaws.com/role-arn annotation is malformed or names a role that does not exist";
    /// Role trust policy sub/aud condition does not match the ServiceAccount.
    IrsaTrustPolicyMismatch => "irsa-trust-policy-mismatch", "aws-access-denied",
        "Role trust policy sub/aud condition does not match system:serviceaccount:<ns>:<name>", aliases = ["trust-policy-sub-mismatch"];
    /// The cluster's OIDC issuer is not registered as an IAM OIDC provider.
    IrsaOidcProviderMissing => "irsa-oidc-provider-missing", "aws-access-denied",
        "The cluster's OIDC issuer is not registered as an IAM OIDC identity provider", aliases = ["missing-oidc-provider"];
    /// Credentials work, but the role's policies lack the action.
    IamPolicyMissingPermission => "iam-policy-missing-permission", "aws-access-denied",
        "Role is assumed correctly but its permission policies do not allow the action", aliases = ["policy-missing-action"];

    // --- Hygiene / risk ------------------------------------------------------
    /// Containers without CPU/memory requests or memory limits.
    MissingResourceRequests => "missing-resource-requests", "hygiene",
        "Containers without CPU/memory requests or a memory limit";
    /// No readiness/liveness probes.
    MissingHealthProbes => "missing-health-probes", "hygiene",
        "Containers without readiness/liveness probes";
    /// `:latest` or untagged images.
    MutableImageTag => "mutable-image-tag", "hygiene",
        "Image uses :latest or no tag, so rollouts are not reproducible";
    /// Single replica and no PodDisruptionBudget.
    NoDisruptionBudget => "no-disruption-budget", "hygiene",
        "Single replica without a PodDisruptionBudget: any drain or node loss is an outage";
    /// Manifest uses a deprecated/removed apiVersion.
    DeprecatedApiVersion => "deprecated-api-version", "hygiene",
        "Object uses a deprecated or removed Kubernetes apiVersion";
    /// Generic security posture issue (used by declarative rules).
    SecurityMisconfiguration => "security-misconfiguration", "hygiene",
        "Security posture issue (privileged, host namespaces, root user, ...)";
    /// Generic configuration issue (used by declarative rules).
    ConfigurationHygiene => "configuration-hygiene", "hygiene",
        "General configuration issue";
    /// A non-DaemonSet workload tolerates every taint.
    WildcardToleration => "wildcard-toleration", "hygiene",
        "A Deployment/StatefulSet tolerates every taint (`operator: Exists` without a key), including cordon and NoExecute taints";

    /// Evidence was not sufficient to discriminate between known causes.
    Undetermined => "undetermined", "generic",
        "Symptom detected, but evidence is not sufficient to pick a root cause";
}

impl RootCause {
    /// Parses a slug or alias. Case-insensitive.
    pub fn from_slug(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL
            .iter()
            .copied()
            .find(|rc| rc.slug() == s || rc.aliases().contains(&s.as_str()))
    }
}

impl fmt::Display for RootCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// Error returned when parsing an unknown root-cause slug.
#[derive(Debug, thiserror::Error)]
#[error("unknown root-cause category `{0}` (run `kdoctor categories` for the list)")]
pub struct UnknownRootCause(pub String);

impl FromStr for RootCause {
    type Err = UnknownRootCause;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug(s).ok_or_else(|| UnknownRootCause(s.to_string()))
    }
}

impl Serialize for RootCause {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.slug())
    }
}

impl<'de> Deserialize<'de> for RootCause {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn slugs_and_aliases_are_unique() {
        let mut seen = HashSet::new();
        for rc in RootCause::ALL {
            assert!(seen.insert(rc.slug()), "duplicate slug {}", rc.slug());
            for a in rc.aliases() {
                assert!(seen.insert(a), "alias {a} collides");
            }
        }
    }

    #[test]
    fn slugs_are_kebab_case() {
        let re = regex::Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$").unwrap();
        for rc in RootCause::ALL {
            assert!(re.is_match(rc.slug()), "{}", rc.slug());
        }
    }

    #[test]
    fn round_trips_through_serde_and_aliases() {
        let rc: RootCause = serde_json::from_str("\"application-memory-leak\"").unwrap();
        assert_eq!(rc, RootCause::ApplicationMemoryLeak);
        assert_eq!(
            serde_json::to_string(&rc).unwrap(),
            "\"application-memory-leak\""
        );
        assert_eq!(
            RootCause::from_slug("sidecar-bloat"),
            Some(RootCause::SidecarMemoryBloat)
        );
        assert!("nope".parse::<RootCause>().is_err());
    }
}
