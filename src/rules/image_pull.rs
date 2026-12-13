//! `image-pull-backoff`: the kubelet cannot pull an image. Auth, tag or throttling?

use k8s_openapi::api::core::v1::Pod;

use super::common::{dedupe_by, pod_events, regex};
use crate::analysis::pod;
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::ClusterSnapshot;

const DOC_IMAGES: &str = "https://kubernetes.io/docs/concepts/containers/images/";
const DOC_ECR: &str = "https://docs.aws.amazon.com/AmazonECR/latest/userguide/ECR_on_EKS.html";

pub fn rule() -> DifferentialRule<PullSymptom> {
    let meta = RuleMeta::new(
        "image-pull-backoff",
        "Image cannot be pulled",
        Severity::High,
        Category::Reliability,
    )
    .describe(
        "Detects ErrImagePull / ImagePullBackOff / InvalidImageName and classifies the \
         registry's answer: credentials rejected (ECR permissions, missing imagePullSecret), \
         repository/tag not found, or rate limiting.",
    )
    .docs([DOC_IMAGES]);
    DifferentialRule::new(meta, PullSymptom)
        .with(PullHypothesis {
            root_cause: RootCause::RegistryRateLimit,
            looks_for: "`toomanyrequests` / HTTP 429 / `pull rate limit` from the registry.",
        })
        .with(PullHypothesis {
            root_cause: RootCause::ImageNotFound,
            looks_for: "`manifest unknown`, `not found`, `repository does not exist` or `InvalidImageName`.",
        })
        .with(PullHypothesis {
            root_cause: RootCause::RegistryAuthFailure,
            looks_for: "HTTP 401/403, `no basic auth credentials`, `authorization token has expired`, \
                        `not authorized to perform: ecr:BatchGetImage`.",
        })
}

#[derive(Debug, Clone)]
pub struct PullCase {
    pub pod: Pod,
    pub container: String,
    pub workload: ResourceRef,
    pub image: String,
    pub reason: String,
    pub messages: Vec<String>,
}

pub struct PullSymptom;

impl Symptom for PullSymptom {
    type Case = PullCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<PullCase> {
        let mut cases = Vec::new();
        for p in &snap.k8s.pods {
            for st in pod::statuses(p) {
                let Some(w) = st.state.as_ref().and_then(|s| s.waiting.as_ref()) else {
                    continue;
                };
                let reason = w.reason.clone().unwrap_or_default();
                if !matches!(
                    reason.as_str(),
                    "ErrImagePull" | "ImagePullBackOff" | "InvalidImageName" | "ErrImageNeverPull"
                ) {
                    continue;
                }
                let mut messages: Vec<String> = w.message.iter().cloned().collect();
                messages.extend(
                    pod_events(
                        snap,
                        p,
                        regex!(r"(?i)(failed to pull|pull image|ErrImagePull|InvalidImageName)"),
                    )
                    .into_iter()
                    .map(|(_, m, _, _)| m.to_owned()),
                );
                let image = pod::container(p, &st.name)
                    .and_then(|c| c.image.clone())
                    .unwrap_or_else(|| st.image.clone());
                cases.push(PullCase {
                    pod: p.clone(),
                    container: st.name.clone(),
                    workload: snap.owner_workload(p),
                    image,
                    reason,
                    messages,
                });
            }
        }
        dedupe_by(
            cases,
            |c| (c.workload.clone(), c.container.clone()),
            |c| c.messages.len(),
        )
    }

    fn subject(&self, case: &PullCase) -> (ResourceRef, Vec<ResourceRef>) {
        (case.workload.clone(), vec![pod::pod_ref(&case.pod)])
    }

    fn headline(&self, case: &PullCase) -> String {
        format!("Image `{}` cannot be pulled ({})", case.image, case.reason)
    }

    fn symptom_evidence(&self, case: &PullCase) -> Vec<Evidence> {
        let pr = pod::pod_ref(&case.pod);
        let mut ev = vec![Evidence::field(
            &pr,
            &format!(
                "{}.state.waiting.reason",
                pod::status_path(&case.pod, &case.container)
            ),
            &case.reason,
        )];
        if let Some(m) = case.messages.iter().max_by_key(|m| m.len()) {
            ev.push(Evidence::event(&pr, "Failed", m.clone()));
        }
        ev
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &PullCase) -> Option<Assessment> {
        Some(
            Assessment::new(
                RootCause::Undetermined,
                0.3,
                format!(
                    "`{}` cannot be pulled, but the registry error was not captured.",
                    case.image
                ),
            )
            .remediation(["`kubectl describe pod` and read the `Failed to pull image` event"]),
        )
    }
}

struct PullHypothesis {
    root_cause: RootCause,
    looks_for: &'static str,
}

impl Hypothesis<PullCase> for PullHypothesis {
    fn root_cause(&self) -> RootCause {
        self.root_cause
    }

    fn looks_for(&self) -> &'static str {
        self.looks_for
    }

    fn assess(&self, _snap: &ClusterSnapshot, case: &PullCase) -> Option<Assessment> {
        let is_ecr = case.image.contains(".dkr.ecr.") && case.image.contains(".amazonaws.com");
        let (re, conf) = match self.root_cause {
            RootCause::RegistryRateLimit => (
                regex!(r"(?i)(toomanyrequests|429 Too Many Requests|pull rate limit)"),
                0.92,
            ),
            RootCause::ImageNotFound => (
                regex!(
                    r"(?i)(manifest unknown|manifest for \S+ not found|: not found|repository does not exist|name unknown|NotFound|invalid reference format|InvalidImageName)"
                ),
                0.88,
            ),
            _ => (
                regex!(
                    r"(?i)(401 Unauthorized|403 Forbidden|\bunauthorized\b|no basic auth credentials|authorization token has expired|authentication required|not authorized to perform: ecr:|denied: )"
                ),
                0.86,
            ),
        };
        let hit = case
            .messages
            .iter()
            .chain(std::iter::once(&case.reason))
            .find(|m| re.is_match(m))?;
        // Docker Hub answers "pull access denied ... repository does not exist or may
        // require 'docker login'": prefer not-found for that wording.
        let conf = if self.root_cause == RootCause::RegistryAuthFailure
            && hit.contains("repository does not exist")
        {
            0.5
        } else {
            conf
        };
        let (summary, remediation, docs): (String, Vec<&str>, Vec<&str>) = match self.root_cause {
            RootCause::RegistryRateLimit => (
                format!("The registry is throttling pulls of `{}`.", case.image),
                vec![
                    "Mirror base images to ECR (pull-through cache) instead of anonymous Docker Hub pulls",
                    "Authenticate pulls with an imagePullSecret to get a higher limit",
                ],
                vec![DOC_IMAGES],
            ),
            RootCause::ImageNotFound => (
                format!(
                    "The image reference `{}` does not exist in the registry (wrong tag, deleted image or typo).",
                    case.image
                ),
                vec![
                    "Check the tag exists (`aws ecr describe-images --repository-name <repo> --image-ids imageTag=<tag>`)",
                    "Check the CI pipeline actually pushed this tag; consider ECR lifecycle rules that expire images",
                    "Deploy by immutable digest to avoid tag drift",
                ],
                vec![DOC_IMAGES],
            ),
            _ if is_ecr => (
                format!(
                    "ECR rejected the pull of `{}`: the node role (or IRSA for the kubelet credential provider) lacks ECR read permissions or the repository policy denies this account.",
                    case.image
                ),
                vec![
                    "Attach `AmazonEC2ContainerRegistryReadOnly` (ecr:GetAuthorizationToken, ecr:BatchGetImage, ecr:GetDownloadUrlForLayer) to the node IAM role",
                    "For cross-account repositories, allow the node role in the repository policy",
                    "Check VPC endpoints (ecr.api, ecr.dkr, s3) in private clusters",
                ],
                vec![DOC_ECR],
            ),
            _ => (
                format!("The registry rejected credentials for `{}`.", case.image),
                vec![
                    "Create/refresh the imagePullSecret and reference it from the pod or ServiceAccount",
                    "Check the secret is in the pod's namespace and of type kubernetes.io/dockerconfigjson",
                ],
                vec![DOC_IMAGES],
            ),
        };
        Some(
            Assessment::new(self.root_cause, conf, summary)
                .evidence([Evidence::event(
                    &pod::pod_ref(&case.pod),
                    "Failed",
                    hit.clone(),
                )])
                .remediation(remediation)
                .docs(docs),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Rule;
    use serde_json::json;

    fn snap(image: &str, message: &str) -> ClusterSnapshot {
        ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "a"},
             "spec": {"containers": [{"name": "app", "image": image}]},
             "status": {"phase": "Pending", "containerStatuses": [{"name": "app", "ready": false, "restartCount": 0,
                "image": image, "imageID": "", "state": {"waiting": {"reason": "ImagePullBackOff", "message": message}}}]}}
        ]}))
    }

    #[test]
    fn classifies_registry_errors() {
        let ecr = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/api:1.2.3";
        let cases = [
            (
                ecr,
                "failed to resolve reference: unexpected status from HEAD request: 403 Forbidden",
                RootCause::RegistryAuthFailure,
            ),
            (
                ecr,
                "rpc error: failed to resolve reference \"x\": not found",
                RootCause::ImageNotFound,
            ),
            (
                "nginx:1.27",
                "toomanyrequests: You have reached your pull rate limit.",
                RootCause::RegistryRateLimit,
            ),
            (
                "acme/private:1",
                "pull access denied for acme/private, repository does not exist or may require 'docker login': denied: requested access to the resource is denied",
                RootCause::ImageNotFound,
            ),
        ];
        for (image, msg, want) in cases {
            let f = &rule().evaluate(&snap(image, msg))[0];
            assert_eq!(f.root_cause, want, "{msg}");
        }
    }
}
