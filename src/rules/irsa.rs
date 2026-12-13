//! `aws-access-denied`: pods get AccessDenied from AWS. Which IRSA link is broken?
//!
//! IRSA chain: ServiceAccount annotation -> pod webhook injects `AWS_ROLE_ARN` +
//! projected token -> STS `AssumeRoleWithWebIdentity` validates the token against
//! the IAM OIDC provider and the role's trust policy (`sub`/`aud`) -> the role's
//! permission policies authorize the call.
//!
//! | Hypothesis              | Distinguishing evidence                                        |
//! |-------------------------|----------------------------------------------------------------|
//! | missing SA annotation   | no `eks.amazonaws.com/role-arn`; caller is the *node* role     |
//! | invalid annotation      | malformed ARN or `NoSuchEntity` for the role                   |
//! | OIDC provider missing   | `No OpenIDConnect provider found`; issuer not in IAM providers |
//! | trust policy mismatch   | trust `sub` != `system:serviceaccount:<ns>:<sa>`               |
//! | policy missing action   | caller is the IRSA role, but its policies do not allow the call|

use k8s_openapi::api::core::v1::{Pod, ServiceAccount};
use serde_json::Value;

use super::common::regex;
use crate::analysis::iam::{
    self, DeniedCall, PolicyDocument, WebIdentityTrust, assumed_role_name, is_valid_role_arn,
    role_name_from_arn,
};
use crate::analysis::pod;
use crate::categories::RootCause;
use crate::engine::{
    Assessment, Category, DifferentialRule, Evidence, Hypothesis, ResourceRef, RuleMeta, Severity,
    Symptom,
};
use crate::snapshot::{ClusterSnapshot, LogRecord, annotations, name_of};

pub const ROLE_ARN_ANNOTATION: &str = "eks.amazonaws.com/role-arn";
const DOC_IRSA: &str =
    "https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html";
const DOC_OIDC: &str =
    "https://docs.aws.amazon.com/eks/latest/userguide/enable-iam-roles-for-service-accounts.html";
const DOC_TRUST: &str =
    "https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html";
const DOC_POLICY: &str =
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html";

pub fn rule() -> DifferentialRule<AwsAuthSymptom> {
    let meta = RuleMeta::new(
        "aws-access-denied",
        "Pods denied by AWS (IRSA / IAM)",
        Severity::High,
        Category::Identity,
    )
    .describe(
        "Detects AWS authorization failures in pod logs (AccessDenied, InvalidIdentityToken, \
         WebIdentityErr) and walks the IRSA chain — ServiceAccount annotation, webhook \
         injection, IAM OIDC provider, role trust policy, permission policies — using IAM \
         GetRole / ListOpenIDConnectProviders / policy responses to find the broken link.",
    )
    .docs([DOC_IRSA]);
    DifferentialRule::new(meta, AwsAuthSymptom)
        .with(MissingSaAnnotation)
        .with(InvalidRoleAnnotation)
        .with(OidcProviderMissing)
        .with(TrustPolicyMismatch)
        .with(PolicyMissingPermission)
}

#[derive(Debug, Clone)]
pub struct AwsAuthCase {
    pub pod: Pod,
    pub workload: ResourceRef,
    pub sa_name: String,
    pub service_account: Option<ServiceAccount>,
    pub role_arn: Option<String>,
    /// The pod has the webhook-injected `AWS_ROLE_ARN` env / token volume.
    pub injected: bool,
    pub errors: Vec<LogRecord>,
    pub denied: Option<DeniedCall>,
}

impl AwsAuthCase {
    fn ns(&self) -> &str {
        pod::ns(&self.pod)
    }

    fn subject(&self) -> String {
        format!("system:serviceaccount:{}:{}", self.ns(), self.sa_name)
    }

    fn sa_ref(&self) -> ResourceRef {
        ResourceRef::namespaced("ServiceAccount", self.ns(), self.sa_name.clone())
    }

    fn role_name(&self) -> Option<&str> {
        self.role_arn.as_deref().and_then(role_name_from_arn)
    }

    fn errors_match(&self, re: &regex::Regex) -> Option<&LogRecord> {
        self.errors.iter().find(|r| re.is_match(&r.message))
    }

    /// The role's IRSA trust statements, when GetRole was collected.
    fn trusts(&self, snap: &ClusterSnapshot) -> Option<(Vec<WebIdentityTrust>, String)> {
        let name = self.role_name()?;
        let role = snap.aws.iam_role(name)?;
        let doc = PolicyDocument::parse(role.get("AssumeRolePolicyDocument")?).ok()?;
        Some((iam::web_identity_trusts(&doc), name.to_owned()))
    }
}

fn pod_injected(p: &Pod) -> bool {
    pod::spec(p).is_some_and(|s| {
        s.containers.iter().any(|c| {
            c.env
                .iter()
                .flatten()
                .any(|e| e.name == "AWS_ROLE_ARN" || e.name == "AWS_WEB_IDENTITY_TOKEN_FILE")
        }) || s
            .volumes
            .iter()
            .flatten()
            .any(|v| v.name == "aws-iam-token")
    })
}

pub struct AwsAuthSymptom;

impl Symptom for AwsAuthSymptom {
    type Case = AwsAuthCase;

    fn detect(&self, snap: &ClusterSnapshot) -> Vec<AwsAuthCase> {
        let re = regex!(
            r"(?i)(AccessDenied|not authorized to perform|InvalidIdentityToken|WebIdentityErr|AssumeRoleWithWebIdentity|No OpenIDConnect provider found|UnrecognizedClientException|NoCredentialProviders)"
        );
        let mut cases: Vec<AwsAuthCase> = Vec::new();
        for p in &snap.k8s.pods {
            let errors: Vec<LogRecord> = snap
                .logs_for(pod::ns(p), name_of(&p.metadata), None)
                .filter(|l| re.is_match(&l.message))
                .cloned()
                .collect();
            if errors.is_empty() {
                continue;
            }
            let workload = snap.owner_workload(p);
            if let Some(existing) = cases.iter_mut().find(|c| c.workload == workload) {
                existing.errors.extend(errors);
                continue;
            }
            let sa_name = pod::spec(p)
                .and_then(|s| s.service_account_name.clone())
                .unwrap_or_else(|| "default".into());
            let sa = snap.service_account(pod::ns(p), &sa_name).cloned();
            let role_arn = sa
                .as_ref()
                .and_then(|s| annotations(&s.metadata).get(ROLE_ARN_ANNOTATION).cloned());
            let denied = errors
                .iter()
                .find_map(|e| iam::parse_access_denied(&e.message));
            cases.push(AwsAuthCase {
                injected: pod_injected(p),
                pod: p.clone(),
                workload,
                sa_name,
                service_account: sa,
                role_arn,
                errors,
                denied,
            });
        }
        cases
    }

    fn subject(&self, case: &AwsAuthCase) -> (ResourceRef, Vec<ResourceRef>) {
        (
            case.workload.clone(),
            vec![pod::pod_ref(&case.pod), case.sa_ref()],
        )
    }

    fn headline(&self, case: &AwsAuthCase) -> String {
        match &case.denied {
            Some(d) => format!("AWS denies `{}` for {}", d.action, case.workload),
            None => format!("AWS credentials for {} are rejected", case.workload),
        }
    }

    fn symptom_evidence(&self, case: &AwsAuthCase) -> Vec<Evidence> {
        let mut ev: Vec<Evidence> = case
            .errors
            .iter()
            .take(2)
            .map(|r| Evidence::log(r.source.clone(), r.excerpt(260)))
            .collect();
        ev.push(Evidence::field(
            &case.sa_ref(),
            &format!("metadata.annotations[{ROLE_ARN_ANNOTATION}]"),
            case.role_arn.clone().unwrap_or_else(|| "<not set>".into()),
        ));
        ev
    }

    fn fallback(&self, _snap: &ClusterSnapshot, case: &AwsAuthCase) -> Option<Assessment> {
        Some(
            Assessment::new(
                RootCause::Undetermined,
                0.3,
                format!(
                    "{} gets AWS authorization errors, but the IRSA chain could not be verified (collect iam:GetRole and iam:ListOpenIDConnectProviders).",
                    case.workload
                ),
            )
            .remediation([
                "Run `aws iam get-role --role-name <role>` and `aws iam list-open-id-connect-providers` and add them to aws.json",
                "Check CloudTrail for the denied call's errorCode and userIdentity",
            ]),
        )
    }
}

// ---------------------------------------------------------------------------

struct MissingSaAnnotation;

impl Hypothesis<AwsAuthCase> for MissingSaAnnotation {
    fn root_cause(&self) -> RootCause {
        RootCause::IrsaMissingSaAnnotation
    }

    fn looks_for(&self) -> &'static str {
        "The ServiceAccount has no eks.amazonaws.com/role-arn annotation (or the pod predates it \
         and has no AWS_ROLE_ARN env), and the denied principal is the node instance role — the \
         SDK fell back to IMDS credentials."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &AwsAuthCase) -> Option<Assessment> {
        if case.role_arn.is_some() && case.injected {
            return None;
        }
        let pr = pod::pod_ref(&case.pod);
        let mut evidence = Vec::new();
        let (mut conf, mut summary) = if case.role_arn.is_none() {
            (
                0.7,
                format!(
                    "ServiceAccount `{}` has no `{ROLE_ARN_ANNOTATION}` annotation, so the pod gets no IRSA credentials",
                    case.sa_name
                ),
            )
        } else {
            evidence.push(
                Evidence::field(
                    &pr,
                    "spec.containers[*].env[AWS_ROLE_ARN]",
                    "<not injected>",
                )
                .note("pod was created before the ServiceAccount was annotated"),
            );
            (
                0.7,
                "The ServiceAccount is annotated, but this pod was created before the annotation and was never injected with AWS_ROLE_ARN / the projected token".to_owned(),
            )
        };
        if case.service_account.is_none() && snap.has_kind("ServiceAccount") {
            evidence.push(Evidence::field(
                &case.sa_ref(),
                "metadata.name",
                "ServiceAccount does not exist",
            ));
        }
        if let Some(d) = &case.denied
            && let Some(role) = assumed_role_name(&d.principal)
        {
            let session = d.principal.rsplit('/').next().unwrap_or_default();
            let nodeish = session.starts_with("i-") || role.to_ascii_lowercase().contains("node");
            if nodeish {
                conf += 0.2;
                summary.push_str(&format!(
                    "; the AWS SDK fell back to the node's instance profile (`{role}`), which is why AWS reports the node role as the caller"
                ));
                evidence.push(
                    Evidence::log(
                        case.errors[0].source.clone(),
                        format!("principal {}", d.principal),
                    )
                    .note("caller is the EC2 node role, not an IRSA role"),
                );
            } else if Some(role) == case.role_name() {
                return None; // IRSA works; not this hypothesis.
            }
        }
        // A role that already trusts this ServiceAccount makes the fix obvious.
        let subject = case.subject();
        let intended = snap
            .aws
            .responses("iam:GetRole")
            .filter_map(|r| r.get("Role"))
            .find(|role| {
                role.get("AssumeRolePolicyDocument")
                    .and_then(|d| PolicyDocument::parse(d).ok())
                    .is_some_and(|d| {
                        iam::web_identity_trusts(&d)
                            .iter()
                            .any(|t| t.allows_subject(&subject))
                    })
            })
            .and_then(|role| role.get("Arn").and_then(Value::as_str));
        let mut remediation = vec![
            format!(
                "Annotate the ServiceAccount: `kubectl annotate sa -n {} {} {ROLE_ARN_ANNOTATION}={}`",
                case.ns(),
                case.sa_name,
                intended.unwrap_or("arn:aws:iam::<account>:role/<role>")
            ),
            "Restart the workload so the EKS pod identity webhook injects AWS_ROLE_ARN and the projected token".into(),
            "Block IMDS fallback for pods (IMDSv2 hop limit 1) so a missing annotation fails loudly instead of using the node role".into(),
        ];
        if let Some(arn) = intended {
            conf += 0.05;
            summary.push_str(&format!(
                ". IAM role `{arn}` already trusts `{subject}`; it is just not wired up"
            ));
            evidence.push(
                Evidence::aws(
                    "iam:GetRole Role.AssumeRolePolicyDocument",
                    format!("{arn} trusts {subject}"),
                )
                .note("intended role exists"),
            );
        } else {
            remediation.insert(0, "Create an IAM role trusting the cluster OIDC provider for this ServiceAccount (eksctl create iamserviceaccount / Terraform)".into());
        }
        summary.push('.');
        Some(
            Assessment::new(RootCause::IrsaMissingSaAnnotation, conf, summary)
                .evidence(evidence)
                .remediation(remediation)
                .docs([DOC_IRSA]),
        )
    }
}

// ---------------------------------------------------------------------------

struct InvalidRoleAnnotation;

impl Hypothesis<AwsAuthCase> for InvalidRoleAnnotation {
    fn root_cause(&self) -> RootCause {
        RootCause::IrsaInvalidRoleAnnotation
    }

    fn looks_for(&self) -> &'static str {
        "The role-arn annotation is not a valid IAM role ARN, or iam:GetRole returns NoSuchEntity \
         for it (typo, wrong account, role deleted)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &AwsAuthCase) -> Option<Assessment> {
        let arn = case.role_arn.as_deref()?;
        let sa = case.sa_ref();
        let path = format!("metadata.annotations[{ROLE_ARN_ANNOTATION}]");
        if !is_valid_role_arn(arn) {
            return Some(
                Assessment::new(
                    RootCause::IrsaInvalidRoleAnnotation,
                    0.9,
                    format!("The `{ROLE_ARN_ANNOTATION}` annotation `{arn}` is not a valid IAM role ARN."),
                )
                .evidence([Evidence::field(&sa, &path, arn).note("malformed role ARN")])
                .remediation(["Set the annotation to the full ARN: arn:aws:iam::<12-digit-account>:role/<name>", "Restart the pods afterwards"])
                .docs([DOC_IRSA]),
            );
        }
        let name = role_name_from_arn(arn)?;
        if snap.aws.iam_role_missing(name) {
            return Some(
                Assessment::new(
                    RootCause::IrsaInvalidRoleAnnotation,
                    0.85,
                    format!("The annotation points at role `{name}`, which does not exist (iam:GetRole -> NoSuchEntity)."),
                )
                .evidence([
                    Evidence::field(&sa, &path, arn),
                    Evidence::aws("iam:GetRole Error.Code", "NoSuchEntity").note("role does not exist"),
                ])
                .remediation(["Fix the role name/account in the annotation or create the role", "Restart the pods afterwards"])
                .docs([DOC_IRSA]),
            );
        }
        None
    }
}

// ---------------------------------------------------------------------------

struct OidcProviderMissing;

impl Hypothesis<AwsAuthCase> for OidcProviderMissing {
    fn root_cause(&self) -> RootCause {
        RootCause::IrsaOidcProviderMissing
    }

    fn looks_for(&self) -> &'static str {
        "`InvalidIdentityToken: No OpenIDConnect provider found`; the trust policy's Federated \
         provider (and the cluster issuer from eks:DescribeCluster) is absent from \
         iam:ListOpenIDConnectProviders — typical after recreating a cluster."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &AwsAuthCase) -> Option<Assessment> {
        case.role_arn.as_ref()?;
        let mut conf: f64 = 0.0;
        let mut evidence = Vec::new();
        let providers = snap.aws.oidc_provider_arns();
        let mut missing_provider = None;
        if let (Some((trusts, role)), Some(providers)) = (case.trusts(snap), providers.as_ref()) {
            if let Some(t) = trusts
                .iter()
                .find(|t| !providers.contains(&t.provider_arn.as_str()))
            {
                conf = 0.8;
                missing_provider = Some(t.provider_arn.clone());
                evidence.push(
                    Evidence::aws(
                        format!("iam:GetRole {role} AssumeRolePolicyDocument.Statement[].Principal.Federated"),
                        t.provider_arn.clone(),
                    ),
                );
                evidence.push(
                    Evidence::aws(
                        "iam:ListOpenIDConnectProviders OpenIDConnectProviderList[].Arn",
                        if providers.is_empty() {
                            "<none>".to_owned()
                        } else {
                            providers.join(", ")
                        },
                    )
                    .note("the trusted OIDC provider is not registered in IAM"),
                );
            }
        }
        if let Some(issuer) = snap.aws.eks_oidc_issuer()
            && let Some(providers) = providers.as_ref()
        {
            let host = issuer.trim_start_matches("https://");
            if !providers
                .iter()
                .any(|p| p.ends_with(&format!("oidc-provider/{host}")))
            {
                conf = if conf > 0.0 { conf + 0.05 } else { 0.7 };
                evidence.push(
                    Evidence::aws("eks:DescribeCluster cluster.identity.oidc.issuer", issuer)
                        .note("cluster issuer has no matching IAM OIDC provider"),
                );
            }
        }
        if let Some(rec) = case.errors_match(regex!(r"(?i)No OpenIDConnect provider found")) {
            conf = if conf > 0.0 { conf + 0.12 } else { 0.75 };
            evidence.push(Evidence::log(rec.source.clone(), rec.excerpt(260)));
        }
        if conf == 0.0 {
            return None;
        }
        let issuer = snap
            .aws
            .eks_oidc_issuer()
            .map(str::to_owned)
            .or_else(|| {
                missing_provider.as_ref().and_then(|p| {
                    p.split_once("oidc-provider/")
                        .map(|(_, h)| format!("https://{h}"))
                })
            })
            .unwrap_or_else(|| "<cluster OIDC issuer>".into());
        Some(
            Assessment::new(
                RootCause::IrsaOidcProviderMissing,
                conf,
                format!(
                    "STS rejects the pod's web identity token because the cluster's OIDC issuer is not registered as an IAM OIDC identity provider{}. \
                     The annotation and trust policy can be perfectly correct and still fail — this usually happens after a cluster is recreated (new issuer ID).",
                    missing_provider.map(|p| format!(" (`{p}`)")).unwrap_or_default()
                ),
            )
            .evidence(evidence)
            .remediation([
                format!("Register the provider: `eksctl utils associate-iam-oidc-provider --cluster <name> --approve` (issuer {issuer})"),
                "Or in Terraform: aws_iam_openid_connect_provider with the cluster's identity[0].oidc[0].issuer and client_id_list = [\"sts.amazonaws.com\"]".into(),
                "Make sure role trust policies reference the *current* provider ARN".into(),
            ])
            .docs([DOC_OIDC]),
        )
    }
}

// ---------------------------------------------------------------------------

struct TrustPolicyMismatch;

impl Hypothesis<AwsAuthCase> for TrustPolicyMismatch {
    fn root_cause(&self) -> RootCause {
        RootCause::IrsaTrustPolicyMismatch
    }

    fn looks_for(&self) -> &'static str {
        "`Not authorized to perform sts:AssumeRoleWithWebIdentity`; the role trust policy's \
         `<issuer>:sub` condition does not match `system:serviceaccount:<namespace>:<name>` \
         (or `:aud` is not sts.amazonaws.com), while the OIDC provider exists."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &AwsAuthCase) -> Option<Assessment> {
        case.role_arn.as_ref()?;
        let assume_err = case.errors_match(regex!(
            r"(?i)not authorized to perform:? sts:AssumeRoleWithWebIdentity"
        ));
        let subject = case.subject();
        let mut evidence = Vec::new();
        let mut conf: f64;
        let summary;
        match case.trusts(snap) {
            Some((trusts, role)) => {
                if trusts.is_empty() {
                    conf = 0.75;
                    summary = format!(
                        "Role `{role}` has no sts:AssumeRoleWithWebIdentity statement for an OIDC provider, so no ServiceAccount can assume it."
                    );
                    evidence.push(Evidence::aws(
                        format!("iam:GetRole {role} AssumeRolePolicyDocument"),
                        "no web identity statement",
                    ));
                } else if trusts
                    .iter()
                    .any(|t| t.allows_subject(&subject) && t.allows_audience("sts.amazonaws.com"))
                {
                    return None;
                } else if trusts.iter().any(|t| t.allows_subject(&subject)) {
                    conf = 0.78;
                    summary = format!(
                        "Role `{role}` trusts `{subject}` but its `aud` condition is not `sts.amazonaws.com`."
                    );
                    evidence.push(Evidence::aws(
                        format!("iam:GetRole {role} Condition[*:aud]"),
                        format!("{:?}", trusts[0].aud),
                    ));
                } else {
                    conf = 0.8;
                    let allowed: Vec<&str> = trusts.iter().flat_map(|t| t.subjects()).collect();
                    summary = format!(
                        "Role `{role}`'s trust policy only allows `{}`, but the pod presents a token for `{subject}`, so STS refuses AssumeRoleWithWebIdentity.",
                        allowed.join("`, `")
                    );
                    evidence.push(
                        Evidence::aws(
                            format!("iam:GetRole {role} AssumeRolePolicyDocument.Statement[].Condition[{}:sub]", trusts[0].issuer()),
                            allowed.join(", "),
                        )
                        .note(format!("expected {subject}")),
                    );
                }
                // A missing OIDC provider would fail first; let that hypothesis win.
                if let Some(providers) = snap.aws.oidc_provider_arns()
                    && trusts
                        .iter()
                        .any(|t| !providers.contains(&t.provider_arn.as_str()))
                {
                    conf -= 0.3;
                }
            }
            None => {
                let rec = assume_err?;
                conf = 0.6;
                summary = format!(
                    "STS refuses AssumeRoleWithWebIdentity for `{subject}`; without the role's trust policy (iam:GetRole) the most likely cause is a sub/aud mismatch."
                );
                evidence.push(Evidence::log(rec.source.clone(), rec.excerpt(260)));
            }
        }
        if let Some(rec) = assume_err {
            conf += 0.12;
            if !evidence.iter().any(|e| e.value == rec.excerpt(260)) {
                evidence.push(Evidence::log(rec.source.clone(), rec.excerpt(260)));
            }
        }
        Some(
            Assessment::new(RootCause::IrsaTrustPolicyMismatch, conf, summary)
                .evidence(evidence)
                .remediation([
                    format!("Set the trust condition `<issuer>:sub` to `{subject}` (StringEquals) and `<issuer>:aud` to `sts.amazonaws.com`"),
                    "Generate trust policies from the same variables as the ServiceAccount (Terraform module / eksctl) so names cannot drift".into(),
                    "No pod restart is needed after fixing the trust policy; the SDK retries".into(),
                ])
                .docs([DOC_TRUST]),
        )
    }
}

// ---------------------------------------------------------------------------

struct PolicyMissingPermission;

impl Hypothesis<AwsAuthCase> for PolicyMissingPermission {
    fn root_cause(&self) -> RootCause {
        RootCause::IamPolicyMissingPermission
    }

    fn looks_for(&self) -> &'static str {
        "The denied principal is `assumed-role/<the annotated IRSA role>` (so IRSA works), and \
         evaluating the role's inline/attached policies shows no Allow for the denied action \
         and resource (or an explicit Deny)."
    }

    fn assess(&self, snap: &ClusterSnapshot, case: &AwsAuthCase) -> Option<Assessment> {
        let d = case.denied.as_ref()?;
        let role = case.role_name()?;
        if assumed_role_name(&d.principal) != Some(role) {
            return None;
        }
        let mut evidence = vec![
            Evidence::log(
                case.errors[0].source.clone(),
                format!(
                    "principal {} denied {} on {}",
                    d.principal,
                    d.action,
                    d.resource.as_deref().unwrap_or("*")
                ),
            )
            .note("IRSA works: the caller is the annotated role"),
        ];
        let mut policies: Vec<(String, PolicyDocument)> = snap
            .aws
            .inline_policies(role)
            .into_iter()
            .filter_map(|(name, doc)| {
                Some((format!("inline:{name}"), PolicyDocument::parse(doc).ok()?))
            })
            .collect();
        policies.extend(
            snap.aws
                .attached_policies(role)
                .into_iter()
                .filter_map(|(arn, doc)| Some((arn.to_owned(), PolicyDocument::parse(doc?).ok()?))),
        );
        let resource = d.resource.as_deref();
        let (conf, summary) = if policies.is_empty() {
            (
                0.65,
                format!(
                    "Role `{role}` is assumed correctly, but AWS denies `{}`; its permission policies were not collected, so the missing permission could not be confirmed.",
                    d.action
                ),
            )
        } else {
            let allowed = iam::allowed_actions(&policies);
            evidence.push(
                Evidence::aws(
                    format!("iam:GetRolePolicy/GetPolicyVersion {role} Statement[].Action (Allow)"),
                    allowed.join(", "),
                )
                .note(format!("no statement allows {}", d.action)),
            );
            match iam::evaluate(&policies, &d.action, resource) {
                iam::Decision::ImplicitDeny => (
                    0.92,
                    format!(
                        "IRSA works — the pod runs as role `{role}` — but none of the role's policies allow `{}`{}. The role allows only: {}.",
                        d.action,
                        resource.map(|r| format!(" on `{r}`")).unwrap_or_default(),
                        allowed.join(", ")
                    ),
                ),
                iam::Decision::ExplicitDeny { policy } => (
                    0.9,
                    format!(
                        "Policy `{policy}` on role `{role}` explicitly denies `{}`.",
                        d.action
                    ),
                ),
                iam::Decision::Allowed { policy } => (
                    0.35,
                    format!(
                        "`{policy}` on role `{role}` allows `{}`, so the denial comes from another layer: a resource policy (bucket/KMS key), an SCP, a permission boundary or a policy condition.",
                        d.action
                    ),
                ),
            }
        };
        Some(
            Assessment::new(RootCause::IamPolicyMissingPermission, conf, summary)
                .evidence(evidence)
                .related(ResourceRef::new("IAMRole", None, role))
                .remediation([
                    format!(
                        "Grant the least-privilege permission: add `{}` on `{}` to the role's policy",
                        d.action,
                        resource.map_or_else(|| "<resource ARN>".to_owned(), suggested_resource)
                    ),
                    "Confirm with IAM Access Analyzer / `aws iam simulate-principal-policy` before deploying".into(),
                    "If the identity policy already allows it, check bucket/KMS key policies, SCPs and permission boundaries".into(),
                ])
                .docs([DOC_POLICY]),
        )
    }
}

/// Generalise a denied S3 object ARN to its bucket prefix (`bucket/*`): the
/// grant should cover the object family, not the one key that failed.
fn suggested_resource(arn: &str) -> String {
    match arn
        .strip_prefix("arn:aws:s3:::")
        .and_then(|r| r.split_once('/'))
    {
        Some((bucket, _)) => format!("arn:aws:s3:::{bucket}/*"),
        None => arn.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_bucket_wide_object_grant() {
        assert_eq!(
            suggested_resource("arn:aws:s3:::b/2026/12/x.pdf"),
            "arn:aws:s3:::b/*"
        );
        assert_eq!(
            suggested_resource("arn:aws:sqs:eu-west-1:1:q"),
            "arn:aws:sqs:eu-west-1:1:q"
        );
    }
    use crate::engine::Rule;
    use crate::snapshot::{AwsData, SnapshotMeta};
    use serde_json::json;

    fn snap(annotation: Option<&str>, log: &str, aws: Value) -> ClusterSnapshot {
        let mut sa = json!({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "worker", "namespace": "pay"}});
        if let Some(a) = annotation {
            sa["metadata"]["annotations"] = json!({ROLE_ARN_ANNOTATION: a});
        }
        let objects = vec![
            sa,
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "worker-1", "namespace": "pay"},
                "spec": {"serviceAccountName": "worker", "containers": [{"name": "app", "env": [{"name": "AWS_ROLE_ARN", "value": "x"}]}]}}),
        ];
        ClusterSnapshot::from_parts(
            SnapshotMeta::default(),
            objects,
            vec![],
            vec![LogRecord::new("pay/worker-1/app", log)],
            serde_json::from_value::<AwsData>(aws).unwrap(),
        )
    }

    #[test]
    fn missing_annotation_with_node_role_principal() {
        let s = snap(
            None,
            "AccessDenied: User: arn:aws:sts::123456789012:assumed-role/eks-nodes-NodeInstanceRole/i-0abc is not authorized to perform: s3:GetObject on resource: arn:aws:s3:::b/k",
            json!({}),
        );
        let f = &rule().evaluate(&s)[0];
        assert_eq!(f.root_cause, RootCause::IrsaMissingSaAnnotation);
        assert!(f.confidence.value() >= 0.85);
    }

    #[test]
    fn malformed_annotation() {
        let s = snap(
            Some("worker-role"),
            "WebIdentityErr: failed to retrieve credentials",
            json!({}),
        );
        assert_eq!(
            rule().evaluate(&s)[0].root_cause,
            RootCause::IrsaInvalidRoleAnnotation
        );
    }

    #[test]
    fn policy_missing_action_with_inline_policy() {
        let s = snap(
            Some("arn:aws:iam::123456789012:role/worker"),
            "AccessDenied: User: arn:aws:sts::123456789012:assumed-role/worker/botocore-session-1 is not authorized to perform: s3:PutObject on resource: arn:aws:s3:::b/k",
            json!({"iam:GetRolePolicy": {"RoleName": "worker", "PolicyName": "s3",
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}}}),
        );
        let f = &rule().evaluate(&s)[0];
        assert_eq!(f.root_cause, RootCause::IamPolicyMissingPermission);
        assert!(f.confidence.value() >= 0.9);
    }
}
