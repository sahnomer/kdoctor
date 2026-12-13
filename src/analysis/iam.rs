//! Just enough IAM to explain AccessDenied: policy parsing, a simplified
//! identity-policy evaluator, IRSA trust-policy inspection and error parsing.
//!
//! Scope (documented limitation): identity-based Allow/Deny with Action,
//! NotAction, Resource and wildcards. Conditions on permission policies,
//! permission boundaries, SCPs, session policies and resource policies are not
//! evaluated; when identity policies *do* allow a denied call, rules say so and
//! point at those other layers instead of guessing.

use std::sync::LazyLock;

use percent_encoding::percent_decode_str;
use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    pub sid: Option<String>,
    pub effect: Effect,
    pub actions: Vec<String>,
    pub not_actions: Vec<String>,
    pub resources: Vec<String>,
    pub principal: Value,
    pub condition: Value,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PolicyDocument {
    pub statements: Vec<Statement>,
}

#[derive(Debug, thiserror::Error)]
pub enum IamError {
    #[error("policy document is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("policy document has no Statement")]
    NoStatement,
}

fn one_or_many(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

impl PolicyDocument {
    /// Accepts a JSON object, a JSON string, or the URL-encoded string the raw
    /// IAM API / SDKs return (`%7B%22Version%22...`).
    pub fn parse(v: &Value) -> Result<Self, IamError> {
        let owned;
        let doc = match v {
            Value::String(s) => {
                let decoded = if s.trim_start().starts_with('{') {
                    s.clone()
                } else {
                    percent_decode_str(s).decode_utf8_lossy().into_owned()
                };
                owned = serde_json::from_str::<Value>(&decoded)?;
                &owned
            }
            other => other,
        };
        let stmts = match doc.get("Statement") {
            Some(Value::Array(a)) => a.iter().collect::<Vec<_>>(),
            Some(obj @ Value::Object(_)) => vec![obj],
            _ => return Err(IamError::NoStatement),
        };
        let statements = stmts
            .into_iter()
            .map(|s| Statement {
                sid: s.get("Sid").and_then(Value::as_str).map(str::to_owned),
                effect: if s.get("Effect").and_then(Value::as_str) == Some("Deny") {
                    Effect::Deny
                } else {
                    Effect::Allow
                },
                actions: one_or_many(s.get("Action")),
                not_actions: one_or_many(s.get("NotAction")),
                resources: one_or_many(s.get("Resource")),
                principal: s.get("Principal").cloned().unwrap_or(Value::Null),
                condition: s.get("Condition").cloned().unwrap_or(Value::Null),
            })
            .collect();
        Ok(Self { statements })
    }
}

/// Glob match with `*` and `?`.
pub fn glob_match(pattern: &str, value: &str, case_insensitive: bool) -> bool {
    let (p, v): (Vec<char>, Vec<char>) = if case_insensitive {
        (
            pattern.to_lowercase().chars().collect(),
            value.to_lowercase().chars().collect(),
        )
    } else {
        (pattern.chars().collect(), value.chars().collect())
    };
    // Iterative wildcard matching with backtracking on the last `*`.
    let (mut pi, mut vi) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = vi;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            vi = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl Statement {
    fn matches_action(&self, action: &str) -> bool {
        if !self.not_actions.is_empty() {
            return !self.not_actions.iter().any(|a| glob_match(a, action, true));
        }
        self.actions.iter().any(|a| glob_match(a, action, true))
    }

    fn matches_resource(&self, resource: Option<&str>) -> bool {
        match resource {
            // Unknown resource: be generous, any statement with a resource applies.
            None => true,
            Some(r) => self.resources.iter().any(|p| glob_match(p, r, false)),
        }
    }
}

/// Outcome of evaluating identity policies for one call.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allowed { policy: String },
    ExplicitDeny { policy: String },
    ImplicitDeny,
}

/// Evaluates `(policy name, document)` pairs for `action` on `resource`.
pub fn evaluate(
    policies: &[(String, PolicyDocument)],
    action: &str,
    resource: Option<&str>,
) -> Decision {
    let applicable = |effect: Effect| {
        policies.iter().find_map(|(name, doc)| {
            doc.statements
                .iter()
                .any(|s| {
                    s.effect == effect && s.matches_action(action) && s.matches_resource(resource)
                })
                .then(|| name.clone())
        })
    };
    if let Some(policy) = applicable(Effect::Deny) {
        return Decision::ExplicitDeny { policy };
    }
    match applicable(Effect::Allow) {
        Some(policy) => Decision::Allowed { policy },
        None => Decision::ImplicitDeny,
    }
}

/// Actions a set of policies allows (for "it allows X but not Y" evidence).
pub fn allowed_actions(policies: &[(String, PolicyDocument)]) -> Vec<String> {
    let mut out: Vec<String> = policies
        .iter()
        .flat_map(|(_, d)| d.statements.iter())
        .filter(|s| s.effect == Effect::Allow)
        .flat_map(|s| s.actions.iter().cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// One `sts:AssumeRoleWithWebIdentity` trust statement (IRSA).
#[derive(Debug, Clone, PartialEq)]
pub struct WebIdentityTrust {
    /// `arn:aws:iam::<acct>:oidc-provider/oidc.eks.<region>.amazonaws.com/id/<ID>`.
    pub provider_arn: String,
    /// `(operator, values)` constraints on `<issuer>:sub`.
    pub sub: Vec<(String, Vec<String>)>,
    /// `(operator, values)` constraints on `<issuer>:aud`.
    pub aud: Vec<(String, Vec<String>)>,
}

impl WebIdentityTrust {
    /// Issuer host path, e.g. `oidc.eks.eu-west-1.amazonaws.com/id/ABC`.
    pub fn issuer(&self) -> &str {
        self.provider_arn
            .split_once(":oidc-provider/")
            .map_or("", |(_, i)| i)
    }

    fn check(constraints: &[(String, Vec<String>)], value: &str) -> bool {
        constraints.iter().all(|(op, values)| {
            let like = op.contains("Like");
            values.iter().any(|v| {
                if like {
                    glob_match(v, value, false)
                } else {
                    v == value
                }
            })
        })
    }

    pub fn allows_subject(&self, sub: &str) -> bool {
        Self::check(&self.sub, sub)
    }

    pub fn allows_audience(&self, aud: &str) -> bool {
        Self::check(&self.aud, aud)
    }

    /// All subject values the trust policy accepts (for evidence).
    pub fn subjects(&self) -> Vec<&str> {
        self.sub
            .iter()
            .flat_map(|(_, v)| v.iter().map(String::as_str))
            .collect()
    }
}

/// Extracts IRSA trust statements from a role's AssumeRolePolicyDocument.
pub fn web_identity_trusts(doc: &PolicyDocument) -> Vec<WebIdentityTrust> {
    doc.statements
        .iter()
        .filter(|s| s.effect == Effect::Allow)
        .filter(|s| {
            s.actions
                .iter()
                .any(|a| glob_match(a, "sts:AssumeRoleWithWebIdentity", true))
        })
        .flat_map(|s| {
            one_or_many(s.principal.get("Federated"))
                .into_iter()
                .filter(|p| p.contains(":oidc-provider/"))
                .map(move |provider_arn| {
                    let issuer = provider_arn
                        .split_once(":oidc-provider/")
                        .map_or(String::new(), |(_, i)| i.to_owned());
                    let mut sub = Vec::new();
                    let mut aud = Vec::new();
                    if let Some(ops) = s.condition.as_object() {
                        for (op, kv) in ops {
                            for (key, vals) in kv.as_object().into_iter().flatten() {
                                let values = one_or_many(Some(vals));
                                if key == &format!("{issuer}:sub") {
                                    sub.push((op.clone(), values));
                                } else if key == &format!("{issuer}:aud") {
                                    aud.push((op.clone(), values));
                                }
                            }
                        }
                    }
                    WebIdentityTrust {
                        provider_arn,
                        sub,
                        aud,
                    }
                })
        })
        .collect()
}

/// A parsed `User: <arn> is not authorized to perform: <action> on resource: <arn>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedCall {
    pub principal: String,
    pub action: String,
    pub resource: Option<String>,
}

static DENIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:User|Principal):\s*(arn:aws[a-z-]*:(?:sts|iam)::\d{12}:[^\s]+)\s+is not authorized to perform:\s*([A-Za-z0-9-]+:[A-Za-z0-9*]+)(?:\s+on resource:\s*([^\s,]+))?",
    )
    .expect("valid regex")
});

pub fn parse_access_denied(message: &str) -> Option<DeniedCall> {
    let c = DENIED.captures(message)?;
    Some(DeniedCall {
        principal: c[1].trim_end_matches([',', '.']).to_owned(),
        action: c[2].to_owned(),
        resource: c
            .get(3)
            .map(|m| m.as_str().trim_matches(['.', ',', '"']).to_owned()),
    })
}

/// `arn:aws:sts::123:assumed-role/NAME/session` → `NAME`.
pub fn assumed_role_name(principal: &str) -> Option<&str> {
    principal
        .split_once(":assumed-role/")
        .and_then(|(_, rest)| rest.split('/').next())
}

/// `arn:aws:iam::123:role/path/NAME` → `NAME`.
pub fn role_name_from_arn(arn: &str) -> Option<&str> {
    arn.split_once(":role/")
        .and_then(|(_, rest)| rest.rsplit('/').next())
        .filter(|n| !n.is_empty())
}

/// Account id from any IAM/STS ARN.
pub fn account_of(arn: &str) -> Option<&str> {
    arn.split(':')
        .nth(4)
        .filter(|a| a.len() == 12 && a.bytes().all(|b| b.is_ascii_digit()))
}

static ROLE_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^arn:aws[a-z-]*:iam::\d{12}:role/[A-Za-z0-9_+=,.@/-]+$").expect("valid regex")
});

pub fn is_valid_role_arn(arn: &str) -> bool {
    arn.len() <= 2048 && ROLE_ARN.is_match(arn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn glob() {
        assert!(glob_match("s3:Get*", "s3:GetObject", true));
        assert!(glob_match("*", "anything", true));
        assert!(glob_match(
            "arn:aws:s3:::bucket/*",
            "arn:aws:s3:::bucket/a/b",
            false
        ));
        assert!(!glob_match(
            "arn:aws:s3:::bucket/*",
            "arn:aws:s3:::other/a",
            false
        ));
        assert!(glob_match(
            "system:serviceaccount:pay:*",
            "system:serviceaccount:pay:w",
            false
        ));
        assert!(glob_match("s?:x", "s3:x", false));
        assert!(!glob_match("s3:Put*", "s3:GetObject", true));
    }

    #[test]
    fn parses_url_encoded_documents() {
        let encoded = "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AGetObject%22%2C%22Resource%22%3A%22*%22%7D%5D%7D";
        let doc = PolicyDocument::parse(&json!(encoded)).unwrap();
        assert_eq!(doc.statements[0].actions, vec!["s3:GetObject"]);
    }

    #[test]
    fn evaluates_allow_and_deny() {
        let doc = PolicyDocument::parse(&json!({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "arn:aws:s3:::invoices/*"},
                {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::invoices/secret/*"}
            ]
        }))
        .unwrap();
        let p = vec![("inline".to_string(), doc)];
        assert!(matches!(
            evaluate(&p, "s3:GetObject", Some("arn:aws:s3:::invoices/a.pdf")),
            Decision::Allowed { .. }
        ));
        assert_eq!(
            evaluate(&p, "s3:PutObject", Some("arn:aws:s3:::invoices/a.pdf")),
            Decision::ImplicitDeny
        );
        assert!(matches!(
            evaluate(&p, "s3:GetObject", Some("arn:aws:s3:::invoices/secret/x")),
            Decision::ExplicitDeny { .. }
        ));
    }

    #[test]
    fn extracts_irsa_trust() {
        let doc = PolicyDocument::parse(&json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/ABC"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {"StringEquals": {
                    "oidc.eks.eu-west-1.amazonaws.com/id/ABC:sub": "system:serviceaccount:pay:worker",
                    "oidc.eks.eu-west-1.amazonaws.com/id/ABC:aud": "sts.amazonaws.com"
                }}
            }]
        }))
        .unwrap();
        let t = &web_identity_trusts(&doc)[0];
        assert_eq!(t.issuer(), "oidc.eks.eu-west-1.amazonaws.com/id/ABC");
        assert!(t.allows_subject("system:serviceaccount:pay:worker"));
        assert!(!t.allows_subject("system:serviceaccount:pay:other"));
        assert!(t.allows_audience("sts.amazonaws.com"));
    }

    #[test]
    fn parses_access_denied_messages() {
        let m = "operation error S3: GetObject, https response error StatusCode: 403, api error AccessDenied: User: arn:aws:sts::123456789012:assumed-role/eks-node-role/i-0abc is not authorized to perform: s3:GetObject on resource: \"arn:aws:s3:::invoices/2026/a.pdf\" because no identity-based policy allows the s3:GetObject action";
        let d = parse_access_denied(m).unwrap();
        assert_eq!(d.action, "s3:GetObject");
        assert_eq!(assumed_role_name(&d.principal), Some("eks-node-role"));
        assert_eq!(
            d.resource.as_deref(),
            Some("arn:aws:s3:::invoices/2026/a.pdf")
        );
    }

    #[test]
    fn arn_helpers() {
        assert_eq!(
            role_name_from_arn("arn:aws:iam::123456789012:role/svc/pay"),
            Some("pay")
        );
        assert_eq!(
            account_of("arn:aws:iam::123456789012:role/x"),
            Some("123456789012")
        );
        assert!(is_valid_role_arn(
            "arn:aws:iam::123456789012:role/pay-worker"
        ));
        assert!(!is_valid_role_arn("arn:aws:iam::12345:role/pay"));
        assert!(!is_valid_role_arn("pay-worker"));
    }
}
