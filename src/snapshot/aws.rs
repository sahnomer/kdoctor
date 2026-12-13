//! AWS API responses (`aws.json`), keyed by `service:Operation`.
//!
//! Values are the verbatim response bodies (AWS CLI / SDK JSON shapes). A key
//! may hold a single response or an array of responses. Responses whose
//! request parameters are not echoed in the body (e.g.
//! `iam:ListAttachedRolePolicies`) can be keyed with a query suffix:
//! `iam:ListAttachedRolePolicies?RoleName=payments-worker`.
//!
//! kdoctor never calls AWS itself; this data comes from fixtures or from an
//! external collector.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AwsData(pub BTreeMap<String, Value>);

impl AwsData {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether any response for `op` (with or without query suffix) exists.
    pub fn has(&self, op: &str) -> bool {
        self.entries(op).next().is_some()
    }

    fn entries<'a>(&'a self, op: &'a str) -> impl Iterator<Item = (&'a str, &'a Value)> + 'a {
        self.0.iter().filter_map(move |(k, v)| {
            let (base, query) = k.split_once('?').unwrap_or((k.as_str(), ""));
            (base == op).then_some((query, v))
        })
    }

    /// Every response for an operation, flattening arrays.
    pub fn responses<'a>(&'a self, op: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
        self.entries(op).flat_map(|(_, v)| flatten(v))
    }

    /// Responses whose key carries `?param=value`.
    pub fn responses_for<'a>(
        &'a self,
        op: &'a str,
        param: &'a str,
        value: &'a str,
    ) -> impl Iterator<Item = &'a Value> + 'a {
        self.entries(op)
            .filter(move |(query, _)| {
                query.split('&').any(|kv| {
                    kv.split_once('=')
                        .is_some_and(|(k, v)| k == param && v == value)
                })
            })
            .flat_map(|(_, v)| flatten(v))
    }

    /// `eks:DescribeCluster` → `cluster`.
    pub fn eks_cluster(&self) -> Option<&Value> {
        self.responses("eks:DescribeCluster")
            .find_map(|r| r.get("cluster"))
    }

    pub fn eks_cluster_version(&self) -> Option<String> {
        self.eks_cluster()?
            .get("version")?
            .as_str()
            .map(str::to_owned)
    }

    /// The cluster OIDC issuer URL (`https://oidc.eks.<region>.amazonaws.com/id/<ID>`).
    pub fn eks_oidc_issuer(&self) -> Option<&str> {
        self.eks_cluster()?
            .pointer("/identity/oidc/issuer")?
            .as_str()
    }

    /// `iam:GetRole` → `Role` for a role name.
    pub fn iam_role(&self, name: &str) -> Option<&Value> {
        self.responses("iam:GetRole")
            .filter_map(|r| r.get("Role"))
            .find(|role| role.get("RoleName").and_then(Value::as_str) == Some(name))
    }

    /// True when a `NoSuchEntity` error was recorded for `iam:GetRole` on `name`.
    pub fn iam_role_missing(&self, name: &str) -> bool {
        self.responses("iam:GetRole").any(|r| {
            r.pointer("/Error/Code").and_then(Value::as_str) == Some("NoSuchEntity")
                && r.pointer("/Error/Message")
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.contains(name))
        })
    }

    /// `iam:ListOpenIDConnectProviders` ARNs; `None` when not collected.
    pub fn oidc_provider_arns(&self) -> Option<Vec<&str>> {
        if !self.has("iam:ListOpenIDConnectProviders") {
            return None;
        }
        Some(
            self.responses("iam:ListOpenIDConnectProviders")
                .filter_map(|r| r.get("OpenIDConnectProviderList")?.as_array())
                .flatten()
                .filter_map(|p| p.get("Arn")?.as_str())
                .collect(),
        )
    }

    /// Inline policy documents (`iam:GetRolePolicy`) for a role: `(name, doc)`.
    pub fn inline_policies<'a>(&'a self, role: &'a str) -> Vec<(&'a str, &'a Value)> {
        self.responses("iam:GetRolePolicy")
            .filter(|r| r.get("RoleName").and_then(Value::as_str) == Some(role))
            .filter_map(|r| Some((r.get("PolicyName")?.as_str()?, r.get("PolicyDocument")?)))
            .collect()
    }

    /// Managed policies attached to a role: `(arn, default version document)`.
    ///
    /// Reads `iam:ListAttachedRolePolicies?RoleName=<role>` and resolves each
    /// ARN through `iam:GetPolicyVersion?PolicyArn=<arn>`. The document is
    /// `None` when the version was not collected.
    pub fn attached_policies<'a>(&'a self, role: &'a str) -> Vec<(&'a str, Option<&'a Value>)> {
        self.responses_for("iam:ListAttachedRolePolicies", "RoleName", role)
            .filter_map(|r| r.get("AttachedPolicies")?.as_array())
            .flatten()
            .filter_map(|p| p.get("PolicyArn")?.as_str())
            .map(|arn| {
                let doc = self
                    .responses_for("iam:GetPolicyVersion", "PolicyArn", arn)
                    .find_map(|v| v.pointer("/PolicyVersion/Document"));
                (arn, doc)
            })
            .collect()
    }

    /// Whether any permission data was collected for the role.
    pub fn has_role_permissions(&self, role: &str) -> bool {
        !self.inline_policies(role).is_empty() || !self.attached_policies(role).is_empty()
    }
}

fn flatten(v: &Value) -> Box<dyn Iterator<Item = &Value> + '_> {
    match v {
        Value::Array(items) => Box::new(items.iter()),
        other => Box::new(std::iter::once(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn data() -> AwsData {
        serde_json::from_value(json!({
            "iam:GetRole": [
                {"Role": {"RoleName": "a", "Arn": "arn:aws:iam::123456789012:role/a"}},
                {"Error": {"Code": "NoSuchEntity", "Message": "The role with name b cannot be found."}}
            ],
            "iam:ListOpenIDConnectProviders": {"OpenIDConnectProviderList": [{"Arn": "arn:x"}]},
            "iam:ListAttachedRolePolicies?RoleName=a": {"AttachedPolicies": [{"PolicyName": "p", "PolicyArn": "arn:p"}], "IsTruncated": false},
            "iam:GetPolicyVersion?PolicyArn=arn:p": {"PolicyVersion": {"Document": {"Version": "2012-10-17", "Statement": []}, "VersionId": "v1", "IsDefaultVersion": true}},
            "eks:DescribeCluster": {"cluster": {"name": "c", "version": "1.31", "identity": {"oidc": {"issuer": "https://oidc.example"}}}}
        }))
        .unwrap()
    }

    #[test]
    fn looks_up_roles_and_errors() {
        let d = data();
        assert!(d.iam_role("a").is_some());
        assert!(d.iam_role("b").is_none());
        assert!(d.iam_role_missing("b"));
        assert_eq!(d.oidc_provider_arns().unwrap(), vec!["arn:x"]);
        assert_eq!(d.eks_cluster_version().as_deref(), Some("1.31"));
        assert_eq!(d.eks_oidc_issuer(), Some("https://oidc.example"));
    }

    #[test]
    fn resolves_attached_policies_via_query_keys() {
        let d = data();
        let attached = d.attached_policies("a");
        assert_eq!(attached.len(), 1);
        assert!(attached[0].1.is_some());
        assert!(d.attached_policies("other").is_empty());
        assert!(AwsData::default().oidc_provider_arns().is_none());
    }
}
