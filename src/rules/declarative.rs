//! Declarative YAML rules: simple field-match checks without writing Rust.
//!
//! ```yaml
//! - id: privileged-container
//!   title: Privileged container
//!   severity: high              # info | low | medium | high | critical
//!   category: security          # reliability | scheduling | networking | identity | security | resources | upgrade | hygiene
//!   root_cause: security-misconfiguration   # a slug from `kdoctor categories`
//!   description: Privileged containers can take over the node.
//!   match:
//!     kinds: [Pod, Deployment, StatefulSet, DaemonSet]
//!     scope: podSpec            # `object` (default): paths from the object root
//!                               # `podSpec`: paths from the pod spec of any workload kind
//!     exclude_namespaces: [kube-system]
//!     all:                      # or `any:`
//!       - path: containers[*].securityContext.privileged
//!         equals: true
//!   message: "{kind} {name} runs a privileged container ({path})"
//!   remediation: [Drop privileged; grant only the capabilities you need]
//!   docs: [https://kubernetes.io/docs/concepts/security/pod-security-standards/]
//! ```
//!
//! Paths: dotted keys, `[N]` indices, `[*]` wildcards and quoted keys for names
//! with dots or slashes: `metadata.annotations['eks.amazonaws.com/role-arn']`.
//! Operators: `equals`, `not_equals`, `exists`, `matches`, `not_matches`, `in`,
//! `greater_than`, `less_than`. A condition holds when *any* wildcard expansion
//! satisfies it (`exists: false` holds when none resolves).

use std::path::Path;

use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use crate::categories::RootCause;
use crate::engine::{
    Category, Confidence, Evidence, EvidenceSource, Finding, FindingKind, ResourceRef, Rule,
    RuleMeta, Severity,
};
use crate::snapshot::ClusterSnapshot;

/// Rules shipped with kdoctor, embedded at compile time.
pub const BUILTIN_YAML: &str = include_str!("../../rules/builtin.yaml");

#[derive(Debug, thiserror::Error)]
pub enum DeclarativeError {
    #[error("{source_name}: invalid YAML: {error}")]
    Yaml {
        source_name: String,
        error: serde_yaml::Error,
    },
    #[error("{source_name}: rule `{id}`: {message}")]
    Invalid {
        source_name: String,
        id: String,
        message: String,
    },
    #[error("reading {path}: {error}")]
    Io { path: String, error: std::io::Error },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    id: String,
    title: String,
    severity: Severity,
    category: Category,
    root_cause: RootCause,
    #[serde(default)]
    description: String,
    #[serde(default)]
    kind: Option<FindingKind>,
    #[serde(rename = "match")]
    matcher: MatchSpec,
    message: String,
    #[serde(default)]
    remediation: Vec<String>,
    #[serde(default)]
    docs: Vec<String>,
}

#[derive(Debug, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Scope {
    #[default]
    Object,
    PodSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MatchSpec {
    #[serde(default)]
    kinds: Vec<String>,
    #[serde(default)]
    scope: Scope,
    #[serde(default)]
    exclude_namespaces: Vec<String>,
    #[serde(default)]
    all: Vec<ConditionSpec>,
    #[serde(default)]
    any: Vec<ConditionSpec>,
}

#[derive(Debug, Deserialize)]
struct ConditionSpec {
    path: String,
    #[serde(flatten)]
    op: OperatorSpec,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OperatorSpec {
    Equals(Value),
    NotEquals(Value),
    Exists(bool),
    Matches(String),
    NotMatches(String),
    In(Vec<Value>),
    GreaterThan(f64),
    LessThan(f64),
}

#[derive(Debug, Clone, PartialEq)]
enum Segment {
    Key(String),
    Index(usize),
    Wildcard,
}

#[derive(Debug)]
enum Operator {
    Equals(Value),
    NotEquals(Value),
    Exists(bool),
    Matches(Regex),
    NotMatches(Regex),
    In(Vec<Value>),
    GreaterThan(f64),
    LessThan(f64),
}

#[derive(Debug)]
struct Condition {
    raw_path: String,
    path: Vec<Segment>,
    op: Operator,
}

/// A compiled declarative rule.
#[derive(Debug)]
pub struct DeclarativeRule {
    meta: RuleMeta,
    root_cause: RootCause,
    kinds: Vec<String>,
    scope: Scope,
    exclude_namespaces: Vec<String>,
    conditions: Vec<Condition>,
    require_all: bool,
    message: String,
    remediation: Vec<String>,
}

/// Parses a path like `spec.containers[*].ports[0]['my.key']`.
fn parse_path(path: &str) -> Result<Vec<Segment>, String> {
    let mut segs = Vec::new();
    let mut chars = path.chars().peekable();
    let mut key = String::new();
    let flush = |key: &mut String, segs: &mut Vec<Segment>| {
        if !key.is_empty() {
            segs.push(Segment::Key(std::mem::take(key)));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '.' => flush(&mut key, &mut segs),
            '[' => {
                flush(&mut key, &mut segs);
                let mut inner = String::new();
                let mut closed = false;
                let mut quote: Option<char> = None;
                for c in chars.by_ref() {
                    match (quote, c) {
                        (None, '\'' | '"') if inner.is_empty() => quote = Some(c),
                        (Some(q), c) if c == q => quote = None,
                        (None, ']') => {
                            closed = true;
                            break;
                        }
                        _ => inner.push(c),
                    }
                }
                if !closed {
                    return Err(format!("unclosed `[` in path `{path}`"));
                }
                segs.push(if inner == "*" {
                    Segment::Wildcard
                } else if let Ok(i) = inner.parse() {
                    Segment::Index(i)
                } else {
                    Segment::Key(inner)
                });
            }
            c => key.push(c),
        }
    }
    flush(&mut key, &mut segs);
    if segs.is_empty() {
        return Err("empty path".into());
    }
    Ok(segs)
}

/// Resolves a path, expanding wildcards: `(concrete path, value)` pairs.
fn resolve<'a>(root: &'a Value, path: &[Segment]) -> Vec<(String, &'a Value)> {
    let mut current = vec![(String::new(), root)];
    for seg in path {
        let mut next = Vec::new();
        for (p, v) in current {
            match seg {
                Segment::Key(k) => {
                    if let Some(child) = v.get(k.as_str()) {
                        let sep = if p.is_empty() { "" } else { "." };
                        let rendered = if k.contains(['.', '/']) {
                            format!("{p}['{k}']")
                        } else {
                            format!("{p}{sep}{k}")
                        };
                        next.push((rendered, child));
                    }
                }
                Segment::Index(i) => {
                    if let Some(child) = v.get(*i) {
                        next.push((format!("{p}[{i}]"), child));
                    }
                }
                Segment::Wildcard => match v {
                    Value::Array(items) => {
                        for (i, child) in items.iter().enumerate() {
                            // Prefer `[name]` for named list items, like kubectl paths.
                            let label = child
                                .get("name")
                                .and_then(Value::as_str)
                                .map_or_else(|| i.to_string(), str::to_owned);
                            next.push((format!("{p}[{label}]"), child));
                        }
                    }
                    Value::Object(map) => {
                        for (k, child) in map {
                            next.push((format!("{p}['{k}']"), child));
                        }
                    }
                    _ => {}
                },
            }
        }
        current = next;
    }
    current.retain(|(_, v)| !v.is_null());
    current
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn loose_eq(a: &Value, b: &Value) -> bool {
    a == b || value_text(a) == value_text(b)
}

impl Condition {
    /// Returns the matching `(path, value)` if the condition holds.
    fn eval(&self, base: &Value) -> Option<(String, String)> {
        let hits = resolve(base, &self.path);
        if let Operator::Exists(want) = self.op {
            return match (want, hits.first()) {
                (true, Some((p, v))) => Some((p.clone(), value_text(v))),
                (false, None) => Some((self.raw_path.clone(), "<absent>".into())),
                _ => None,
            };
        }
        let num = |v: &Value| v.as_f64().or_else(|| value_text(v).parse().ok());
        hits.into_iter()
            .find(|(_, v)| match &self.op {
                Operator::Equals(want) => loose_eq(v, want),
                Operator::NotEquals(want) => !loose_eq(v, want),
                Operator::Matches(re) => re.is_match(&value_text(v)),
                Operator::NotMatches(re) => !re.is_match(&value_text(v)),
                Operator::In(set) => set.iter().any(|w| loose_eq(v, w)),
                Operator::GreaterThan(n) => num(v).is_some_and(|x| x > *n),
                Operator::LessThan(n) => num(v).is_some_and(|x| x < *n),
                Operator::Exists(_) => unreachable!("handled above"),
            })
            .map(|(p, v)| (p, value_text(v)))
    }
}

/// JSON pointer to the pod spec of a workload object.
fn pod_spec_pointer(kind: &str) -> Option<(&'static str, &'static str)> {
    Some(match kind {
        "Pod" => ("/spec", "spec"),
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
            ("/spec/template/spec", "spec.template.spec")
        }
        "CronJob" => (
            "/spec/jobTemplate/spec/template/spec",
            "spec.jobTemplate.spec.template.spec",
        ),
        _ => return None,
    })
}

impl DeclarativeRule {
    fn compile(spec: RuleSpec, source_name: &str) -> Result<Self, DeclarativeError> {
        let invalid = |message: String| DeclarativeError::Invalid {
            source_name: source_name.to_owned(),
            id: spec.id.clone(),
            message,
        };
        if !regex_id().is_match(&spec.id) {
            return Err(invalid("id must be kebab-case".into()));
        }
        let (require_all, raw) = match (spec.matcher.all.is_empty(), spec.matcher.any.is_empty()) {
            (false, true) => (true, &spec.matcher.all),
            (true, false) => (false, &spec.matcher.any),
            (true, true) => return Err(invalid("match needs `all` or `any` conditions".into())),
            (false, false) => return Err(invalid("use either `all` or `any`, not both".into())),
        };
        let mut conditions = Vec::new();
        for c in raw {
            let path = parse_path(&c.path).map_err(&invalid)?;
            let re = |s: &str| Regex::new(s).map_err(|e| invalid(format!("bad regex `{s}`: {e}")));
            let op = match &c.op {
                OperatorSpec::Equals(v) => Operator::Equals(v.clone()),
                OperatorSpec::NotEquals(v) => Operator::NotEquals(v.clone()),
                OperatorSpec::Exists(b) => Operator::Exists(*b),
                OperatorSpec::Matches(s) => Operator::Matches(re(s)?),
                OperatorSpec::NotMatches(s) => Operator::NotMatches(re(s)?),
                OperatorSpec::In(v) => Operator::In(v.clone()),
                OperatorSpec::GreaterThan(n) => Operator::GreaterThan(*n),
                OperatorSpec::LessThan(n) => Operator::LessThan(*n),
            };
            conditions.push(Condition {
                raw_path: c.path.clone(),
                path,
                op,
            });
        }
        if spec.matcher.scope == Scope::PodSpec
            && let Some(k) = spec
                .matcher
                .kinds
                .iter()
                .find(|k| pod_spec_pointer(k).is_none())
        {
            return Err(invalid(format!(
                "scope podSpec does not support kind `{k}`"
            )));
        }
        let mut meta = RuleMeta::new(&spec.id, &spec.title, spec.severity, spec.category)
            .describe(&spec.description)
            .docs(spec.docs);
        meta.kind = spec.kind.unwrap_or(FindingKind::Hygiene);
        Ok(Self {
            meta,
            root_cause: spec.root_cause,
            kinds: spec.matcher.kinds,
            scope: spec.matcher.scope,
            exclude_namespaces: spec.matcher.exclude_namespaces,
            conditions,
            require_all,
            message: spec.message,
            remediation: spec.remediation,
        })
    }

    /// Parses a YAML document holding one rule or a list of rules.
    pub fn parse_str(yaml: &str, source_name: &str) -> Result<Vec<Self>, DeclarativeError> {
        let yaml_err = |error| DeclarativeError::Yaml {
            source_name: source_name.to_owned(),
            error,
        };
        let doc: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(yaml_err)?;
        let specs: Vec<RuleSpec> = match doc {
            serde_yaml::Value::Sequence(_) => serde_yaml::from_value(doc).map_err(yaml_err)?,
            serde_yaml::Value::Null => Vec::new(),
            other => vec![serde_yaml::from_value(other).map_err(yaml_err)?],
        };
        specs
            .into_iter()
            .map(|s| Self::compile(s, source_name))
            .collect()
    }

    /// Loads every `*.yaml` / `*.yml` file in a directory (sorted by name).
    pub fn load_dir(dir: &Path) -> Result<Vec<Self>, DeclarativeError> {
        let io = |error| DeclarativeError::Io {
            path: dir.display().to_string(),
            error,
        };
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(io)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml"))
            .collect();
        files.sort();
        let mut rules = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(&f).map_err(|error| DeclarativeError::Io {
                path: f.display().to_string(),
                error,
            })?;
            rules.extend(Self::parse_str(&text, &f.display().to_string())?);
        }
        Ok(rules)
    }

    pub fn builtins() -> Vec<Self> {
        Self::parse_str(BUILTIN_YAML, "builtin.yaml").expect("embedded rules are valid")
    }

    fn check(&self, obj: &Value) -> Option<Finding> {
        let kind = obj.get("kind")?.as_str()?;
        if !self.kinds.is_empty() && !self.kinds.iter().any(|k| k == kind) {
            return None;
        }
        let ns = obj.pointer("/metadata/namespace").and_then(Value::as_str);
        if ns.is_some_and(|ns| self.exclude_namespaces.iter().any(|e| e == ns)) {
            return None;
        }
        // Pods owned by a controller are reported via their workload.
        if kind == "Pod"
            && self.scope == Scope::PodSpec
            && obj
                .pointer("/metadata/ownerReferences")
                .and_then(Value::as_array)
                .is_some_and(|o| !o.is_empty())
        {
            return None;
        }
        let (base, prefix) = match self.scope {
            Scope::Object => (obj, ""),
            Scope::PodSpec => {
                let (ptr, prefix) = pod_spec_pointer(kind)?;
                (obj.pointer(ptr)?, prefix)
            }
        };
        let mut hits = Vec::new();
        for c in &self.conditions {
            match c.eval(base) {
                Some(hit) => {
                    hits.push(hit);
                    if !self.require_all {
                        break;
                    }
                }
                None if self.require_all => return None,
                None => {}
            }
        }
        let (first_path, first_value) = hits.first()?.clone();
        let name = obj.pointer("/metadata/name")?.as_str()?;
        let resource = ResourceRef::new(kind, ns, name);
        let full = |p: &str| {
            if prefix.is_empty() {
                p.to_owned()
            } else {
                format!("{prefix}.{p}")
            }
        };
        let summary = self
            .message
            .replace("{kind}", kind)
            .replace("{name}", name)
            .replace("{namespace}", ns.unwrap_or(""))
            .replace("{path}", &full(&first_path))
            .replace("{value}", &first_value);
        Some(Finding {
            rule_id: self.meta.id.clone(),
            title: self.meta.title.clone(),
            kind: self.meta.kind,
            severity: self.meta.severity,
            category: self.meta.category,
            resource: resource.clone(),
            related: Vec::new(),
            root_cause: self.root_cause,
            summary,
            confidence: Confidence::CERTAIN,
            evidence: hits
                .iter()
                .map(|(p, v)| {
                    Evidence::new(
                        EvidenceSource::Kubernetes,
                        format!("{resource}: {}", full(p)),
                        v.clone(),
                    )
                })
                .collect(),
            remediation: self.remediation.clone(),
            docs: self.meta.docs.clone(),
            alternatives: Vec::new(),
        })
    }
}

fn regex_id() -> &'static Regex {
    super::common::regex!(r"^[a-z0-9]+(-[a-z0-9]+)*$")
}

impl Rule for DeclarativeRule {
    fn meta(&self) -> &RuleMeta {
        &self.meta
    }

    fn evaluate(&self, snap: &ClusterSnapshot) -> Vec<Finding> {
        snap.objects.iter().filter_map(|o| self.check(o)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_paths() {
        assert_eq!(
            parse_path("metadata.annotations['eks.amazonaws.com/role-arn']").unwrap(),
            vec![
                Segment::Key("metadata".into()),
                Segment::Key("annotations".into()),
                Segment::Key("eks.amazonaws.com/role-arn".into())
            ]
        );
        assert_eq!(
            parse_path("containers[*].ports[0]").unwrap(),
            vec![
                Segment::Key("containers".into()),
                Segment::Wildcard,
                Segment::Key("ports".into()),
                Segment::Index(0)
            ]
        );
        assert!(parse_path("a[0").is_err());
    }

    #[test]
    fn builtins_compile_and_match() {
        let rules = DeclarativeRule::builtins();
        assert!(rules.len() >= 3);
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "bad", "namespace": "a"},
             "spec": {"selector": {}, "template": {"spec": {"hostNetwork": true,
                "containers": [{"name": "c", "securityContext": {"privileged": true}}]}}}},
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "sa", "namespace": "a",
             "annotations": {"eks.amazonaws.com/role-arn": "my-role"}}}
        ]}));
        let ids: Vec<String> = rules
            .iter()
            .flat_map(|r| r.evaluate(&snap))
            .map(|f| f.rule_id)
            .collect();
        assert!(ids.contains(&"privileged-container".to_string()), "{ids:?}");
        assert!(ids.contains(&"host-namespaces".to_string()), "{ids:?}");
        assert!(
            ids.contains(&"irsa-annotation-format".to_string()),
            "{ids:?}"
        );
    }

    #[test]
    fn rejects_bad_rules() {
        let bad = r#"
- id: Bad_Id
  title: t
  severity: low
  category: hygiene
  root_cause: configuration-hygiene
  match: {all: [{path: a, exists: true}]}
  message: m
"#;
        assert!(DeclarativeRule::parse_str(bad, "t").is_err());
        let unknown_cause = bad
            .replace("Bad_Id", "ok")
            .replace("configuration-hygiene", "nope");
        assert!(DeclarativeRule::parse_str(&unknown_cause, "t").is_err());
    }

    #[test]
    fn exists_false_and_message_templating() {
        let yaml = r#"
id: no-team-label
title: Missing team label
severity: low
category: hygiene
root_cause: configuration-hygiene
match:
  kinds: [Deployment]
  all:
    - path: metadata.labels.team
      exists: false
message: "{kind} {namespace}/{name} has no team label"
"#;
        let rule = &DeclarativeRule::parse_str(yaml, "t").unwrap()[0];
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "x", "namespace": "a"}, "spec": {"selector": {}, "template": {}}}
        ]}));
        let f = rule.evaluate(&snap);
        assert_eq!(f[0].summary, "Deployment a/x has no team label");
    }
}
