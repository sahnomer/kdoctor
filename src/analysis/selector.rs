//! Label selector semantics (Service selectors, LabelSelector, NetworkPolicy).

use std::collections::BTreeMap;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;

pub type Labels = BTreeMap<String, String>;

/// Equality-based selector (Service `spec.selector`). An empty selector
/// matches nothing here, because Services with empty selectors are unmanaged.
pub fn map_matches(selector: &Labels, labels: &Labels) -> bool {
    !selector.is_empty() && selector.iter().all(|(k, v)| labels.get(k) == Some(v))
}

/// Full `LabelSelector` semantics. An empty selector (`{}`) matches everything,
/// which is what NetworkPolicy `podSelector: {}` relies on.
pub fn matches(selector: &LabelSelector, labels: &Labels) -> bool {
    let labels_ok = selector
        .match_labels
        .as_ref()
        .is_none_or(|ml| ml.iter().all(|(k, v)| labels.get(k) == Some(v)));
    let exprs_ok = selector.match_expressions.as_ref().is_none_or(|exprs| {
        exprs.iter().all(|e| {
            let value = labels.get(&e.key);
            let values = e.values.as_deref().unwrap_or_default();
            match e.operator.as_str() {
                "In" => value.is_some_and(|v| values.contains(v)),
                "NotIn" => value.is_none_or(|v| !values.contains(v)),
                "Exists" => value.is_some(),
                "DoesNotExist" => value.is_none(),
                _ => false,
            }
        })
    });
    labels_ok && exprs_ok
}

/// Human rendering: `app=checkout,tier in (web,api)`.
pub fn render(selector: &LabelSelector) -> String {
    let mut parts: Vec<String> = selector
        .match_labels
        .iter()
        .flatten()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    for e in selector.match_expressions.iter().flatten() {
        let vals = e.values.as_deref().unwrap_or_default().join(",");
        parts.push(match e.operator.as_str() {
            "Exists" => e.key.clone(),
            "DoesNotExist" => format!("!{}", e.key),
            op => format!("{} {} ({vals})", e.key, op.to_ascii_lowercase()),
        });
    }
    if parts.is_empty() {
        "<all>".into()
    } else {
        parts.join(",")
    }
}

pub fn render_map(labels: &Labels) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelectorRequirement;

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn map_selector_requires_all_pairs() {
        let sel = labels(&[("app", "api")]);
        assert!(map_matches(&sel, &labels(&[("app", "api"), ("x", "y")])));
        assert!(!map_matches(&sel, &labels(&[("app", "web")])));
        assert!(!map_matches(&Labels::new(), &labels(&[("app", "api")])));
    }

    #[test]
    fn label_selector_expressions() {
        let sel = LabelSelector {
            match_labels: Some(labels(&[("team", "pay")])),
            match_expressions: Some(vec![
                LabelSelectorRequirement {
                    key: "tier".into(),
                    operator: "In".into(),
                    values: Some(vec!["web".into(), "api".into()]),
                },
                LabelSelectorRequirement {
                    key: "canary".into(),
                    operator: "DoesNotExist".into(),
                    values: None,
                },
            ]),
        };
        assert!(matches(&sel, &labels(&[("team", "pay"), ("tier", "api")])));
        assert!(!matches(
            &sel,
            &labels(&[("team", "pay"), ("tier", "api"), ("canary", "1")])
        ));
        assert!(matches(&LabelSelector::default(), &labels(&[("a", "b")])));
        assert_eq!(render(&sel), "team=pay,tier in (web,api),!canary");
    }
}
