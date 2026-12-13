//! Log records (`logs.jsonl`): `{ts, source, level, message, ...}` per line.

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

/// One log line. `source` is `namespace/pod/container` for pod logs; other
/// sources (`cloudwatch:/aws/eks/...`, `node/ip-10-0-1-1`) are allowed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogRecord {
    #[serde(
        default,
        deserialize_with = "lenient_ts",
        skip_serializing_if = "Option::is_none"
    )]
    pub ts: Option<Timestamp>,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    pub message: String,
    /// Any additional structured fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Parsed `namespace/pod/container` source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogOrigin<'a> {
    pub namespace: Option<&'a str>,
    pub pod: Option<&'a str>,
    pub container: Option<&'a str>,
}

impl LogRecord {
    pub fn new(source: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ts: None,
            source: source.into(),
            level: None,
            message: message.into(),
            extra: Map::new(),
        }
    }

    pub fn origin(&self) -> LogOrigin<'_> {
        let mut parts = self.source.splitn(3, '/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(ns), Some(pod), container) if !ns.contains(':') => LogOrigin {
                namespace: Some(ns),
                pod: Some(pod),
                container,
            },
            _ => LogOrigin::default(),
        }
    }

    /// Short rendering for evidence: `10:41:50Z message`.
    pub fn excerpt(&self, max: usize) -> String {
        let msg = truncate(&self.message, max);
        match self.ts {
            Some(ts) => format!("{ts} {msg}"),
            None => msg,
        }
    }
}

fn lenient_ts<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Timestamp>, D::Error> {
    Ok(match Option::<Value>::deserialize(d)? {
        Some(Value::String(s)) => s.parse().ok(),
        Some(Value::Number(n)) => n
            .as_f64()
            .and_then(|secs| Timestamp::from_second(secs as i64).ok()),
        _ => None,
    })
}

/// Truncates on a char boundary, appending an ellipsis.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{cut}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixture_line_and_origin() {
        let rec: LogRecord = serde_json::from_str(
            r#"{"ts":"2026-12-01T10:02:12Z","source":"shop/api-1/app","level":"info","message":"hi","trace_id":"abc"}"#,
        )
        .unwrap();
        let o = rec.origin();
        assert_eq!(o.namespace, Some("shop"));
        assert_eq!(o.pod, Some("api-1"));
        assert_eq!(o.container, Some("app"));
        assert_eq!(rec.extra["trace_id"], "abc");
    }

    #[test]
    fn tolerates_bad_timestamp_and_non_pod_sources() {
        let rec: LogRecord = serde_json::from_str(
            r#"{"ts":"yesterday","source":"cloudwatch:/aws/eks/x","message":"m"}"#,
        )
        .unwrap();
        assert!(rec.ts.is_none());
        assert_eq!(rec.origin(), LogOrigin::default());
    }

    #[test]
    fn truncate_is_char_safe() {
        assert_eq!(truncate("héllo wörld", 8), "héllo...");
        assert_eq!(truncate("short", 8), "short");
    }
}
