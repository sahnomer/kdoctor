//! Pretty terminal report: diagnoses first (grouped by severity), then a
//! compact hygiene section.

use std::fmt::Write as _;

use owo_colors::{OwoColorize, Style};

use crate::engine::{DiagnosisStatus, Finding, Report, Severity};
use crate::snapshot::logs::truncate;

/// Longest evidence value / locator shown without `--verbose`.
const MAX_VALUE: usize = 240;
const MAX_LOCATOR: usize = 140;

#[derive(Debug, Clone, Default)]
pub struct TerminalOptions {
    pub color: bool,
    /// Show every evidence item / alternative instead of the first few.
    pub verbose: bool,
}

struct Painter {
    color: bool,
}

impl Painter {
    fn paint(&self, s: &str, style: Style) -> String {
        if self.color {
            s.style(style).to_string()
        } else {
            s.to_owned()
        }
    }

    fn severity(&self, sev: Severity) -> String {
        let label = format!("{:<8}", sev.as_str().to_ascii_uppercase());
        let style = match sev {
            Severity::Critical => Style::new().white().on_red().bold(),
            Severity::High => Style::new().red().bold(),
            Severity::Medium => Style::new().yellow().bold(),
            Severity::Low => Style::new().cyan(),
            Severity::Info => Style::new().dimmed(),
        };
        self.paint(&label, style)
    }

    fn bold(&self, s: &str) -> String {
        self.paint(s, Style::new().bold())
    }

    fn dim(&self, s: &str) -> String {
        self.paint(s, Style::new().dimmed())
    }

    fn green(&self, s: &str) -> String {
        self.paint(s, Style::new().green())
    }
}

const SEVERITIES: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

pub fn render(report: &Report, opts: &TerminalOptions) -> String {
    let p = Painter { color: opts.color };
    let mut out = String::new();
    let diagnoses: Vec<&Finding> = report.diagnoses().collect();
    let hygiene: Vec<&Finding> = report.hygiene().collect();

    let _ = writeln!(
        out,
        "{} {}  {}",
        p.bold("kdoctor"),
        report.tool.version,
        p.dim(&format!(
            "{} | {} rules | {}",
            report.snapshot.source,
            report.rules_evaluated,
            report
                .snapshot
                .captured_at
                .map(|t| t.to_string())
                .unwrap_or_else(|| "time unknown".into())
        ))
    );
    let _ = writeln!(
        out,
        "{} diagnosis(es), {} hygiene finding(s)\n",
        diagnoses.len(),
        hygiene.len()
    );

    if diagnoses.is_empty() {
        let msg = if hygiene.is_empty() {
            "No diagnosis: no diagnostic rule matched an active problem.".to_owned()
        } else {
            "No diagnosis: no diagnostic rule matched an active problem. The hygiene findings \
             below are latent risks, not the root cause of an incident."
                .to_owned()
        };
        let _ = writeln!(out, "{}\n", p.green(&msg));
    } else {
        if report.status == DiagnosisStatus::Undetermined {
            let _ = writeln!(
                out,
                "{}\n",
                p.dim("Symptoms were found, but the evidence does not support any known root cause (undetermined).")
            );
        }
        let _ = writeln!(out, "{}", p.bold("== Diagnoses =="));
        for sev in SEVERITIES {
            for f in diagnoses.iter().filter(|f| f.severity == sev) {
                render_diagnosis(&mut out, &p, f, opts.verbose);
            }
        }
    }

    if !hygiene.is_empty() {
        let _ = writeln!(
            out,
            "\n{} {}",
            p.bold("== Hygiene & risk =="),
            p.dim("(latent risks, not root causes)")
        );
        for sev in SEVERITIES {
            for f in hygiene.iter().filter(|f| f.severity == sev) {
                let _ = writeln!(
                    out,
                    "  {} {:<32} {}  {}",
                    p.severity(f.severity),
                    f.rule_id,
                    f.resource.qualified(),
                    p.dim(&f.summary)
                );
            }
        }
        out.push('\n');
    }

    for w in &report.warnings {
        let _ = writeln!(out, "{} {w}", p.paint("warning:", Style::new().yellow()));
    }
    let _ = writeln!(
        out,
        "{}",
        p.dim("Run `kdoctor explain <rule-id>` for what a rule checks and how it decides.")
    );
    out
}

fn render_diagnosis(out: &mut String, p: &Painter, f: &Finding, verbose: bool) {
    let _ = writeln!(
        out,
        "\n{} {}  {}",
        p.severity(f.severity),
        p.bold(&f.title),
        p.dim(&format!("[{}]", f.rule_id))
    );
    let _ = writeln!(out, "  resource:    {}", f.resource.qualified());
    let _ = writeln!(
        out,
        "  root cause:  {} {}",
        p.bold(f.root_cause.slug()),
        p.dim(&format!(
            "(confidence {} {})",
            f.confidence,
            f.confidence.label()
        ))
    );
    let _ = writeln!(out, "  why:         {}", wrap(&f.summary, 15, 100));

    let max_ev = if verbose { usize::MAX } else { 6 };
    let _ = writeln!(out, "  evidence:");
    let (max_loc, max_val) = if verbose {
        (usize::MAX, usize::MAX)
    } else {
        (MAX_LOCATOR, MAX_VALUE)
    };
    for e in f.evidence.iter().take(max_ev) {
        let _ = writeln!(
            out,
            "    - [{}] {} = {}{}",
            e.source.as_str(),
            truncate(&e.locator, max_loc),
            truncate(&e.value, max_val),
            e.note
                .as_ref()
                .map(|n| p.dim(&format!("  <- {n}")))
                .unwrap_or_default()
        );
    }
    if f.evidence.len() > max_ev {
        let _ = writeln!(
            out,
            "    {}",
            p.dim(&format!(
                "... {} more (use --verbose)",
                f.evidence.len() - max_ev
            ))
        );
    }
    let shown = if verbose { usize::MAX } else { 3 };
    let (ruled_out, less_likely): (Vec<_>, Vec<_>) = f
        .alternatives
        .iter()
        .take(shown)
        .partition(|a| a.is_ruled_out());
    for (heading, group) in [("less likely", less_likely), ("ruled out", ruled_out)] {
        if group.is_empty() {
            continue;
        }
        let _ = writeln!(out, "  {heading}:");
        for a in group {
            let _ = writeln!(
                out,
                "    - {} ({}): {}",
                a.root_cause.slug(),
                a.confidence,
                p.dim(&a.reason)
            );
        }
    }
    if !f.remediation.is_empty() {
        let _ = writeln!(out, "  fix:");
        for (i, step) in f.remediation.iter().enumerate() {
            let _ = writeln!(out, "    {}. {step}", i + 1);
        }
    }
    if let Some(doc) = f.docs.first() {
        let _ = writeln!(out, "  docs:        {}", p.dim(doc));
    }
}

/// Soft-wraps `text` at `width`, indenting continuation lines by `indent`.
fn wrap(text: &str, indent: usize, width: usize) -> String {
    let mut out = String::new();
    let mut line_len = indent;
    for word in text.split_whitespace() {
        if line_len + word.len() + 1 > width && line_len > indent {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            line_len = indent;
        } else if !out.is_empty() {
            out.push(' ');
            line_len += 1;
        }
        out.push_str(word);
        line_len += word.len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::engine::{Registry, RunOptions};
    use crate::snapshot::ClusterSnapshot;
    use serde_json::json;

    /// A cordoned node and a wildcard-tolerating pod rescheduled onto it:
    /// one diagnosis plus one hygiene finding.
    fn drain_report() -> Report {
        let snap = ClusterSnapshot::from_k8s_json(json!({"items": [
            {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"},
             "spec": {"unschedulable": true, "taints": [{"key": "node.kubernetes.io/unschedulable", "effect": "NoSchedule", "timeAdded": "2026-12-01T10:00:00Z"}]}},
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "probe", "namespace": "a"},
             "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "probe"}}, "template": {"metadata": {"labels": {"app": "probe"}},
                "spec": {"tolerations": [{"operator": "Exists"}], "containers": [{"name": "c", "image": "x:1"}]}}}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "probe-5f-x", "namespace": "a", "creationTimestamp": "2026-12-01T10:30:00Z",
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "probe-5f", "uid": "u"}]},
             "spec": {"nodeName": "n1", "tolerations": [{"operator": "Exists"}], "containers": [{"name": "c", "image": "x:1"}]},
             "status": {"phase": "Running"}}
        ]}));
        Registry::with_builtins().run(&snap, &RunOptions::default())
    }

    #[test]
    fn no_diagnosis_is_said_plainly_and_hygiene_is_not_a_root_cause() {
        let mut report = drain_report();
        report
            .findings
            .retain(|f| f.kind == crate::engine::FindingKind::Hygiene);
        report.status = crate::engine::DiagnosisStatus::NoDiagnosis;
        assert!(report.top().is_none());
        let out = render(&report, &TerminalOptions::default());
        assert!(out.contains("No diagnosis"), "{out}");
        assert!(out.contains("not root causes"), "{out}");
        let md = crate::report::markdown::render(&report);
        assert!(md.contains("No diagnosis"), "{md}");
    }

    #[test]
    fn huge_evidence_values_are_truncated_unless_verbose() {
        let mut report = drain_report();
        let labels: String = (0..200)
            .map(|i| format!("label_{i}=\"value-{i}\","))
            .collect();
        report.findings[0].evidence[0].value = labels.clone();
        let out = render(&report, &TerminalOptions::default());
        assert!(
            !out.contains(&labels) && !out.contains("label_150"),
            "evidence not truncated"
        );
        let md = crate::report::markdown::render(&report);
        assert!(!md.contains("label_150"), "markdown evidence not truncated");
        let verbose = render(
            &report,
            &TerminalOptions {
                color: false,
                verbose: true,
            },
        );
        assert!(verbose.contains("label_150"));
    }

    #[test]
    fn wraps_long_lines() {
        let w = wrap("aaa bbb ccc ddd", 2, 9);
        assert_eq!(w, "aaa bbb\n  ccc ddd");
    }
}
