//! Markdown report (incident docs, PR comments, Slack canvases).

use std::fmt::Write as _;

use crate::engine::{DiagnosisStatus, Finding, Report};
use crate::snapshot::logs::truncate;

/// Longest evidence value / locator rendered (the JSON output keeps everything).
const MAX_VALUE: usize = 400;
const MAX_LOCATOR: usize = 200;

fn escape_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub fn render(report: &Report) -> String {
    let mut out = String::new();
    let diagnoses: Vec<&Finding> = report.diagnoses().collect();
    let hygiene: Vec<&Finding> = report.hygiene().collect();

    let _ = writeln!(out, "# kdoctor report\n");
    let _ = writeln!(
        out,
        "Source: `{}` | rules evaluated: {} | {} diagnosis(es), {} hygiene finding(s)\n",
        report.snapshot.source,
        report.rules_evaluated,
        diagnoses.len(),
        hygiene.len()
    );

    if diagnoses.is_empty() {
        let _ = writeln!(
            out,
            "**No diagnosis.** No diagnostic rule matched an active problem.{}\n",
            if hygiene.is_empty() {
                ""
            } else {
                " The hygiene findings below are latent risks, not the root cause of an incident."
            }
        );
    } else {
        if report.status == DiagnosisStatus::Undetermined {
            let _ = writeln!(
                out,
                "_Symptoms were found, but the evidence does not support any known root cause (undetermined)._\n"
            );
        }
        let _ = writeln!(out, "## Diagnoses\n");
        let _ = writeln!(out, "| Severity | Resource | Root cause | Confidence |");
        let _ = writeln!(out, "|---|---|---|---|");
        for f in &diagnoses {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} |",
                f.severity,
                f.resource.qualified(),
                f.root_cause,
                f.confidence
            );
        }
        out.push('\n');
        for f in &diagnoses {
            let _ = writeln!(out, "### {} — `{}`\n", f.title, f.resource.qualified());
            let _ = writeln!(
                out,
                "**Root cause:** `{}` ({} confidence)\n\n{}\n",
                f.root_cause, f.confidence, f.summary
            );
            let _ = writeln!(out, "**Evidence**\n");
            for e in &f.evidence {
                let _ = write!(
                    out,
                    "- `[{}]` {}: `{}`",
                    e.source.as_str(),
                    truncate(&e.locator, MAX_LOCATOR).replace('`', "'"),
                    truncate(&e.value, MAX_VALUE).replace('`', "'")
                );
                if let Some(n) = &e.note {
                    let _ = write!(out, " — _{n}_");
                }
                out.push('\n');
            }
            let (ruled_out, less_likely): (Vec<_>, Vec<_>) =
                f.alternatives.iter().partition(|a| a.is_ruled_out());
            for (heading, group) in [("Less likely", less_likely), ("Ruled out", ruled_out)] {
                if group.is_empty() {
                    continue;
                }
                let _ = writeln!(out, "\n**{heading}**\n");
                for a in group {
                    let _ = writeln!(out, "- `{}` ({}): {}", a.root_cause, a.confidence, a.reason);
                }
            }
            if !f.remediation.is_empty() {
                let _ = writeln!(out, "\n**Fix**\n");
                for (i, r) in f.remediation.iter().enumerate() {
                    let _ = writeln!(out, "{}. {r}", i + 1);
                }
            }
            if !f.docs.is_empty() {
                let _ = writeln!(
                    out,
                    "\nDocs: {}",
                    f.docs
                        .iter()
                        .map(|d| format!("<{d}>"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            out.push('\n');
        }
    }

    if !hygiene.is_empty() {
        let _ = writeln!(out, "## Hygiene & risk (latent risks, not root causes)\n");
        let _ = writeln!(out, "| Severity | Rule | Resource | Finding |");
        let _ = writeln!(out, "|---|---|---|---|");
        for f in &hygiene {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} |",
                f.severity,
                f.rule_id,
                f.resource.qualified(),
                escape_cell(&f.summary)
            );
        }
    }
    out
}
