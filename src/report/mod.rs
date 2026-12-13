//! Report renderers: pretty terminal, JSON, Markdown and SARIF 2.1.0.

mod markdown;
mod sarif;
mod terminal;

use std::fmt;

use clap::ValueEnum;

use crate::engine::{Registry, Report};

pub use markdown::render as markdown;
pub use sarif::render as sarif;
pub use terminal::{TerminalOptions, render as terminal};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFormat {
    /// Human-readable, colored terminal report.
    #[default]
    Pretty,
    /// Machine-readable JSON (the full report model).
    Json,
    /// Markdown, e.g. for PR comments or incident docs.
    Markdown,
    /// SARIF 2.1.0 for code-scanning integrations.
    Sarif,
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OutputFormat::Pretty => "pretty",
            OutputFormat::Json => "json",
            OutputFormat::Markdown => "markdown",
            OutputFormat::Sarif => "sarif",
        })
    }
}

/// Renders a report in the requested format.
pub fn render(
    report: &Report,
    registry: &Registry,
    format: OutputFormat,
    term: &TerminalOptions,
) -> String {
    match format {
        OutputFormat::Pretty => terminal(report, term),
        OutputFormat::Json => {
            serde_json::to_string_pretty(report).expect("report serializes") + "\n"
        }
        OutputFormat::Markdown => markdown(report),
        OutputFormat::Sarif => {
            serde_json::to_string_pretty(&sarif(report, registry)).expect("sarif serializes") + "\n"
        }
    }
}
