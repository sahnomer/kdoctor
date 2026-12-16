//! kdoctor CLI.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use kdoctor::engine::{Registry, RunOptions, Severity};
use kdoctor::report::{self, OutputFormat, TerminalOptions};
use kdoctor::rules::declarative::DeclarativeRule;
use kdoctor::snapshot::ClusterSnapshot;
use kdoctor::{RootCause, eval};

/// Exit codes, stable for CI.
mod exit {
    /// No findings at or above `--fail-on`.
    pub const OK: u8 = 0;
    /// Findings at or above `--fail-on` (or failed required scenarios).
    pub const FINDINGS: u8 = 1;
    /// Usage or runtime error.
    pub const ERROR: u8 = 2;
}

#[derive(Parser)]
#[command(
    name = "kdoctor",
    version,
    about = "Kubernetes/EKS diagnosis: what is wrong, why (with evidence), and how to fix it",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Diagnose a cluster (live) or a fixture snapshot.
    Diagnose(DiagnoseArgs),
    /// Capture a live snapshot to a fixture directory.
    Snapshot(SnapshotArgs),
    /// Explain what a rule checks and how it tells root causes apart.
    Explain {
        rule_id: String,
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// List all rules.
    Rules {
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        #[arg(short, long, value_enum, default_value_t = ListFormat::Table)]
        output: ListFormat,
    },
    /// List the stable root-cause category slugs.
    Categories {
        #[arg(short, long, value_enum, default_value_t = ListFormat::Table)]
        output: ListFormat,
    },
    /// Score kdoctor against the shared scenario catalog.
    Eval {
        /// Path to the `scenarios/` directory.
        #[arg(long, default_value = "scenarios")]
        scenarios: PathBuf,
        /// Exit non-zero if any of these `<category>/<scenario>[/<variant>]` prefixes fail.
        #[arg(long = "require")]
        required: Vec<String>,
        #[arg(short, long, value_enum, default_value_t = ListFormat::Table)]
        output: ListFormat,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ListFormat {
    Table,
    Json,
}

#[derive(Args, Clone)]
struct SourceArgs {
    /// Read a fixture directory (k8s.json, metrics.json, logs.jsonl, aws.json) instead of a live cluster.
    #[arg(short, long, value_name = "DIR")]
    fixture: Option<PathBuf>,
    /// kubeconfig context to use (live mode).
    #[arg(long, conflicts_with = "fixture")]
    context: Option<String>,
    /// Restrict to one namespace (live mode).
    #[arg(short, long)]
    namespace: Option<String>,
    /// Prometheus-compatible base URL for metrics (live mode), e.g. http://localhost:9090.
    #[arg(long, env = "KDOCTOR_PROMETHEUS_URL", conflicts_with = "fixture")]
    prometheus: Option<String>,
    /// PromQL returning request rate with `namespace` plus `service` or `pod` labels
    /// (live mode). Tried before the built-in candidates (http_requests_total,
    /// http_server_requests_seconds_count, http_server_request_duration_seconds_count).
    #[arg(long, env = "KDOCTOR_RPS_QUERY", requires = "prometheus")]
    rps_query: Option<String>,
}

#[derive(Args)]
struct DiagnoseArgs {
    #[command(flatten)]
    source: SourceArgs,
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
    output: OutputFormat,
    /// Exit with code 1 when a finding at or above this severity exists.
    #[arg(long, value_enum, default_value_t = Severity::High)]
    fail_on: Severity,
    /// Hide findings below this severity.
    #[arg(long, value_enum)]
    min_severity: Option<Severity>,
    /// Only report active problems (skip hygiene rules).
    #[arg(long)]
    diagnoses_only: bool,
    /// Only run these rule ids (comma-separated).
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Skip these rule ids (comma-separated).
    #[arg(long, value_delimiter = ',')]
    skip: Vec<String>,
    /// Extra declarative YAML rules.
    #[arg(long, value_name = "DIR")]
    rules_dir: Option<PathBuf>,
    /// Show all evidence and alternatives.
    #[arg(short, long)]
    verbose: bool,
    /// Disable colors (also honors NO_COLOR).
    #[arg(long)]
    no_color: bool,
}

#[derive(Args)]
struct SnapshotArgs {
    #[command(flatten)]
    source: SourceArgs,
    /// Output directory (created if missing).
    #[arg(long)]
    out: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(exit::ERROR)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<u8> {
    match cli.command {
        Command::Diagnose(args) => diagnose(args),
        Command::Snapshot(args) => {
            let snap = load_snapshot(&args.source)?;
            snap.write_dir(&args.out)?;
            eprintln!(
                "wrote {} objects, {} log lines, {} series to {}",
                snap.objects.len(),
                snap.logs.len(),
                snap.metrics.len(),
                args.out.display()
            );
            for w in &snap.warnings {
                eprintln!("warning: {w}");
            }
            Ok(exit::OK)
        }
        Command::Explain { rule_id, rules_dir } => {
            let registry = registry(rules_dir.as_deref())?;
            let rule = registry
                .get(&rule_id)
                .with_context(|| format!("unknown rule `{rule_id}` (see `kdoctor rules`)"))?;
            print!("{}", explain(rule));
            Ok(exit::OK)
        }
        Command::Rules { rules_dir, output } => {
            let registry = registry(rules_dir.as_deref())?;
            match output {
                ListFormat::Json => {
                    let metas: Vec<_> = registry.iter().map(|r| r.meta()).collect();
                    println!("{}", serde_json::to_string_pretty(&metas)?);
                }
                ListFormat::Table => {
                    println!(
                        "{:<32} {:<9} {:<12} {:<10} TITLE",
                        "ID", "KIND", "CATEGORY", "SEVERITY"
                    );
                    for r in registry.iter() {
                        let m = r.meta();
                        println!(
                            "{:<32} {:<9} {:<12} {:<10} {}",
                            m.id,
                            format!("{:?}", m.kind).to_lowercase(),
                            m.category.to_string(),
                            m.severity.to_string(),
                            m.title
                        );
                    }
                }
            }
            Ok(exit::OK)
        }
        Command::Categories { output } => {
            match output {
                ListFormat::Json => {
                    let list: Vec<_> = RootCause::ALL
                        .iter()
                        .map(|rc| {
                            serde_json::json!({
                                "slug": rc.slug(),
                                "group": rc.group(),
                                "description": rc.description(),
                                "aliases": rc.aliases(),
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&list)?);
                }
                ListFormat::Table => {
                    for rc in RootCause::ALL {
                        println!("{:<32} {:<20} {}", rc.slug(), rc.group(), rc.description());
                    }
                }
            }
            Ok(exit::OK)
        }
        Command::Eval {
            scenarios,
            required,
            output,
        } => {
            let variants = eval::discover(&scenarios)
                .with_context(|| format!("reading scenarios from {}", scenarios.display()))?;
            let card = eval::evaluate(&Registry::with_builtins(), &variants);
            match output {
                ListFormat::Json => println!("{}", serde_json::to_string_pretty(&card)?),
                ListFormat::Table => print!("{}", card.render()),
            }
            let failed_required = card
                .results
                .iter()
                .filter(|r| required.iter().any(|p| r.key.starts_with(p.as_str())))
                .filter(|r| !r.outcome.passed())
                .count();
            Ok(if failed_required > 0 {
                exit::FINDINGS
            } else {
                exit::OK
            })
        }
    }
}

fn registry(rules_dir: Option<&Path>) -> anyhow::Result<Registry> {
    let mut registry = Registry::with_builtins();
    if let Some(dir) = rules_dir {
        for rule in DeclarativeRule::load_dir(dir)? {
            registry.try_register(Box::new(rule))?;
        }
    }
    Ok(registry)
}

fn load_snapshot(src: &SourceArgs) -> anyhow::Result<ClusterSnapshot> {
    if let Some(dir) = &src.fixture {
        return ClusterSnapshot::load_dir(dir)
            .with_context(|| format!("loading fixture {}", dir.display()));
    }
    load_live(src)
}

#[cfg(feature = "live")]
fn load_live(src: &SourceArgs) -> anyhow::Result<ClusterSnapshot> {
    kdoctor::live::snapshot(&kdoctor::live::LiveOptions {
        context: src.context.clone(),
        namespace: src.namespace.clone(),
        prometheus: src.prometheus.clone(),
        rps_query: src.rps_query.clone(),
        metrics_window_secs: 3600,
    })
}

#[cfg(not(feature = "live"))]
fn load_live(_src: &SourceArgs) -> anyhow::Result<ClusterSnapshot> {
    bail!(
        "this build has no live cluster support (rebuild with the `live` feature) — use --fixture <DIR>"
    )
}

fn diagnose(args: DiagnoseArgs) -> anyhow::Result<u8> {
    let registry = registry(args.rules_dir.as_deref())?;
    for id in args.only.iter().chain(&args.skip) {
        if registry.get(id).is_none() {
            bail!("unknown rule `{id}` (see `kdoctor rules`)");
        }
    }
    let snapshot = load_snapshot(&args.source)?;
    let report = registry.run(
        &snapshot,
        &RunOptions {
            min_severity: args.min_severity,
            only: args.only,
            skip: args.skip,
            diagnoses_only: args.diagnoses_only,
        },
    );
    let stdout = std::io::stdout();
    let color = !args.no_color && std::env::var_os("NO_COLOR").is_none() && stdout.is_terminal();
    let rendered = report::render(
        &report,
        &registry,
        args.output,
        &TerminalOptions {
            color,
            verbose: args.verbose,
        },
    );
    stdout.lock().write_all(rendered.as_bytes())?;
    Ok(if report.count_at_least(args.fail_on) > 0 {
        exit::FINDINGS
    } else {
        exit::OK
    })
}

fn explain(rule: &dyn kdoctor::Rule) -> String {
    use std::fmt::Write as _;
    let m = rule.meta();
    let mut out = String::new();
    let _ = writeln!(out, "{} — {}", m.id, m.title);
    let _ = writeln!(
        out,
        "severity: {} | category: {} | kind: {}\n",
        m.severity,
        m.category,
        format!("{:?}", m.kind).to_lowercase()
    );
    let _ = writeln!(out, "{}\n", m.description);
    let hypotheses = rule.hypotheses();
    if !hypotheses.is_empty() {
        let _ = writeln!(
            out,
            "Competing root causes (the best-supported one wins, the rest are listed as less likely or ruled out):"
        );
        for h in hypotheses {
            let _ = writeln!(
                out,
                "\n  {}\n    {}\n    looks for: {}",
                h.root_cause,
                h.root_cause.description(),
                h.looks_for
            );
        }
        out.push('\n');
    }
    for d in &m.docs {
        let _ = writeln!(out, "docs: {d}");
    }
    out
}
