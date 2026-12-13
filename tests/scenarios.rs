//! Scenario harness: runs kdoctor against every `scenarios/**/fixtures/<variant>`
//! whose `scenario.yaml` lists `kdoctor` as a consumer, prints a scorecard and
//! asserts on the variants kdoctor is expected to solve.
//!
//! Variants are discovered at runtime, so scenarios added later by other tools
//! are scored automatically. A variant whose expected category kdoctor does not
//! know passes only when kdoctor abstains (no diagnosis / `undetermined`); it
//! never crashes the harness.
//!
//! Override the location with `KDOCTOR_SCENARIOS_DIR`.

use std::path::PathBuf;

use kdoctor::Registry;
use kdoctor::eval::{self, Outcome};

/// Prefixes of variants that must pass. Everything else is reported only.
const REQUIRED: &[&str] = &[
    "kubernetes/service-unreachable/",
    "aws/irsa-access-denied/",
    "kubernetes/pod-oomkilled/",
    "kubernetes/pods-pending/",
    "kubernetes/crashloop-startup/",
    "kubernetes/latency-cpu-throttling/",
    "kubernetes/restart-storm-dependency/",
    "kubernetes/drain-blocked/",
    "kubernetes/dns-latency/",
];

fn scenarios_dir() -> PathBuf {
    std::env::var_os("KDOCTOR_SCENARIOS_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios"),
        PathBuf::from,
    )
}

#[test]
fn scenario_scorecard() {
    let root = scenarios_dir();
    if !root.is_dir() {
        eprintln!("no scenarios directory at {}; skipping", root.display());
        return;
    }
    let variants = eval::discover(&root).expect("discover scenarios");
    let card = eval::evaluate(&Registry::with_builtins(), &variants);
    println!("\n{}", card.render());

    // Nothing may error out, whatever its status.
    let errors: Vec<_> = card
        .results
        .iter()
        .filter(|r| matches!(r.outcome, Outcome::Error { .. }))
        .map(|r| format!("{}: {:?}", r.key, r.outcome))
        .collect();
    assert!(
        errors.is_empty(),
        "variants errored:\n{}",
        errors.join("\n")
    );

    let mut failures = Vec::new();
    for prefix in REQUIRED {
        let matching: Vec<_> = card
            .results
            .iter()
            .filter(|r| r.key.starts_with(prefix))
            .collect();
        assert!(
            !matching.is_empty(),
            "no scenario variants found for `{prefix}`"
        );
        failures.extend(
            matching
                .into_iter()
                .filter(|r| !r.outcome.passed())
                .map(|r| format!("{}: expected {:?}, {:?}", r.key, r.expected, r.outcome)),
        );
    }
    assert!(
        failures.is_empty(),
        "required variants failed:\n{}",
        failures.join("\n")
    );
}
