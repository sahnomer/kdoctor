//! End-to-end CLI tests against the bundled scenario fixtures.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn kdoctor(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kdoctor"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run kdoctor")
}

fn fixture(rel: &str) -> Option<String> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios")
        .join(rel);
    p.is_dir().then(|| p.display().to_string())
}

const LEAK: &str = "kubernetes/pod-oomkilled/fixtures/memory-leak";
const LIMIT: &str = "kubernetes/pod-oomkilled/fixtures/limit-too-low";
const SELECTOR: &str = "kubernetes/service-unreachable/fixtures/selector-mismatch";

#[test]
fn json_output_ranks_the_root_cause_first() {
    let Some(dir) = fixture(LEAK) else { return };
    let out = kdoctor(&["diagnose", "-f", &dir, "-o", "json"]);
    assert_eq!(out.status.code(), Some(1), "high finding => exit 1");
    let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let top = &report["findings"][0];
    assert_eq!(top["root_cause"], "application-memory-leak");
    assert_eq!(top["kind"], "diagnosis");
    assert!(top["evidence"].as_array().is_some_and(|e| !e.is_empty()));
}

#[test]
fn fail_on_controls_the_exit_code() {
    let Some(dir) = fixture(LEAK) else { return };
    let out = kdoctor(&[
        "diagnose",
        "-f",
        &dir,
        "-o",
        "json",
        "--fail-on",
        "critical",
    ]);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn sarif_output_is_valid_2_1_0() {
    let Some(dir) = fixture(SELECTOR) else { return };
    let out = kdoctor(&["diagnose", "-f", &dir, "-o", "sarif"]);
    let sarif: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert!(results.iter().any(|r| r["ruleId"] == "service-unreachable"));
}

#[test]
fn markdown_output_has_headline() {
    let Some(dir) = fixture(SELECTOR) else { return };
    let out = kdoctor(&["diagnose", "-f", &dir, "-o", "markdown"]);
    let md = String::from_utf8(out.stdout).unwrap();
    assert!(md.contains("service-selector-mismatch"), "{md}");
}

#[test]
fn explain_known_and_unknown_rules() {
    let out = kdoctor(&["explain", "oom-killed"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("application-memory-leak"), "{text}");

    let out = kdoctor(&["explain", "no-such-rule"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn snapshot_round_trips_through_fixture_format() {
    let Some(dir) = fixture(SELECTOR) else { return };
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("snap");
    let out = kdoctor(&["snapshot", "-f", &dir, "--out", out_dir.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = kdoctor(&["diagnose", "-f", out_dir.to_str().unwrap(), "-o", "json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["findings"][0]["root_cause"],
        "service-selector-mismatch"
    );
}

#[test]
fn categories_lists_documented_slugs() {
    let out = kdoctor(&["categories", "-o", "json"]);
    let cats: Value = serde_json::from_slice(&out.stdout).unwrap();
    let slugs: Vec<&str> = cats
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["slug"].as_str())
        .collect();
    assert!(slugs.contains(&"irsa-trust-policy-mismatch"));
    assert!(slugs.contains(&"networkpolicy-deny"));
}

#[test]
fn a_hypothesis_with_support_left_is_not_called_ruled_out() {
    let Some(dir) = fixture(LIMIT) else { return };
    for (format, less_likely, ruled_out) in [
        ("pretty", "less likely:", "ruled out:"),
        ("markdown", "**Less likely**", "**Ruled out**"),
    ] {
        let out = kdoctor(&["diagnose", "-f", &dir, "-o", format]);
        let text = String::from_utf8(out.stdout).unwrap();
        let (before, excluded) = text.split_once(ruled_out).expect("ruled out section");
        let (_, possible) = before.split_once(less_likely).expect("less likely section");
        assert!(possible.contains("application-memory-leak"), "{text}");
        assert!(excluded.contains("traffic-spike"), "{text}");
        assert!(!excluded.contains("application-memory-leak"), "{text}");
    }
}
