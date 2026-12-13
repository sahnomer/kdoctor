//! # kdoctor
//!
//! Kubernetes/EKS diagnosis engine. kdoctor turns a [`snapshot::ClusterSnapshot`]
//! (from a live cluster or an offline fixture) into ranked [`engine::Finding`]s
//! that say *what* is wrong, *why* (with evidence and the alternatives that were
//! ruled out) and *how to fix it*.
//!
//! The core idea is **one symptom, many root causes**: a
//! [`engine::DifferentialRule`] couples a symptom detector with pluggable
//! [`engine::Hypothesis`] implementations that compete on evidence.

pub mod analysis;
pub mod categories;
pub mod engine;
pub mod eval;
#[cfg(feature = "live")]
pub mod live;
pub mod report;
pub mod rules;
pub mod snapshot;

pub use categories::RootCause;
pub use engine::{Finding, Registry, Report, Rule, RunOptions, Severity};
pub use snapshot::ClusterSnapshot;
