//! Built-in rules.
//!
//! Diagnostic rules are [`DifferentialRule`](crate::engine::DifferentialRule)s:
//! one symptom detector plus competing hypotheses.

pub mod common;

use crate::engine::Registry;

/// Registers every built-in rule, diagnostics first.
pub fn register_builtins(_registry: &mut Registry) {}
