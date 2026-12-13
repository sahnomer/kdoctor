//! Built-in rules.
//!
//! Diagnostic rules are [`DifferentialRule`](crate::engine::DifferentialRule)s:
//! one symptom detector plus competing hypotheses.

pub mod common;
pub mod crashloop;
pub mod oom;

use crate::engine::Registry;

/// Registers every built-in rule, diagnostics first.
pub fn register_builtins(registry: &mut Registry) {
    registry
        .register(oom::rule())
        .register(crashloop::rule());
}
