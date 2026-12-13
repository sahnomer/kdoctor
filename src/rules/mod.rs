//! Built-in rules.
//!
//! Diagnostic rules are [`DifferentialRule`](crate::engine::DifferentialRule)s:
//! one symptom detector plus competing hypotheses. Hygiene rules are plain
//! [`Rule`](crate::engine::Rule)s or declarative YAML ([`declarative`]).

pub mod common;
pub mod cpu_throttling;
pub mod crashloop;
pub mod declarative;
pub mod dns;
pub mod drain;
pub mod hygiene;
pub mod image_pull;
pub mod irsa;
pub mod oom;
pub mod pending;
pub mod service;

use crate::engine::Registry;

/// Registers every built-in rule, diagnostics first.
pub fn register_builtins(registry: &mut Registry) {
    registry
        .register(oom::rule())
        .register(crashloop::rule())
        .register(pending::rule())
        .register(image_pull::rule())
        .register(service::rule())
        .register(irsa::rule())
        .register(drain::rule())
        .register(cpu_throttling::rule())
        .register(dns::rule())
        .register(hygiene::MissingResources::new())
        .register(hygiene::MissingProbes::new())
        .register(hygiene::MutableImageTag::new())
        .register(hygiene::SingleReplicaNoPdb::new())
        .register(hygiene::WildcardToleration::new())
        .register(hygiene::DeprecatedApi::new());
    for rule in declarative::DeclarativeRule::builtins() {
        registry.register(rule);
    }
}
