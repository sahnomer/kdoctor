//! Rule engine: the finding model shared by every rule.

pub mod finding;

pub use finding::{
    Alternative, Category, Confidence, Evidence, EvidenceSource, Finding, FindingKind, ResourceRef,
    Severity,
};
