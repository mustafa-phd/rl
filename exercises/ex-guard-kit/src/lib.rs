//! حزمة مشغّل التدريبات الموحّد (`DrillSuite`) وعقود التحقق (`DrillContract`)
//! لمساحة عمل المختبرات العملية (`exercises/`).
//!
//! تعتمد هذه الحزمة على النواة المشتركة `ex-ast-core` وتُفعِّل وحدات النطاق المتخصصة
//! (`mmio-guard`, `streaming`, `safety`, `lifetime-audit`, `taint`) اختياريًا عبر ميزات Cargo
//! حتى تبني كل حزمة تمرين الوحدات التي تستدعيها فعليًا فقط.
//!
//! # مثال سريع
//!
//! ```
//! use ex_guard_kit::ParsedSource;
//!
//! let src = r#"
//! // تعليق يحتوي clone() لا يُحتسب
//! pub fn compute(x: u32) -> u32 {
//!     let _s = c"clone()";
//!     x.wrapping_add(1)
//! }
//! "#;
//!
//! let parsed = ParsedSource::parse(src).expect("valid Rust 2024 source");
//! let body = parsed.fn_body("compute").expect("compute fn");
//! assert!(!body.contains_call("clone"));
//! assert!(body.contains_call("wrapping_add"));
//! ```

#![forbid(unsafe_code)]

pub mod contract;
pub mod drills;
#[cfg(feature = "mmio-guard")]
pub mod mmio_guard;
pub mod presets;
#[cfg(feature = "taint")]
pub mod reachability;
#[cfg(feature = "streaming")]
pub mod streaming;
#[cfg(feature = "taint")]
mod symbol_shadow;

pub use ex_ast_core::ast;
#[cfg(feature = "lifetime-audit")]
pub use ex_guard_audit::lifetime_audit;
#[cfg(feature = "safety")]
pub use ex_guard_audit::safety;
#[cfg(feature = "verifier-audit")]
pub use ex_guard_audit::verifier_audit;

#[cfg(feature = "taint")]
pub use contract::TaintedCtRuleInput;
pub use contract::{
    BypassCase, BypassMutator, DrillContract, assert_guard_rejects_bypasses,
    mutate_inject_unsafe_helper, mutate_prepend_decoy, mutate_pub_crate_field, mutate_pub_field,
    mutate_pub_sealed_mod,
};
pub use drills::{CompileErrorInFnSpec, DrillSpec, DrillSuite, contract_backed_source_guard};
pub use ex_ast_core::{FilteredAstView, FnBody, ImplQuery, ParsedBlock, ParsedSource};
#[cfg(feature = "safety")]
pub use ex_guard_audit::{
    MISSING_SAFETY_DOC_TAG, SafetyAuditFinding, audit_missing_safety_docs_for_parsed,
    audit_safety_comments_cfg_agnostic, audit_safety_comments_for_parsed,
    check_missing_safety_docs, check_missing_safety_docs_for_parsed,
    check_safety_comments_cfg_agnostic, check_safety_comments_for_parsed,
    check_safety_comments_for_unsafe_blocks,
};
#[cfg(feature = "lifetime-audit")]
pub use ex_guard_audit::{
    UnboundedLifetimeFinding, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};
#[cfg(feature = "verifier-audit")]
pub use ex_guard_audit::{
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_verifier_sealing, check_verifier_sealing,
};
#[cfg(feature = "mmio-guard")]
pub use mmio_guard::{verify_volatile_read_write_guard, verify_volatile_wait_ready_guard};
pub use presets::{
    DEFAULT_TRAIT_PATH, ExternalCompileFailSpec, LINEAR_FORBIDDEN_TRAITS, LibDrillSpec,
    SealedTypestateWitnessSpec,
};
#[cfg(feature = "taint")]
pub use reachability::{
    count_reachable_calls_in_source, reachable_callable_bodies, reachable_local_helper_bodies,
    reachable_private_helper_bodies,
};
#[cfg(feature = "streaming")]
pub use streaming::{
    ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress, StreamingStats,
    StreamingViolation,
};
