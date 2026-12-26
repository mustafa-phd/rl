//! حزمة التحقق البنيوي (`syn` 2 AST) ومشغّل التدريبات الموحّد (`DrillSuite`)
//! لمساحة عمل المختبرات العملية (`exercises/`).
//!
//! تُضاف هذه الحزمة حصريًا تحت `[dev-dependencies]` حتى تبقى جميع مختبرات المتعلّم
//! بصفر تبعيات خارجية وقت التشغيل، وتظل `ex-10-nostd-mmio` قابلة للبناء تحت
//! `#![cfg_attr(not(test), no_std)]`.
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

pub mod ast;
pub mod contract;
pub mod drills;
#[doc(hidden)]
pub mod hygiene_test_support;
pub mod lifetime_audit;
pub mod mmio_guard;
pub mod safety;
#[doc(hidden)]
pub mod shared;
pub mod streaming;
pub mod verifier_audit;

pub use ast::{FilteredAstView, FnBody, ImplQuery, ParsedBlock, ParsedSource};
pub use contract::{
    BypassCase, BypassMutator, DrillContract, assert_guard_rejects_bypasses,
    mutate_inject_unsafe_helper, mutate_prepend_decoy, mutate_pub_crate_field, mutate_pub_field,
    mutate_pub_sealed_mod,
};
pub use drills::{DrillSpec, DrillSuite, contract_backed_source_guard};
pub use lifetime_audit::{
    UnboundedLifetimeFinding, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};
pub use mmio_guard::{verify_volatile_read_write_guard, verify_volatile_wait_ready_guard};
pub use safety::{
    SafetyAuditFinding, audit_safety_comments_cfg_agnostic, audit_safety_comments_for_parsed,
    check_safety_comments_cfg_agnostic, check_safety_comments_for_parsed,
    check_safety_comments_for_unsafe_blocks,
};
pub use streaming::{
    ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress, StreamingStats,
    StreamingViolation,
};
pub use verifier_audit::{
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_verifier_sealing, check_verifier_sealing,
};
