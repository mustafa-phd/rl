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
mod cfg_test_spans;
pub mod contract;
pub mod drills;
pub mod exercise_inspect;
pub mod json_mini;
pub mod lex_export;
pub mod lifetime_audit;
pub mod mmio_guard;
pub mod safety;
pub mod security_audit;
pub mod streaming;
pub mod symbol_index;
pub mod typestate_audit;
pub mod verifier_audit;

pub use ast::{FilteredAstView, FnBody, ImplQuery, ParsedBlock, ParsedSource};
pub use contract::{DrillContract, assert_guard_rejects_bypasses};
pub use drills::{DrillSpec, DrillSuite, contract_backed_source_guard};
pub use exercise_inspect::{DrillStringCandidate, ExerciseInspection, inspect_exercise_ast};
pub use lex_export::{ExportedCommentSpan, RustLexExport, lex_rust2024_for_export};
pub use lifetime_audit::{
    UnboundedLifetimeFinding, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};
pub use mmio_guard::{verify_volatile_read_write_guard, verify_volatile_wait_ready_guard};
pub use safety::{
    SafetyAuditFinding, audit_safety_comments_cfg_agnostic, audit_safety_comments_for_parsed,
    check_safety_comments_cfg_agnostic, check_safety_comments_for_parsed,
    check_safety_comments_for_unsafe_blocks,
};
pub use security_audit::{
    SecurityAuditFinding, audit_app_state_and_order_by, audit_auth_extractor_encapsulation,
    audit_blocking_in_async, audit_constant_time_helpers, audit_from_request_parts_raw_headers,
    audit_invariant_zeroize_guard, audit_jwt_claims, audit_primitive_policy_enums,
    audit_prod_panics, audit_provenance_structs, audit_session_auth_drift, audit_stack_buf_zeroize,
    audit_token_issuer_secret, audit_ttl_store_hygiene, audit_typestate_builder_option,
};
pub use streaming::{
    ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress, StreamingStats,
    StreamingViolation,
};
pub use symbol_index::{
    ConstSymbol, CrateAttrs, EnumSymbol, FnSymbol, ImplSymbol, MacroSymbol, ModSymbol,
    StructFieldSymbol, StructSymbol, SymbolIndex, TraitSymbol, TypeAliasSymbol, UseSymbol,
    extract_symbol_index,
};
pub use typestate_audit::{
    CrateTypestateContext, TypestateAuditFinding, TypestateAuditKind, audit_typestate,
    audit_typestate_with_context,
};
pub use verifier_audit::{
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_verifier_sealing, check_verifier_sealing,
};
