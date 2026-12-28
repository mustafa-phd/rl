//! نواة تحليل شجرة الصياغة المجردة (`syn` 2 AST) والتدقيق المشترك لمساحة عمل المختبرات (`exercises/`).
//!
//! توفّر هذه الحزمة واجهة عامة صريحة ومطبّعة (خالية من `#[doc(hidden)]`) تتشاركها:
//! - `ex-guard-kit` (مشغّل تدريبات المتعلّم وبوابات العقود الاختيارية بالميزات)
//! - `ex-guard-audit` (أداة التدقيق البنيوي والأمني على مستوى المستودع)

#![forbid(unsafe_code)]

pub mod ast;
pub mod index;
#[cfg(feature = "lifetime-audit")]
pub mod lifetime_audit;
#[cfg(feature = "safety")]
pub mod safety;
pub mod secret_taxonomy;
pub mod security;
pub mod shared;
#[cfg(feature = "verifier-audit")]
pub mod verifier_audit;

pub use ast::{FilteredAstView, FnBody, ImplQuery, ParsedBlock, ParsedSource};
pub use index::{ExpandedFileIndex, UseAliasTable};
#[cfg(feature = "lifetime-audit")]
pub use lifetime_audit::{
    UnboundedLifetimeFinding, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};
#[cfg(feature = "safety")]
pub use safety::{
    SAFE_UNSAFE_FN_TRAMPOLINE_TAG, SafetyAuditFinding, audit_safe_unsafe_fn_trampolines_for_parsed,
    audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg, audit_safety_comments_cfg_agnostic,
    audit_safety_comments_for_parsed, check_safe_unsafe_fn_trampolines,
    check_safety_comments_cfg_agnostic, check_safety_comments_for_parsed,
    check_safety_comments_for_unsafe_blocks,
};
#[cfg(feature = "verifier-audit")]
pub use verifier_audit::{
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_verifier_sealing, check_verifier_sealing,
};
