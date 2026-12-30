//! واجهة التدقيق الخلفية (`ex-guard-audit`) لفحص شيفرة Rust 2024 عبر `syn` 2 AST
//! وتصدير التحليل المعجمي وفهرس الرموز (`symbol_index`) وقواعد الأمان وحالات الأنواع
//! لمدقّق المسار (`scripts/verifier/`) وميزات التدقيق الاختيارية لـ `ex-guard-kit`.

#![forbid(unsafe_code)]

pub mod audit_context;
mod cfg_test_spans;
pub mod exercise_inspect;
pub mod ffi_audit;
pub mod json_mini;
pub mod lex_export;
pub mod lifetime_audit;
pub mod safety;
pub mod secret_taxonomy;
pub mod security;
pub mod security_audit;
pub mod self_audit;
pub mod symbol_index;
pub mod typestate_audit;
pub mod verifier_audit;

pub use audit_context::{AuditContext, AuditRule, CfgTestPolicy, CrateAuditContext, FnAuditRule};
pub use ex_ast_core::{FilteredAstView, ParsedSource};
pub use exercise_inspect::{DrillStringCandidate, ExerciseInspection, inspect_exercise_ast};
pub use ffi_audit::{
    ForeignFnInfo, ForeignModSummary, ForeignStaticInfo, audit_foreign_mod_ffi,
    inspect_foreign_mods,
};
pub use lex_export::{ExportedCommentSpan, RustLexExport, lex_rust2024_for_export};
pub use lifetime_audit::{
    UnboundedLifetimeFinding, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};
pub use safety::{
    SAFE_UNSAFE_FN_TRAMPOLINE_TAG, SafetyAuditFinding, audit_safe_unsafe_fn_trampolines_for_parsed,
    audit_safety_comments_cfg_agnostic, audit_safety_comments_for_parsed, audit_safety_rule,
    check_safe_unsafe_fn_trampolines, check_safety_comments_cfg_agnostic,
    check_safety_comments_for_parsed, check_safety_comments_for_unsafe_blocks,
};
pub use security_audit::{
    CrateStringAliasContext, SecurityAuditFinding, audit_anti_golfing, audit_api_guard_calls,
    audit_app_state_and_order_by, audit_auth_extractor_encapsulation, audit_blocking_in_async,
    audit_canonical_ed25519_key, audit_constant_time_helpers, audit_contains_key_before_insert,
    audit_discarded_audit_log, audit_ebpf_unchecked_data_add, audit_extern_c_requires_catch_unwind,
    audit_from_request_parts_raw_headers, audit_generic_zeroize_on_drop,
    audit_invariant_zeroize_guard, audit_jwt_claims, audit_level11_empty_signer,
    audit_level11_slsa_gate, audit_level11_traceparent, audit_level11_vault_xor,
    audit_mac_verifier_ct, audit_newtype_privacy, audit_primitive_policy_enums,
    audit_primitives_boilerplate, audit_prod_panics, audit_provenance_structs,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline, audit_session_auth_drift,
    audit_stack_buf_zeroize, audit_token_issuer_secret, audit_ttl_store_hygiene,
    audit_typestate_builder_option,
};
pub use self_audit::{
    ALLOWED_AST_CORE_MODULES, audit_ast_core_pure_kernel, audit_no_with_cfg_wrappers,
};
pub use symbol_index::{
    ConstSymbol, CrateAttrs, EnumSymbol, FnSymbol, ImplSymbol, MacroSymbol, ModSymbol,
    StructFieldSymbol, StructSymbol, SymbolIndex, TraitSymbol, TypeAliasSymbol, UseSymbol,
    extract_symbol_index,
};
pub use typestate_audit::{
    CrateTypestateContext, TypestateAuditFinding, TypestateAuditKind, audit_transport_typestate,
    audit_typestate, audit_typestate_rule,
};
pub use verifier_audit::{
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_verifier_sealing, check_verifier_sealing,
};
