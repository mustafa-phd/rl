//! واجهة التدقيق الخلفية (`ex-guard-audit`) لفحص شيفرة Rust 2024 عبر `syn` 2 AST
//! وتصدير التحليل المعجمي وفهرس الرموز (`symbol_index`) وقواعد الأمان وحالات الأنواع
//! لمدقّق المسار (`scripts/verifier/`).

#![forbid(unsafe_code)]

mod cfg_test_spans;
pub mod exercise_inspect;
pub mod ffi_audit;
pub mod json_mini;
pub mod lex_export;
pub mod security_audit;
pub mod symbol_index;
pub mod typestate_audit;

pub use ex_ast_core::{
    FilteredAstView, ParsedSource, SafetyAuditFinding, UnboundedLifetimeFinding,
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_safety_comments_cfg_agnostic, audit_safety_comments_for_parsed,
    audit_unbounded_unsafe_lifetimes, audit_verifier_sealing, check_safety_comments_cfg_agnostic,
    check_safety_comments_for_parsed, check_safety_comments_for_unsafe_blocks,
    check_unbounded_unsafe_lifetimes, check_verifier_sealing,
};
pub use exercise_inspect::{DrillStringCandidate, ExerciseInspection, inspect_exercise_ast};
pub use ffi_audit::{
    ForeignFnInfo, ForeignModSummary, ForeignStaticInfo, audit_foreign_mod_ffi,
    audit_foreign_mod_ffi_with_cfg, inspect_foreign_mods,
};
pub use lex_export::{ExportedCommentSpan, RustLexExport, lex_rust2024_for_export};
pub use security_audit::{
    CrateStringAliasContext, SecurityAuditFinding, audit_anti_golfing, audit_anti_golfing_with_cfg,
    audit_api_guard_calls, audit_api_guard_calls_with_cfg, audit_app_state_and_order_by,
    audit_app_state_and_order_by_with_cfg, audit_auth_extractor_encapsulation,
    audit_auth_extractor_encapsulation_with_cfg, audit_blocking_in_async,
    audit_canonical_ed25519_key, audit_canonical_ed25519_key_with_cfg, audit_constant_time_helpers,
    audit_constant_time_helpers_with_cfg, audit_contains_key_before_insert,
    audit_contains_key_before_insert_with_cfg, audit_discarded_audit_log,
    audit_ebpf_unchecked_data_add, audit_ebpf_unchecked_data_add_with_cfg,
    audit_extern_c_requires_catch_unwind, audit_extern_c_requires_catch_unwind_with_cfg,
    audit_from_request_parts_raw_headers, audit_from_request_parts_raw_headers_with_cfg,
    audit_invariant_zeroize_guard, audit_invariant_zeroize_guard_with_context, audit_jwt_claims,
    audit_jwt_claims_with_cfg, audit_level11_empty_signer, audit_level11_slsa_gate,
    audit_level11_traceparent, audit_level11_vault_xor, audit_mac_verifier_ct,
    audit_mac_verifier_ct_with_cfg, audit_newtype_privacy, audit_newtype_privacy_with_cfg,
    audit_primitive_policy_enums, audit_primitive_policy_enums_with_cfg, audit_prod_panics,
    audit_prod_panics_with_cfg, audit_provenance_structs, audit_provenance_structs_with_cfg,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline,
    audit_safe_unsafe_fn_trampoline_with_cfg, audit_session_auth_drift,
    audit_session_auth_drift_with_cfg, audit_stack_buf_zeroize, audit_stack_buf_zeroize_with_cfg,
    audit_token_issuer_secret, audit_token_issuer_secret_with_context,
    audit_token_issuer_secret_with_context_and_cfg, audit_ttl_store_hygiene,
    audit_ttl_store_hygiene_with_cfg, audit_typestate_builder_option,
    audit_typestate_builder_option_with_cfg,
};
pub use symbol_index::{
    ConstSymbol, CrateAttrs, EnumSymbol, FnSymbol, ImplSymbol, MacroSymbol, ModSymbol,
    StructFieldSymbol, StructSymbol, SymbolIndex, TraitSymbol, TypeAliasSymbol, UseSymbol,
    extract_symbol_index,
};
pub use typestate_audit::{
    CrateTypestateContext, TypestateAuditFinding, TypestateAuditKind, audit_transport_typestate,
    audit_transport_typestate_with_cfg, audit_typestate, audit_typestate_with_context,
    audit_typestate_with_context_and_cfg,
};
