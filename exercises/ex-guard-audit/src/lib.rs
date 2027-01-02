//! واجهة التدقيق الخلفية (`ex-guard-audit`) لفحص شيفرة Rust 2024 عبر `syn` 2 AST
//! وتصدير التحليل المعجمي وفهرس الرموز (`symbol_index`) وقواعد الأمان وحالات الأنواع
//! لمدقّق المسار (`scripts/verifier/`) وميزات التدقيق الاختيارية لـ `ex-guard-kit`.

#![forbid(unsafe_code)]

#[cfg(any(feature = "safety", feature = "cli"))]
pub mod audit_context;
#[cfg(feature = "cli")]
pub mod batch_render;
#[cfg(feature = "cli")]
mod cfg_test_spans;
#[cfg(feature = "cli")]
pub mod exercise_inspect;
#[cfg(feature = "cli")]
pub mod ffi_audit;
#[cfg(feature = "cli")]
pub mod json_mini;
#[cfg(feature = "cli")]
pub mod lex_export;
#[cfg(feature = "lifetime-audit")]
pub mod lifetime_audit;
#[cfg(feature = "safety")]
pub mod safety;
#[cfg(any(feature = "verifier-audit", feature = "cli"))]
pub mod secret_taxonomy;
#[cfg(any(feature = "safety", feature = "verifier-audit", feature = "cli"))]
pub mod security;
#[cfg(feature = "cli")]
pub mod security_audit;
#[cfg(feature = "cli")]
pub mod self_audit;
#[cfg(feature = "cli")]
pub mod symbol_index;
#[cfg(feature = "cli")]
pub mod typestate_audit;
#[cfg(feature = "verifier-audit")]
pub mod verifier_audit;

#[cfg(any(feature = "safety", feature = "cli"))]
pub use audit_context::CfgTestPolicy;
#[cfg(feature = "cli")]
pub use audit_context::{
    AstPassCrateContext, AstPassKind, AstPassRule, AstPassSession, AstScopeKind, AuditContext,
    AuditRule, ContextPassRule, CrateAuditContext, ExpandedItemPassRule, FnAuditRule,
    run_ast_pass_rules,
};
pub use ex_ast_core::{FilteredAstView, ParsedSource};
#[cfg(feature = "cli")]
pub use exercise_inspect::{DrillStringCandidate, ExerciseInspection, inspect_exercise_ast};
#[cfg(feature = "cli")]
pub use ffi_audit::{
    ForeignFnInfo, ForeignModSummary, ForeignStaticInfo, audit_foreign_mod_ffi,
    inspect_foreign_mods,
};
#[cfg(feature = "cli")]
pub use lex_export::{ExportedCommentSpan, RustLexExport, lex_rust2024_for_export};
#[cfg(feature = "lifetime-audit")]
pub use lifetime_audit::{
    UnboundedLifetimeFinding, audit_unbounded_unsafe_lifetimes, check_unbounded_unsafe_lifetimes,
};
#[cfg(feature = "cli")]
pub use safety::audit_safety_rule;
#[cfg(feature = "safety")]
pub use safety::{
    MISSING_SAFETY_DOC_TAG, SAFE_UNSAFE_FN_TRAMPOLINE_TAG, SafetyAuditFinding,
    audit_missing_safety_docs_for_parsed, audit_safe_unsafe_fn_trampolines_for_parsed,
    audit_safety_comments_cfg_agnostic, audit_safety_comments_for_parsed,
    check_missing_safety_docs, check_missing_safety_docs_for_parsed,
    check_safe_unsafe_fn_trampolines, check_safety_comments_cfg_agnostic,
    check_safety_comments_for_parsed, check_safety_comments_for_unsafe_blocks,
};
#[cfg(feature = "cli")]
pub use security_audit::{
    API_GUARD_CALLS_RULE, APP_STATE_AND_ORDER_BY_RULE, AntiGolfingRule, AuthBoundaryRule,
    BLOCKING_IN_ASYNC_RULE, CANONICAL_ED25519_KEY_RULE, CONSTANT_TIME_HELPERS_RULE,
    CONTAINS_KEY_BEFORE_INSERT_RULE, CTOR_SAFETY_RULE, CrateStringAliasContext, CspPolicyRule,
    DISCARDED_AUDIT_LOG_RULE, EbpfUncheckedDataAddRule, ExternCCatchUnwindRule,
    FROM_REQUEST_PARTS_RAW_HEADERS_RULE, FailClosedClockRule, FindingSink, FnLengthBudgetRule,
    GENERIC_ZEROIZE_ON_DROP_RULE, GuardHygieneExtraRule, HardcodedPastAndRouterRule,
    INVARIANT_ZEROIZE_GUARD_RULE, LEVEL11_EMPTY_SIGNER_RULE, LEVEL11_SLSA_GATE_RULE,
    LEVEL11_TRACEPARENT_RULE, LEVEL11_VAULT_XOR_RULE, LevelHygieneRule, MAC_VERIFIER_CT_RULE,
    MonotonicCounterRule, MonotonicReplayRule, NEWTYPE_PRIVACY_RULE, NonCloneSecretRule,
    PRIMITIVES_BOILERPLATE_RULE, PROD_PANICS_RULE, PanicLintSuppressionRule, ParityAndBoundsRule,
    PlaintextAndSsrfRule, PoisonedLockGuardRule, PrimitiveFacadeRule, PrimitivePolicyEnumsRule,
    SAFE_RAW_PTR_WRITE_RULE, STACK_BUF_ZEROIZE_RULE, SecurityAuditFinding, SecurityDriftRule,
    TOKEN_ISSUER_SECRET_RULE, TTL_STORE_HYGIENE_RULE, TtlAndCookieExtraRule,
    TypestateBuilderOptionRule, audit_anti_golfing, audit_api_guard_calls,
    audit_app_state_and_order_by, audit_auth_boundary, audit_auth_extractor_encapsulation,
    audit_blocking_in_async, audit_canonical_ed25519_key, audit_constant_time_helpers,
    audit_contains_key_before_insert, audit_csp_policy, audit_ctor_safety,
    audit_discarded_audit_log, audit_ebpf_unchecked_data_add, audit_extern_c_requires_catch_unwind,
    audit_fail_closed_clock, audit_fn_length_budget, audit_from_request_parts_raw_headers,
    audit_generic_zeroize_on_drop, audit_guard_hygiene_extra, audit_hardcoded_past_and_router,
    audit_invariant_zeroize_guard, audit_jwt_claims, audit_level_hygiene,
    audit_level11_empty_signer, audit_level11_slsa_gate, audit_level11_traceparent,
    audit_level11_vault_xor, audit_mac_verifier_ct, audit_monotonic_counter_arithmetic,
    audit_monotonic_replay, audit_newtype_privacy, audit_non_clone_secret,
    audit_panic_lint_suppression, audit_parity_and_bounds, audit_plaintext_and_ssrf,
    audit_poisoned_lock_guard, audit_primitive_facade, audit_primitive_policy_enums,
    audit_primitives_boilerplate, audit_prod_panics, audit_provenance_structs,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline, audit_security_drift,
    audit_session_auth_drift, audit_stack_buf_zeroize, audit_token_issuer_secret,
    audit_ttl_and_cookie_extra, audit_ttl_store_hygiene, audit_typestate_builder_option,
    audit_unbounded_capacity,
};
#[cfg(feature = "cli")]
pub use self_audit::{
    ALLOWED_AST_CORE_MODULES, audit_ast_core_pure_kernel, audit_no_legacy_rule_or_raw_parse_body,
    audit_no_raw_ident_attr_bypasses, audit_no_with_cfg_wrappers,
};
#[cfg(feature = "cli")]
pub use symbol_index::{
    ConstSymbol, CrateAttrs, EnumSymbol, FnSymbol, ImplSymbol, MacroSymbol, ModSymbol,
    StructFieldSymbol, StructSymbol, SymbolIndex, TraitSymbol, TypeAliasSymbol, UseSymbol,
    extract_symbol_index,
};
#[cfg(feature = "cli")]
pub use typestate_audit::{
    CrateTypestateContext, TYPESTATE_RULE, TypestateAuditFinding, TypestateAuditKind,
    audit_transport_typestate, audit_typestate, audit_typestate_extra, audit_typestate_rule,
};
#[cfg(feature = "verifier-audit")]
pub use verifier_audit::{
    VerifierAuditFinding, VerifierAuditKind, audit_filtered_verifiers, audit_parsed_verifiers,
    audit_verifier_sealing, check_verifier_sealing,
};
