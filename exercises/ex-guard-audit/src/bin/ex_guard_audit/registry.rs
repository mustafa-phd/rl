//! السجل التصريحي الموحّد لجميع فحوصات AST في `ex-guard-audit`.
//!
//! يوحّد هذا السجل جميع القواعد عبر السمة [`AuditRule`] والسياق [`AuditContext`]
//! في مصدر حقيقة واحد خالٍ من أغلفة `*_with_cfg` المكرّرة.

use std::borrow::Cow;

use ex_ast_core::ExpandedFileIndex;
use ex_guard_audit::{
    AstPassRule, AuditContext, AuditRule, AuthBoundaryRule, FnAuditRule, FnLengthBudgetRule,
    GuardHygieneExtraRule, ParityAndBoundsRule, ParsedSource, PlaintextAndSsrfRule,
    SecurityAuditFinding, VerifierAuditKind, audit_anti_golfing, audit_api_guard_calls,
    audit_app_state_and_order_by, audit_auth_extractor_encapsulation, audit_blocking_in_async,
    audit_canonical_ed25519_key, audit_constant_time_helpers, audit_contains_key_before_insert,
    audit_csp_policy, audit_ctor_safety, audit_discarded_audit_log, audit_ebpf_unchecked_data_add,
    audit_extern_c_requires_catch_unwind, audit_fail_closed_clock, audit_filtered_verifiers,
    audit_foreign_mod_ffi, audit_from_request_parts_raw_headers, audit_generic_zeroize_on_drop,
    audit_hardcoded_past_and_router, audit_invariant_zeroize_guard, audit_jwt_claims,
    audit_level_hygiene, audit_level11_empty_signer, audit_level11_slsa_gate,
    audit_level11_traceparent, audit_level11_vault_xor, audit_mac_verifier_ct,
    audit_monotonic_replay, audit_newtype_privacy, audit_non_clone_secret,
    audit_poisoned_lock_guard, audit_primitive_facade, audit_primitive_policy_enums,
    audit_primitives_boilerplate, audit_prod_panics, audit_provenance_structs,
    audit_safe_raw_ptr_write, audit_safe_unsafe_fn_trampoline, audit_safety_rule,
    audit_security_drift, audit_session_auth_drift, audit_stack_buf_zeroize,
    audit_token_issuer_secret, audit_transport_typestate, audit_ttl_and_cookie_extra,
    audit_ttl_store_hygiene, audit_typestate_builder_option, audit_typestate_extra,
    audit_typestate_rule, audit_unbounded_capacity,
};

use super::{CrateAuditContexts, JsonFinding, PreparedRequest};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CrateContextKind {
    None,
    Typestate,
    StringAliases,
}

pub(super) struct AuditRunContext<'req, 'a> {
    pub(super) item: &'req PreparedRequest<'a>,
    #[allow(dead_code)]
    pub(super) effective_src: &'req str,
    pub(super) line_offset: usize,
    pub(super) parsed: &'req ParsedSource,
    #[allow(dead_code)]
    pub(super) crate_contexts: &'req CrateAuditContexts<'a>,
}

impl<'req> AuditRunContext<'req, '_> {
    #[allow(dead_code)]
    pub(super) fn expanded_index(&self) -> &'req ExpandedFileIndex {
        self.parsed.expanded_index(self.item.skip_cfg_test)
    }
}

type CustomFindingsFn = for<'a> fn(&AuditRunContext<'_, 'a>, &mut Vec<JsonFinding<'a>>);

#[derive(Clone, Copy)]
pub(super) enum AuditKind {
    Rule(&'static dyn AuditRule),
    AstPass(&'static dyn AstPassRule),
    CustomFindings(CustomFindingsFn),
    ExerciseInspect,
    SymbolIndex,
    ContextOnly,
}

#[derive(Clone, Copy)]
pub(super) struct AuditDescriptor {
    pub(super) name: &'static str,
    pub(super) crate_context: CrateContextKind,
    pub(super) emits_parse_error: bool,
    pub(super) skip_cfg_test_sensitive: bool,
    pub(super) default_skip_cfg_test: bool,
    pub(super) require_inline_mod_sensitive: bool,
    pub(super) check_sealed_unit_markers_sensitive: bool,
    pub(super) in_snippet_profile: bool,
    pub(super) in_test_file_profile: bool,
    pub(super) in_rs_profile: bool,
    pub(super) kind: AuditKind,
}

impl AuditDescriptor {
    const fn with_profiles(mut self, snippet: bool, test_file: bool, rs: bool) -> Self {
        self.in_snippet_profile = snippet;
        self.in_test_file_profile = test_file;
        self.in_rs_profile = rs;
        self
    }

    const fn with_skip_cfg_test_sensitive(mut self, sensitive: bool) -> Self {
        self.skip_cfg_test_sensitive = sensitive;
        self
    }
}

macro_rules! rule_audit {
    ($name:expr, $func:path) => {{
        static RULE: FnAuditRule = FnAuditRule($func);
        AuditDescriptor {
            name: $name,
            crate_context: CrateContextKind::None,
            emits_parse_error: true,
            skip_cfg_test_sensitive: true,
            default_skip_cfg_test: false,
            require_inline_mod_sensitive: false,
            check_sealed_unit_markers_sensitive: false,
            in_snippet_profile: true,
            in_test_file_profile: true,
            in_rs_profile: true,
            kind: AuditKind::Rule(&RULE),
        }
    }};
}

macro_rules! ast_pass_audit {
    ($name:expr, $rule:expr) => {{
        static RULE: &'static dyn AstPassRule = &$rule;
        AuditDescriptor {
            name: $name,
            crate_context: CrateContextKind::None,
            emits_parse_error: true,
            skip_cfg_test_sensitive: true,
            default_skip_cfg_test: false,
            require_inline_mod_sensitive: false,
            check_sealed_unit_markers_sensitive: false,
            in_snippet_profile: true,
            in_test_file_profile: true,
            in_rs_profile: true,
            kind: AuditKind::AstPass(RULE),
        }
    }};
}

macro_rules! rule_audit_prod_default {
    ($name:expr, $func:path) => {{
        static RULE: FnAuditRule = FnAuditRule($func);
        AuditDescriptor {
            name: $name,
            crate_context: CrateContextKind::None,
            emits_parse_error: true,
            skip_cfg_test_sensitive: true,
            default_skip_cfg_test: true,
            require_inline_mod_sensitive: false,
            check_sealed_unit_markers_sensitive: false,
            in_snippet_profile: true,
            in_test_file_profile: true,
            in_rs_profile: true,
            kind: AuditKind::Rule(&RULE),
        }
    }};
}

macro_rules! rule_audit_with_options {
    (
        $name:expr,
        $crate_context:expr,
        $skip_cfg_test_sensitive:expr,
        $require_inline_mod_sensitive:expr,
        $check_sealed_unit_markers_sensitive:expr,
        $func:path
    ) => {{
        static RULE: FnAuditRule = FnAuditRule($func);
        AuditDescriptor {
            name: $name,
            crate_context: $crate_context,
            emits_parse_error: true,
            skip_cfg_test_sensitive: $skip_cfg_test_sensitive,
            default_skip_cfg_test: false,
            require_inline_mod_sensitive: $require_inline_mod_sensitive,
            check_sealed_unit_markers_sensitive: $check_sealed_unit_markers_sensitive,
            in_snippet_profile: true,
            in_test_file_profile: true,
            in_rs_profile: true,
            kind: AuditKind::Rule(&RULE),
        }
    }};
}

const fn custom_audit(
    name: &'static str,
    crate_context: CrateContextKind,
    skip_cfg_test_sensitive: bool,
    require_inline_mod_sensitive: bool,
    check_sealed_unit_markers_sensitive: bool,
    func: CustomFindingsFn,
) -> AuditDescriptor {
    AuditDescriptor {
        name,
        crate_context,
        emits_parse_error: true,
        skip_cfg_test_sensitive,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive,
        check_sealed_unit_markers_sensitive,
        in_snippet_profile: true,
        in_test_file_profile: false,
        in_rs_profile: true,
        kind: AuditKind::CustomFindings(func),
    }
}

fn run_verifier<'a>(ctx: &AuditRunContext<'_, 'a>, findings: &mut Vec<JsonFinding<'a>>) {
    match ctx.parsed.filtered_prod_view() {
        Ok(view) => {
            for f in audit_filtered_verifiers(&view) {
                let kind = match f.kind {
                    VerifierAuditKind::UnsealedVerifierTrait => "unsealed_verifier_trait",
                    VerifierAuditKind::ForbiddenSecretDerive => "forbidden_secret_derive",
                    VerifierAuditKind::ForbiddenSecretTraitImpl => "forbidden_secret_trait_impl",
                    VerifierAuditKind::MissingSecretDropScrubbing => {
                        "missing_secret_drop_scrubbing"
                    }
                };
                findings.push(JsonFinding {
                    file: ctx.item.id,
                    line: f.line.saturating_sub(ctx.line_offset).max(1),
                    kind,
                    item_name: Cow::Owned(f.item_name),
                    forbidden_derives: f.forbidden_derives,
                    detail: f.detail.into(),
                    audit: "verifier",
                });
            }
        }
        Err(err) => findings.push(JsonFinding {
            file: ctx.item.id,
            line: 1,
            kind: "parse_error",
            item_name: Cow::Borrowed(""),
            forbidden_derives: Vec::new(),
            detail: err.into(),
            audit: "verifier",
        }),
    }
}

// Keep unused imports check clean if needed in tests
const _: fn(&AuditContext<'_>) -> Vec<SecurityAuditFinding> = audit_jwt_claims;

/// مسجَّل ومرتَّب أبجديًا حسب `name` لتمكين البحث الثنائي `O(log n)` في [`find_audit`].
pub(super) const AUDIT_REGISTRY: &[AuditDescriptor] = &[
    rule_audit!("anti_golfing", audit_anti_golfing).with_profiles(true, false, true),
    rule_audit!("api_guard_calls", audit_api_guard_calls).with_profiles(false, true, true),
    rule_audit!("app_state_and_order_by", audit_app_state_and_order_by),
    ast_pass_audit!("auth_boundary", AuthBoundaryRule),
    rule_audit!("auth_extractor", audit_auth_extractor_encapsulation),
    rule_audit!("blocking_in_async", audit_blocking_in_async),
    rule_audit!("canonical_ed25519_key", audit_canonical_ed25519_key),
    rule_audit_prod_default!(
        "contains_key_before_insert",
        audit_contains_key_before_insert
    )
    .with_profiles(false, false, true),
    rule_audit!("csp_policy", audit_csp_policy).with_profiles(true, false, true),
    rule_audit!("ct_helpers", audit_constant_time_helpers),
    rule_audit_prod_default!("ctor_safety", audit_ctor_safety).with_profiles(false, false, true),
    rule_audit!("discarded_audit_log", audit_discarded_audit_log),
    rule_audit!("ebpf_unchecked_data_add", audit_ebpf_unchecked_data_add)
        .with_profiles(true, false, true),
    AuditDescriptor {
        name: "exercise_inspect",
        crate_context: CrateContextKind::None,
        emits_parse_error: false,
        skip_cfg_test_sensitive: false,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        in_snippet_profile: false,
        in_test_file_profile: false,
        in_rs_profile: false,
        kind: AuditKind::ExerciseInspect,
    },
    rule_audit!(
        "extern_c_catch_unwind",
        audit_extern_c_requires_catch_unwind
    )
    .with_profiles(true, false, true),
    rule_audit!("fail_closed_clock", audit_fail_closed_clock),
    rule_audit!("ffi_audit", audit_foreign_mod_ffi).with_profiles(true, false, true),
    ast_pass_audit!("fn_length_budget", FnLengthBudgetRule)
        .with_skip_cfg_test_sensitive(false)
        .with_profiles(false, true, true),
    rule_audit!("from_request_parts", audit_from_request_parts_raw_headers),
    rule_audit_prod_default!("generic_zeroize_on_drop", audit_generic_zeroize_on_drop)
        .with_profiles(false, false, true),
    ast_pass_audit!("guard_hygiene_extra", GuardHygieneExtraRule),
    rule_audit!("hardcoded_past_and_router", audit_hardcoded_past_and_router),
    rule_audit_with_options!(
        "invariant_zeroize_guard",
        CrateContextKind::StringAliases,
        true,
        false,
        false,
        audit_invariant_zeroize_guard
    )
    .with_profiles(true, false, true),
    rule_audit!("jwt", audit_jwt_claims),
    rule_audit!("level11_empty_signer", audit_level11_empty_signer),
    rule_audit!("level11_slsa_gate", audit_level11_slsa_gate),
    rule_audit!("level11_traceparent", audit_level11_traceparent),
    rule_audit!("level11_vault_xor", audit_level11_vault_xor),
    rule_audit!("level_hygiene", audit_level_hygiene),
    rule_audit!("mac_verifier_ct", audit_mac_verifier_ct),
    rule_audit!("monotonic_replay", audit_monotonic_replay),
    rule_audit!("newtype_privacy", audit_newtype_privacy),
    rule_audit!("non_clone_secret", audit_non_clone_secret).with_profiles(true, false, true),
    ast_pass_audit!("parity_and_bounds", ParityAndBoundsRule),
    ast_pass_audit!("plaintext_and_ssrf", PlaintextAndSsrfRule),
    rule_audit_prod_default!("poisoned_lock_guard", audit_poisoned_lock_guard)
        .with_profiles(false, false, true),
    rule_audit!("primitive_facade", audit_primitive_facade),
    rule_audit!("primitive_policy_enums", audit_primitive_policy_enums)
        .with_profiles(true, false, true),
    rule_audit!("primitives_boilerplate", audit_primitives_boilerplate)
        .with_profiles(false, true, true),
    rule_audit_prod_default!("prod_panics", audit_prod_panics).with_profiles(true, false, true),
    rule_audit!("provenance", audit_provenance_structs),
    rule_audit!("safe_raw_ptr_write", audit_safe_raw_ptr_write),
    rule_audit!("safe_unsafe_fn_trampoline", audit_safe_unsafe_fn_trampoline)
        .with_profiles(false, true, true),
    rule_audit_with_options!(
        "safety",
        CrateContextKind::None,
        false,
        false,
        false,
        audit_safety_rule
    ),
    rule_audit!("security_drift", audit_security_drift),
    rule_audit!("session_auth", audit_session_auth_drift),
    rule_audit!("stack_buf_zeroize", audit_stack_buf_zeroize).with_profiles(true, false, true),
    AuditDescriptor {
        name: "symbol_index",
        crate_context: CrateContextKind::None,
        emits_parse_error: false,
        skip_cfg_test_sensitive: false,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        in_snippet_profile: false,
        in_test_file_profile: false,
        in_rs_profile: false,
        kind: AuditKind::SymbolIndex,
    },
    rule_audit_with_options!(
        "token_issuer_secret",
        CrateContextKind::StringAliases,
        true,
        false,
        false,
        audit_token_issuer_secret
    )
    .with_profiles(true, false, true),
    rule_audit_prod_default!("transport_typestate", audit_transport_typestate),
    rule_audit!("ttl_and_cookie_extra", audit_ttl_and_cookie_extra),
    rule_audit_prod_default!("ttl_store_hygiene", audit_ttl_store_hygiene),
    rule_audit_with_options!(
        "typestate",
        CrateContextKind::Typestate,
        true,
        true,
        true,
        audit_typestate_rule
    ),
    rule_audit!("typestate_builder_option", audit_typestate_builder_option),
    AuditDescriptor {
        name: "typestate_context",
        crate_context: CrateContextKind::None,
        emits_parse_error: false,
        skip_cfg_test_sensitive: false,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        in_snippet_profile: false,
        in_test_file_profile: false,
        in_rs_profile: false,
        kind: AuditKind::ContextOnly,
    },
    rule_audit!("typestate_extra", audit_typestate_extra),
    rule_audit_prod_default!("unbounded_capacity", audit_unbounded_capacity)
        .with_profiles(false, false, true),
    custom_audit(
        "verifier",
        CrateContextKind::None,
        false,
        false,
        false,
        run_verifier,
    ),
];

pub(super) fn render_registry_json() -> String {
    use ex_guard_audit::json_mini::push_json_str;

    let mut out = String::from(r#"{"audits":["#);
    for (idx, desc) in AUDIT_REGISTRY.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let kind_str = match desc.kind {
            AuditKind::Rule(_) | AuditKind::AstPass(_) => "security",
            AuditKind::CustomFindings(_) => "custom_findings",
            AuditKind::ExerciseInspect => "exercise_inspect",
            AuditKind::SymbolIndex => "symbol_index",
            AuditKind::ContextOnly => "context_only",
        };
        let ctx_str = match desc.crate_context {
            CrateContextKind::None => "none",
            CrateContextKind::Typestate => "typestate",
            CrateContextKind::StringAliases => "string_aliases",
        };
        out.push_str(r#"{"name":"#);
        push_json_str(&mut out, desc.name);
        out.push_str(r#","kind":"#);
        push_json_str(&mut out, kind_str);
        out.push_str(r#","crate_context":"#);
        push_json_str(&mut out, ctx_str);
        out.push_str(r#","emits_parse_error":"#);
        out.push_str(if desc.emits_parse_error {
            "true"
        } else {
            "false"
        });
        out.push_str(r#","skip_cfg_test_sensitive":"#);
        out.push_str(if desc.skip_cfg_test_sensitive {
            "true"
        } else {
            "false"
        });
        out.push_str(r#","require_inline_mod_sensitive":"#);
        out.push_str(if desc.require_inline_mod_sensitive {
            "true"
        } else {
            "false"
        });
        out.push_str(r#","check_sealed_unit_markers_sensitive":"#);
        out.push_str(if desc.check_sealed_unit_markers_sensitive {
            "true"
        } else {
            "false"
        });
        out.push_str(r#","in_snippet_profile":"#);
        out.push_str(if desc.in_snippet_profile {
            "true"
        } else {
            "false"
        });
        out.push_str(r#","in_test_file_profile":"#);
        out.push_str(if desc.in_test_file_profile {
            "true"
        } else {
            "false"
        });
        out.push_str(r#","in_rs_profile":"#);
        out.push_str(if desc.in_rs_profile { "true" } else { "false" });
        out.push('}');
    }
    out.push_str("]}");
    out
}

pub(super) fn find_audit(name: &str) -> Option<&'static AuditDescriptor> {
    AUDIT_REGISTRY
        .binary_search_by_key(&name, |d| d.name)
        .ok()
        .map(|idx| &AUDIT_REGISTRY[idx])
}

pub(super) fn is_ast_check(name: &str) -> bool {
    find_audit(name).is_some()
}
