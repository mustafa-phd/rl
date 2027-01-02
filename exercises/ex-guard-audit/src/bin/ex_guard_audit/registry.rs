//! السجل التصريحي الموحّد لجميع فحوصات AST في `ex-guard-audit`.
//!
//! يوحّد هذا السجل جميع القواعد عبر السمة [`AuditRule`] والسياق [`AuditContext`]
//! في مصدر حقيقة واحد خالٍ من أغلفة `*_with_cfg` المكرّرة.

use std::borrow::Cow;

use ex_ast_core::ExpandedFileIndex;
use ex_guard_audit::{
    API_GUARD_CALLS_RULE, APP_STATE_AND_ORDER_BY_RULE, AntiGolfingRule, AstPassCrateContext,
    AstPassRule, AuditContext, AuthBoundaryRule, BLOCKING_IN_ASYNC_RULE,
    CANONICAL_ED25519_KEY_RULE, CONSTANT_TIME_HELPERS_RULE, CONTAINS_KEY_BEFORE_INSERT_RULE,
    CTOR_SAFETY_RULE, ContextPassRule, CspPolicyRule, DISCARDED_AUDIT_LOG_RULE,
    EbpfUncheckedDataAddRule, ExternCCatchUnwindRule, FROM_REQUEST_PARTS_RAW_HEADERS_RULE,
    FailClosedClockRule, FnLengthBudgetRule, GENERIC_ZEROIZE_ON_DROP_RULE, GuardHygieneExtraRule,
    HardcodedPastAndRouterRule, INVARIANT_ZEROIZE_GUARD_RULE, LEVEL11_EMPTY_SIGNER_RULE,
    LEVEL11_SLSA_GATE_RULE, LEVEL11_TRACEPARENT_RULE, LEVEL11_VAULT_XOR_RULE, LevelHygieneRule,
    MAC_VERIFIER_CT_RULE, MonotonicReplayRule, NEWTYPE_PRIVACY_RULE, NonCloneSecretRule,
    PRIMITIVES_BOILERPLATE_RULE, PROD_PANICS_RULE, PanicLintSuppressionRule, ParityAndBoundsRule,
    ParsedSource, PlaintextAndSsrfRule, PoisonedLockGuardRule, PrimitiveFacadeRule,
    PrimitivePolicyEnumsRule, SAFE_RAW_PTR_WRITE_RULE, STACK_BUF_ZEROIZE_RULE,
    SecurityAuditFinding, SecurityDriftRule, TOKEN_ISSUER_SECRET_RULE, TTL_STORE_HYGIENE_RULE,
    TYPESTATE_RULE, TtlAndCookieExtraRule, TypestateBuilderOptionRule, VerifierAuditKind,
    audit_auth_extractor_encapsulation, audit_filtered_verifiers, audit_foreign_mod_ffi,
    audit_jwt_claims, audit_provenance_structs, audit_safe_unsafe_fn_trampoline, audit_safety_rule,
    audit_session_auth_drift, audit_transport_typestate, audit_typestate_extra,
    audit_unbounded_capacity,
};

use super::registry_policy::{
    AuditPolicyMeta, CSP_PREFILTER_MARKERS, TOOLING_CRATE_PREFIXES, push_policy_json_fields,
    push_prewarm_contracts_json,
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
    pub(super) policy: AuditPolicyMeta,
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

    const fn with_default_skip_cfg_test(mut self, default_skip: bool) -> Self {
        self.default_skip_cfg_test = default_skip;
        self
    }

    const fn with_crate_context(mut self, crate_context: CrateContextKind) -> Self {
        self.crate_context = crate_context;
        self
    }

    const fn with_require_inline_mod_sensitive(mut self, sensitive: bool) -> Self {
        self.require_inline_mod_sensitive = sensitive;
        self
    }

    const fn with_check_sealed_unit_markers_sensitive(mut self, sensitive: bool) -> Self {
        self.check_sealed_unit_markers_sensitive = sensitive;
        self
    }

    const fn with_repo_guard(mut self, name: &'static str) -> Self {
        self.policy.repo_guard_name = Some(name);
        self
    }

    const fn with_path_prefixes(mut self, prefixes: &'static [&'static str]) -> Self {
        self.policy.path_prefixes = prefixes;
        self
    }

    const fn with_exclude_path_parts(mut self, parts: &'static [&'static str]) -> Self {
        self.policy.exclude_path_parts = parts;
        self
    }

    const fn with_exclude_path_prefixes(mut self, prefixes: &'static [&'static str]) -> Self {
        self.policy.exclude_path_prefixes = prefixes;
        self
    }

    const fn with_exclude_test_filenames(mut self, exclude: bool) -> Self {
        self.policy.exclude_test_filenames = exclude;
        self
    }

    const fn with_require_src_segment(mut self, req: bool) -> Self {
        self.policy.require_src_segment = req;
        self
    }

    const fn with_source_any(mut self, markers: &'static [&'static str]) -> Self {
        self.policy.source_any_substrings = markers;
        self
    }

    const fn with_case_insensitive_substrings(mut self, ci: bool) -> Self {
        self.policy.case_insensitive_substrings = ci;
        self
    }

    const fn with_level_tags(mut self, tags: &'static [&'static str]) -> Self {
        self.policy.level_tags = tags;
        self
    }

    const fn with_allowed_kinds(mut self, kinds: &'static [&'static str]) -> Self {
        self.policy.allowed_kinds = kinds;
        self
    }

    const fn with_message_template(mut self, tpl: &'static str) -> Self {
        self.policy.message_template = tpl;
        self
    }

    const fn with_fallback_detail(mut self, detail: &'static str) -> Self {
        self.policy.fallback_detail = detail;
        self
    }

    const fn with_facade_export(mut self, export: bool) -> Self {
        self.policy.facade_export = export;
        self
    }

    const fn with_strip_file_exemptions(mut self, strip: bool) -> Self {
        self.policy.strip_file_exemptions = strip;
        self
    }

    const fn with_include_line_in_loc(mut self, include: bool) -> Self {
        self.policy.include_line_in_loc = include;
        self
    }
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
            policy: AuditPolicyMeta::empty(),
            kind: AuditKind::AstPass(RULE),
        }
    }};
}

macro_rules! context_pass_audit {
    ($name:expr, $func:path) => {
        ast_pass_audit!(
            $name,
            ContextPassRule {
                run_fn: $func,
                crate_context: AstPassCrateContext::None,
            }
        )
    };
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
        policy: AuditPolicyMeta::empty(),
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
    ast_pass_audit!("anti_golfing", AntiGolfingRule).with_profiles(true, false, true),
    ast_pass_audit!("api_guard_calls", API_GUARD_CALLS_RULE).with_profiles(false, true, true),
    ast_pass_audit!("app_state_and_order_by", APP_STATE_AND_ORDER_BY_RULE),
    ast_pass_audit!("auth_boundary", AuthBoundaryRule),
    context_pass_audit!("auth_extractor", audit_auth_extractor_encapsulation),
    ast_pass_audit!("blocking_in_async", BLOCKING_IN_ASYNC_RULE),
    ast_pass_audit!("canonical_ed25519_key", CANONICAL_ED25519_KEY_RULE)
        .with_default_skip_cfg_test(true)
        .with_repo_guard("verify_canonical_ed25519_key_guardrails")
        .with_path_prefixes(&["examples/"])
        .with_require_src_segment(true)
        .with_exclude_path_parts(&[".git", "target", "ui"])
        .with_source_any(&["eddsa", "ed25519"])
        .with_case_insensitive_substrings(true)
        .with_strip_file_exemptions(true),
    ast_pass_audit!(
        "contains_key_before_insert",
        CONTAINS_KEY_BEFORE_INSERT_RULE
    )
    .with_default_skip_cfg_test(true)
    .with_profiles(false, false, true),
    ast_pass_audit!("csp_policy", CspPolicyRule)
        .with_default_skip_cfg_test(true)
        .with_profiles(true, false, true)
        .with_repo_guard("verify_csp_policy_guard")
        .with_path_prefixes(&["examples/", "exercises/", "capstones/"])
        .with_exclude_path_parts(&["tests", "benches", "drills", "ui"])
        .with_exclude_path_prefixes(TOOLING_CRATE_PREFIXES)
        .with_exclude_test_filenames(true)
        .with_source_any(CSP_PREFILTER_MARKERS)
        .with_case_insensitive_substrings(true),
    ast_pass_audit!("ct_helpers", CONSTANT_TIME_HELPERS_RULE),
    ast_pass_audit!("ctor_safety", CTOR_SAFETY_RULE)
        .with_default_skip_cfg_test(true)
        .with_profiles(false, false, true),
    ast_pass_audit!("discarded_audit_log", DISCARDED_AUDIT_LOG_RULE),
    ast_pass_audit!("ebpf_unchecked_data_add", EbpfUncheckedDataAddRule)
        .with_profiles(true, false, true)
        .with_level_tags(&["level-10", "level-11"]),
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
        policy: AuditPolicyMeta::empty(),
        kind: AuditKind::ExerciseInspect,
    },
    ast_pass_audit!("extern_c_catch_unwind", ExternCCatchUnwindRule)
        .with_profiles(true, false, true)
        .with_level_tags(&["level-07", "level-11"]),
    ast_pass_audit!("fail_closed_clock", FailClosedClockRule),
    context_pass_audit!("ffi_audit", audit_foreign_mod_ffi)
        .with_profiles(true, false, true)
        .with_level_tags(&["level-07"]),
    ast_pass_audit!("fn_length_budget", FnLengthBudgetRule)
        .with_skip_cfg_test_sensitive(false)
        .with_profiles(false, true, true),
    ast_pass_audit!("from_request_parts", FROM_REQUEST_PARTS_RAW_HEADERS_RULE)
        .with_level_tags(&["level-05", "level-06"]),
    ast_pass_audit!("generic_zeroize_on_drop", GENERIC_ZEROIZE_ON_DROP_RULE)
        .with_default_skip_cfg_test(true)
        .with_profiles(false, false, true),
    ast_pass_audit!("guard_hygiene_extra", GuardHygieneExtraRule),
    ast_pass_audit!("hardcoded_past_and_router", HardcodedPastAndRouterRule)
        .with_default_skip_cfg_test(true)
        .with_repo_guard("verify_bft_no_hardcoded_safety_preserved")
        .with_path_prefixes(&["examples/", "exercises/"])
        .with_exclude_path_parts(&["tests"])
        .with_exclude_path_prefixes(&["exercises/ex-guard-audit/"])
        .with_exclude_test_filenames(true)
        .with_source_any(&["safety_preserved"])
        .with_allowed_kinds(&["bft_hardcoded_safety_preserved"])
        .with_message_template(
            "{rel}:{line}: bft-safety-honesty lint: hardcoded literal `safety_preserved: true` in non-test production code; compute safety via a real invariant check (e.g. `self.check_safety(...)`) instead",
        )
        .with_facade_export(true),
    ast_pass_audit!("invariant_zeroize_guard", INVARIANT_ZEROIZE_GUARD_RULE)
        .with_crate_context(CrateContextKind::StringAliases)
        .with_profiles(true, false, true),
    context_pass_audit!("jwt", audit_jwt_claims).with_level_tags(&["level-05", "level-06"]),
    ast_pass_audit!("level11_empty_signer", LEVEL11_EMPTY_SIGNER_RULE)
        .with_level_tags(&["level-11"]),
    ast_pass_audit!("level11_slsa_gate", LEVEL11_SLSA_GATE_RULE).with_level_tags(&["level-11"]),
    ast_pass_audit!("level11_traceparent", LEVEL11_TRACEPARENT_RULE).with_level_tags(&["level-11"]),
    ast_pass_audit!("level11_vault_xor", LEVEL11_VAULT_XOR_RULE).with_level_tags(&["level-11"]),
    ast_pass_audit!("level_hygiene", LevelHygieneRule),
    ast_pass_audit!("mac_verifier_ct", MAC_VERIFIER_CT_RULE),
    ast_pass_audit!("monotonic_replay", MonotonicReplayRule),
    ast_pass_audit!("newtype_privacy", NEWTYPE_PRIVACY_RULE),
    ast_pass_audit!("non_clone_secret", NonCloneSecretRule).with_profiles(true, false, true),
    ast_pass_audit!("panic_lint_suppression", PanicLintSuppressionRule)
        .with_default_skip_cfg_test(true)
        .with_profiles(false, false, true)
        .with_repo_guard("verify_panic_lint_suppression")
        .with_path_prefixes(&["examples/", "exercises/", "capstones/"])
        .with_exclude_path_parts(&["tests", "unit_tests", "benches", "drills", "ui", "target"])
        .with_exclude_test_filenames(true)
        .with_require_src_segment(true)
        .with_source_any(&["unwrap_used", "expect_used", "clippy::panic", "indexing_slicing"]),
    ast_pass_audit!("parity_and_bounds", ParityAndBoundsRule),
    ast_pass_audit!("plaintext_and_ssrf", PlaintextAndSsrfRule),
    ast_pass_audit!("poisoned_lock_guard", PoisonedLockGuardRule)
        .with_default_skip_cfg_test(true)
        .with_profiles(false, false, true)
        .with_repo_guard("verify_poisoned_lock_guard")
        .with_path_prefixes(&["examples/", "capstones/"])
        .with_exclude_path_parts(&["tests", "unit_tests", "benches", "target"])
        .with_exclude_test_filenames(true)
        .with_require_src_segment(true)
        .with_fallback_detail(
            "poisoned-lock-guard lint: production lock path swallows `PoisonError`; fail closed with a typed `StatePoisoned` error",
        ),
    ast_pass_audit!("primitive_facade", PrimitiveFacadeRule),
    ast_pass_audit!("primitive_policy_enums", PrimitivePolicyEnumsRule)
        .with_profiles(true, false, true),
    ast_pass_audit!("primitives_boilerplate", PRIMITIVES_BOILERPLATE_RULE)
        .with_profiles(false, true, true),
    ast_pass_audit!("prod_panics", PROD_PANICS_RULE)
        .with_default_skip_cfg_test(true)
        .with_profiles(true, false, true),
    context_pass_audit!("provenance", audit_provenance_structs)
        .with_default_skip_cfg_test(true)
        .with_path_prefixes(&["exercises/"])
        .with_exclude_path_parts(&["tests", "drills"])
        .with_exclude_test_filenames(true)
        .with_require_src_segment(true)
        .with_allowed_kinds(&[
            "secret_struct_leaky_derive",
            "symmetric_verifying_key_misnamed",
        ])
        .with_fallback_detail("provenance hygiene violation"),
    ast_pass_audit!("safe_raw_ptr_write", SAFE_RAW_PTR_WRITE_RULE)
        .with_default_skip_cfg_test(true)
        .with_repo_guard("verify_safe_raw_ptr_write_repo_guard")
        .with_path_prefixes(&["examples/", "exercises/"])
        .with_exclude_path_parts(&["tests", "benches", "drills", "ui"])
        .with_exclude_path_prefixes(TOOLING_CRATE_PREFIXES)
        .with_exclude_test_filenames(true)
        .with_source_any(&["unsafe"])
        .with_include_line_in_loc(false)
        .with_message_template("{rel}: {detail}"),
    context_pass_audit!("safe_unsafe_fn_trampoline", audit_safe_unsafe_fn_trampoline)
        .with_profiles(false, true, true),
    context_pass_audit!("safety", audit_safety_rule).with_skip_cfg_test_sensitive(false),
    ast_pass_audit!("security_drift", SecurityDriftRule),
    context_pass_audit!("session_auth", audit_session_auth_drift)
        .with_level_tags(&["level-05", "level-06"]),
    ast_pass_audit!("stack_buf_zeroize", STACK_BUF_ZEROIZE_RULE).with_profiles(true, false, true),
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
        policy: AuditPolicyMeta::empty(),
        kind: AuditKind::SymbolIndex,
    },
    ast_pass_audit!("token_issuer_secret", TOKEN_ISSUER_SECRET_RULE)
        .with_crate_context(CrateContextKind::StringAliases)
        .with_profiles(true, false, true),
    context_pass_audit!("transport_typestate", audit_transport_typestate)
        .with_default_skip_cfg_test(true),
    ast_pass_audit!("ttl_and_cookie_extra", TtlAndCookieExtraRule),
    ast_pass_audit!("ttl_store_hygiene", TTL_STORE_HYGIENE_RULE).with_default_skip_cfg_test(true),
    ast_pass_audit!("typestate", TYPESTATE_RULE)
        .with_crate_context(CrateContextKind::Typestate)
        .with_require_inline_mod_sensitive(true)
        .with_check_sealed_unit_markers_sensitive(true),
    ast_pass_audit!("typestate_builder_option", TypestateBuilderOptionRule),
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
        policy: AuditPolicyMeta::empty(),
        kind: AuditKind::ContextOnly,
    },
    context_pass_audit!("typestate_extra", audit_typestate_extra),
    context_pass_audit!("unbounded_capacity", audit_unbounded_capacity)
        .with_default_skip_cfg_test(true)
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
            AuditKind::AstPass(_) => "security",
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
        out.push_str(r#","default_skip_cfg_test":"#);
        out.push_str(if desc.default_skip_cfg_test {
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
        push_policy_json_fields(&mut out, &desc.policy);
        out.push('}');
    }
    out.push(']');
    push_prewarm_contracts_json(&mut out);
    out.push('}');
    out
}

pub(super) fn find_audit(name: &str) -> Option<&'static AuditDescriptor> {
    AUDIT_REGISTRY
        .binary_search_by_key(&name, |d| d.name)
        .ok()
        .and_then(|idx| AUDIT_REGISTRY.get(idx))
}

pub(super) fn is_ast_check(name: &str) -> bool {
    find_audit(name).is_some()
}
