//! السجل التصريحي الموحّد لجميع فحوصات AST في `ex-guard-audit`.
//!
//! يوحّد هذا السجل جداول الفحوصات السابقة (`SIMPLE_SECURITY_AUDITS` و`CFG_AWARE_SECURITY_AUDITS`
//! و`AST_CHECKS` وقائمة أخطاء التحليل اليدوية) في مصدر حقيقة واحد.

use std::borrow::Cow;

use ex_ast_core::ExpandedFileIndex;
use ex_guard_audit::{
    ParsedSource, SecurityAuditFinding, VerifierAuditKind, audit_anti_golfing_with_cfg,
    audit_api_guard_calls_with_cfg, audit_app_state_and_order_by_with_cfg,
    audit_auth_extractor_encapsulation_with_cfg, audit_blocking_in_async,
    audit_canonical_ed25519_key_with_cfg, audit_constant_time_helpers_with_cfg,
    audit_contains_key_before_insert_with_cfg, audit_discarded_audit_log,
    audit_ebpf_unchecked_data_add_with_cfg, audit_extern_c_requires_catch_unwind_with_cfg,
    audit_filtered_verifiers, audit_foreign_mod_ffi_with_cfg,
    audit_from_request_parts_raw_headers_with_cfg, audit_invariant_zeroize_guard_with_context,
    audit_jwt_claims_with_cfg, audit_level11_empty_signer, audit_level11_slsa_gate,
    audit_level11_traceparent, audit_level11_vault_xor, audit_mac_verifier_ct_with_cfg,
    audit_newtype_privacy_with_cfg, audit_primitive_policy_enums_with_cfg,
    audit_prod_panics_with_cfg, audit_provenance_structs_with_cfg, audit_safe_raw_ptr_write,
    audit_safe_unsafe_fn_trampoline_with_cfg, audit_safety_comments_for_parsed,
    audit_session_auth_drift_with_cfg, audit_stack_buf_zeroize_with_cfg,
    audit_token_issuer_secret_with_context_and_cfg, audit_transport_typestate_with_cfg,
    audit_ttl_store_hygiene_with_cfg, audit_typestate_builder_option_with_cfg,
    audit_typestate_with_context_and_cfg,
};

use super::{CrateAuditContexts, JsonFinding, PreparedRequest, push_security_findings};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CrateContextKind {
    None,
    Typestate,
    StringAliases,
}

pub(super) struct AuditRunContext<'req, 'a> {
    pub(super) item: &'req PreparedRequest<'a>,
    pub(super) effective_src: &'req str,
    pub(super) line_offset: usize,
    pub(super) parsed: &'req ParsedSource,
    pub(super) crate_contexts: &'req CrateAuditContexts<'a>,
}

impl<'req> AuditRunContext<'req, '_> {
    #[allow(dead_code)]
    pub(super) fn expanded_index(&self) -> &'req ExpandedFileIndex {
        self.parsed.expanded_index(self.item.skip_cfg_test)
    }
}

type SecurityAuditFn = fn(&ParsedSource, bool) -> Vec<SecurityAuditFinding>;
type CustomFindingsFn = for<'a> fn(&AuditRunContext<'_, 'a>, &mut Vec<JsonFinding<'a>>);

#[derive(Clone, Copy)]
pub(super) enum AuditKind {
    Security(SecurityAuditFn),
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
    pub(super) kind: AuditKind,
}

const fn security_audit(name: &'static str, func: SecurityAuditFn) -> AuditDescriptor {
    AuditDescriptor {
        name,
        crate_context: CrateContextKind::None,
        emits_parse_error: true,
        skip_cfg_test_sensitive: true,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        kind: AuditKind::Security(func),
    }
}

const fn security_audit_prod_default(name: &'static str, func: SecurityAuditFn) -> AuditDescriptor {
    AuditDescriptor {
        name,
        crate_context: CrateContextKind::None,
        emits_parse_error: true,
        skip_cfg_test_sensitive: true,
        default_skip_cfg_test: true,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        kind: AuditKind::Security(func),
    }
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
        kind: AuditKind::CustomFindings(func),
    }
}

fn run_safety<'a>(ctx: &AuditRunContext<'_, 'a>, findings: &mut Vec<JsonFinding<'a>>) {
    for f in audit_safety_comments_for_parsed(ctx.effective_src, ctx.parsed) {
        findings.push(JsonFinding {
            file: ctx.item.id,
            line: f.line.saturating_sub(ctx.line_offset).max(1),
            kind: "missing_safety_comment",
            item_name: Cow::Borrowed(""),
            forbidden_derives: Vec::new(),
            detail: f.detail.into(),
            audit: "safety",
        });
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

fn run_typestate<'a>(ctx: &AuditRunContext<'_, 'a>, findings: &mut Vec<JsonFinding<'a>>) {
    let crate_ctx = ctx
        .item
        .crate_id
        .and_then(|cid| ctx.crate_contexts.typestate.get(cid));
    for f in audit_typestate_with_context_and_cfg(
        ctx.parsed,
        ctx.item.require_inline_mod,
        ctx.item.check_sealed_unit_markers,
        crate_ctx,
        ctx.item.skip_cfg_test,
    ) {
        findings.push(JsonFinding {
            file: ctx.item.id,
            line: f.line.saturating_sub(ctx.line_offset).max(1),
            kind: f.kind.as_str(),
            item_name: Cow::Owned(f.item_name),
            forbidden_derives: Vec::new(),
            detail: f.detail.into(),
            audit: "typestate",
        });
    }
}

fn run_token_issuer_secret<'a>(ctx: &AuditRunContext<'_, 'a>, findings: &mut Vec<JsonFinding<'a>>) {
    let alias_ctx = ctx
        .item
        .crate_id
        .and_then(|cid| ctx.crate_contexts.string_aliases.get(cid));
    push_security_findings(
        findings,
        ctx.item.id,
        ctx.line_offset,
        audit_token_issuer_secret_with_context_and_cfg(
            ctx.parsed,
            alias_ctx,
            ctx.item.skip_cfg_test,
        ),
    );
}

fn run_invariant_zeroize_guard<'a>(
    ctx: &AuditRunContext<'_, 'a>,
    findings: &mut Vec<JsonFinding<'a>>,
) {
    let alias_ctx = ctx
        .item
        .crate_id
        .and_then(|cid| ctx.crate_contexts.string_aliases.get(cid));
    push_security_findings(
        findings,
        ctx.item.id,
        ctx.line_offset,
        audit_invariant_zeroize_guard_with_context(ctx.parsed, ctx.item.skip_cfg_test, alias_ctx),
    );
}

/// مسجَّل ومرتَّب أبجديًا حسب `name` لتمكين البحث الثنائي `O(log n)` في [`find_audit`].
pub(super) const AUDIT_REGISTRY: &[AuditDescriptor] = &[
    security_audit("anti_golfing", audit_anti_golfing_with_cfg),
    security_audit("api_guard_calls", audit_api_guard_calls_with_cfg),
    security_audit(
        "app_state_and_order_by",
        audit_app_state_and_order_by_with_cfg,
    ),
    security_audit(
        "auth_extractor",
        audit_auth_extractor_encapsulation_with_cfg,
    ),
    security_audit("blocking_in_async", audit_blocking_in_async),
    security_audit(
        "canonical_ed25519_key",
        audit_canonical_ed25519_key_with_cfg,
    ),
    security_audit_prod_default(
        "contains_key_before_insert",
        audit_contains_key_before_insert_with_cfg,
    ),
    security_audit("ct_helpers", audit_constant_time_helpers_with_cfg),
    security_audit("discarded_audit_log", audit_discarded_audit_log),
    security_audit(
        "ebpf_unchecked_data_add",
        audit_ebpf_unchecked_data_add_with_cfg,
    ),
    AuditDescriptor {
        name: "exercise_inspect",
        crate_context: CrateContextKind::None,
        emits_parse_error: false,
        skip_cfg_test_sensitive: false,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        kind: AuditKind::ExerciseInspect,
    },
    security_audit(
        "extern_c_catch_unwind",
        audit_extern_c_requires_catch_unwind_with_cfg,
    ),
    security_audit("ffi_audit", audit_foreign_mod_ffi_with_cfg),
    security_audit(
        "from_request_parts",
        audit_from_request_parts_raw_headers_with_cfg,
    ),
    custom_audit(
        "invariant_zeroize_guard",
        CrateContextKind::StringAliases,
        true,
        false,
        false,
        run_invariant_zeroize_guard,
    ),
    security_audit("jwt", audit_jwt_claims_with_cfg),
    security_audit("level11_empty_signer", audit_level11_empty_signer),
    security_audit("level11_slsa_gate", audit_level11_slsa_gate),
    security_audit("level11_traceparent", audit_level11_traceparent),
    security_audit("level11_vault_xor", audit_level11_vault_xor),
    security_audit("mac_verifier_ct", audit_mac_verifier_ct_with_cfg),
    security_audit("newtype_privacy", audit_newtype_privacy_with_cfg),
    security_audit(
        "primitive_policy_enums",
        audit_primitive_policy_enums_with_cfg,
    ),
    security_audit_prod_default("prod_panics", audit_prod_panics_with_cfg),
    security_audit("provenance", audit_provenance_structs_with_cfg),
    security_audit("safe_raw_ptr_write", audit_safe_raw_ptr_write),
    security_audit(
        "safe_unsafe_fn_trampoline",
        audit_safe_unsafe_fn_trampoline_with_cfg,
    ),
    custom_audit(
        "safety",
        CrateContextKind::None,
        false,
        false,
        false,
        run_safety,
    ),
    security_audit("session_auth", audit_session_auth_drift_with_cfg),
    security_audit("stack_buf_zeroize", audit_stack_buf_zeroize_with_cfg),
    AuditDescriptor {
        name: "symbol_index",
        crate_context: CrateContextKind::None,
        emits_parse_error: false,
        skip_cfg_test_sensitive: false,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        kind: AuditKind::SymbolIndex,
    },
    custom_audit(
        "token_issuer_secret",
        CrateContextKind::StringAliases,
        true,
        false,
        false,
        run_token_issuer_secret,
    ),
    security_audit("transport_typestate", audit_transport_typestate_with_cfg),
    security_audit_prod_default("ttl_store_hygiene", audit_ttl_store_hygiene_with_cfg),
    custom_audit(
        "typestate",
        CrateContextKind::Typestate,
        true,
        true,
        true,
        run_typestate,
    ),
    security_audit(
        "typestate_builder_option",
        audit_typestate_builder_option_with_cfg,
    ),
    AuditDescriptor {
        name: "typestate_context",
        crate_context: CrateContextKind::None,
        emits_parse_error: false,
        skip_cfg_test_sensitive: false,
        default_skip_cfg_test: false,
        require_inline_mod_sensitive: false,
        check_sealed_unit_markers_sensitive: false,
        kind: AuditKind::ContextOnly,
    },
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
            AuditKind::Security(_) => "security",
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

#[cfg(test)]
mod tests {
    use super::{AUDIT_REGISTRY, find_audit};

    #[test]
    fn audit_registry_is_strictly_sorted_and_searchable() {
        for pair in AUDIT_REGISTRY.windows(2) {
            assert!(
                pair[0].name < pair[1].name,
                "AUDIT_REGISTRY must be strictly sorted by name: {:?} >= {:?}",
                pair[0].name,
                pair[1].name
            );
        }
        for desc in AUDIT_REGISTRY {
            let found = find_audit(desc.name).expect("registered audit must be found");
            assert_eq!(found.name, desc.name);
        }
        assert!(find_audit("__nonexistent_audit__").is_none());
    }
}
