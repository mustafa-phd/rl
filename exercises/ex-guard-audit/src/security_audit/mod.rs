//! مدقّق ثوابت الأمان البنيوية عبر `syn` 2 AST:
//! - حواجز بنية JWT `Claims` (رصد `aud: String` المؤهَّل/المستعار و`&str` والطوابع `usize`).
//! - دوال الزمن الثابت (`ct_eq*`, `constant_time_eq`, `ct_select*`, `ct_swap*`, `ct_lookup*`).
//! - تغليف مستخرجات المصادقة (`FromRequestParts`) وبنى الأمان العامة (`Authenticated*`, `Verified*`, ...).
//! - حواجز انحراف مصادقة الجلسة (`Session`, `Actor`, `ActorContext`, `authorize_*`).
//! - منع البنى القابلة لإلغاء التسلسل ذات حقل `trusted_builder` (التصديق الذاتي).
//! - منع `impl FromRequestParts` من الوثوق بترويسات الهوية الخام دون تحقق `Actor::authenticate`/`AuthIssuer`.

mod helpers;
use helpers::*;

use std::collections::{HashMap, HashSet};

use syn::{
    Fields, FnArg, GenericArgument, ImplItem, Item, ItemFn, ItemImpl, ItemStruct, Pat,
    PathArguments, Type, Visibility,
};

mod anti_golfing;
mod api_guard_calls;
mod async_blocking;
mod canonical_ed25519;
mod ct_and_headers;
mod ebpf_and_ffi_guards;
mod extra_guards;
mod level11_guards;
mod map_entry_lookup;
mod safe_raw_ptr_write;
mod secret_guards;
mod session_and_provenance;

pub use anti_golfing::{audit_anti_golfing, audit_anti_golfing_with_cfg};
pub use api_guard_calls::{audit_api_guard_calls, audit_api_guard_calls_with_cfg};
pub use async_blocking::{
    audit_blocking_in_async, audit_typestate_builder_option,
    audit_typestate_builder_option_with_cfg,
};
pub use canonical_ed25519::{audit_canonical_ed25519_key, audit_canonical_ed25519_key_with_cfg};
pub use ct_and_headers::{
    audit_constant_time_helpers, audit_constant_time_helpers_with_cfg,
    audit_from_request_parts_raw_headers, audit_from_request_parts_raw_headers_with_cfg,
    audit_mac_verifier_ct, audit_mac_verifier_ct_with_cfg, is_ct_equality_helper_name,
    is_ct_select_swap_helper_name,
};
pub use ebpf_and_ffi_guards::{
    audit_ebpf_unchecked_data_add, audit_ebpf_unchecked_data_add_with_cfg,
    audit_extern_c_requires_catch_unwind, audit_extern_c_requires_catch_unwind_with_cfg,
};
use ex_ast_core::ast::{ParsedSource, collect_alias_candidates};
use ex_ast_core::shared::{last_type_ident, strip_raw_ident};
pub use extra_guards::{
    audit_app_state_and_order_by, audit_app_state_and_order_by_with_cfg, audit_discarded_audit_log,
    audit_primitive_policy_enums, audit_primitive_policy_enums_with_cfg, audit_prod_panics,
    audit_prod_panics_with_cfg, audit_stack_buf_zeroize, audit_stack_buf_zeroize_with_cfg,
    audit_ttl_store_hygiene, audit_ttl_store_hygiene_with_cfg,
};
pub use level11_guards::{
    audit_level11_empty_signer, audit_level11_slsa_gate, audit_level11_traceparent,
    audit_level11_vault_xor,
};
pub use map_entry_lookup::{
    audit_contains_key_before_insert, audit_contains_key_before_insert_with_cfg,
};
pub use safe_raw_ptr_write::audit_safe_raw_ptr_write;
pub(crate) use secret_guards::contains_ascii_case_insensitive;
pub use secret_guards::{
    CrateStringAliasContext, audit_invariant_zeroize_guard,
    audit_invariant_zeroize_guard_with_context, audit_token_issuer_secret,
    audit_token_issuer_secret_with_context, audit_token_issuer_secret_with_context_and_cfg,
};
use session_and_provenance::{
    ACTOR_PRIVILEGED_CTORS, CALLER_EXPECTED_SECRET_SUFFIXES, VERIFIER_PARAM_TYPES,
};
pub use session_and_provenance::{
    audit_newtype_privacy, audit_newtype_privacy_with_cfg, audit_provenance_structs,
    audit_provenance_structs_with_cfg, audit_session_auth_drift, audit_session_auth_drift_with_cfg,
};

/// نتيجة تدقيق أمني واحدة على مستوى شجرة الـ AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityAuditFinding {
    pub audit: &'static str,
    pub kind: &'static str,
    pub line: usize,
    pub item_name: String,
    pub detail: String,
}

/// Wraps `ex_ast_core::audit_safe_unsafe_fn_trampolines_for_parsed` as a `SecurityAuditFinding` audit.
#[must_use]
pub fn audit_safe_unsafe_fn_trampoline(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_safe_unsafe_fn_trampoline_with_cfg(parsed, false)
}

/// `skip_cfg_test`-aware variant of [`audit_safe_unsafe_fn_trampoline`].
#[must_use]
pub fn audit_safe_unsafe_fn_trampoline_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    ex_ast_core::audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(parsed, skip_cfg_test)
        .into_iter()
        .map(|f| SecurityAuditFinding {
            audit: "safe_unsafe_fn_trampoline",
            kind: "safe_unsafe_fn_trampoline",
            line: f.line.max(1),
            item_name: String::new(),
            detail: f.detail,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. JWT `Claims` guardrails
// ---------------------------------------------------------------------------

const JWT_CLAIM_FIELDS: &[&str] = &["sub", "iss", "aud", "exp", "iat", "nbf"];
const JWT_TIMESTAMP_FIELDS: &[&str] = &["exp", "iat", "nbf"];

/// يدقّق بنى JWT `Claims` بحثًا عن `aud: String`/`std::string::String`/`&str` والطوابع `usize`.
#[must_use]
pub fn audit_jwt_claims(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_jwt_claims_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_jwt_claims`].
#[must_use]
pub fn audit_jwt_claims_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    visit_structs_with_cfg(parsed, skip_cfg_test, &mut |st, ctx| {
        let aliases = ctx.aliases;
        let name = strip_raw_ident(&st.ident);
        if !name.contains("Claims") {
            return;
        }
        let Fields::Named(named) = &st.fields else {
            return;
        };
        let mut claim_field_names: HashSet<&'static str> = HashSet::new();
        let mut aud_is_string = false;
        let mut aud_line = st.ident.span().start().line;
        let mut usize_ts: Vec<String> = Vec::new();
        let mut ts_line = st.ident.span().start().line;

        for field in &named.named {
            let Some(ident) = &field.ident else {
                continue;
            };
            let fname = strip_raw_ident(ident);
            if let Some(&claim_field) = JWT_CLAIM_FIELDS.iter().find(|&&f| f == fname) {
                claim_field_names.insert(claim_field);
            }
            if fname == "aud" && type_is_string_or_str_ref(&field.ty, aliases) {
                aud_is_string = true;
                aud_line = ident.span().start().line;
            }
            if JWT_TIMESTAMP_FIELDS.contains(&fname.as_str())
                && type_is_ident_resolved(&field.ty, "usize", aliases)
            {
                usize_ts.push(fname);
                ts_line = ident.span().start().line;
            }
        }
        if claim_field_names.len() < 2 {
            return;
        }
        if aud_is_string {
            let item_name = if usize_ts.is_empty() {
                name
            } else {
                ex_ast_core::shared::ident_to_owned(&st.ident)
            };
            findings.push(SecurityAuditFinding {
                audit: "jwt",
                kind: "jwt_aud_string",
                line: aud_line,
                item_name,
                detail: "security-drift lint: JWT `Claims` struct must model `aud` as an RFC 7519 `Audience` enum (`Single`/`Multiple` or `One`/`Many`), not `aud: String`, `aud: &'a str`, or `aud: &str`".to_owned(),
            });
            if usize_ts.is_empty() {
                return;
            }
            usize_ts.sort();
            usize_ts.dedup();
            let fields_str = usize_ts
                .iter()
                .map(|f| format!("`{f}: usize`"))
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(SecurityAuditFinding {
                audit: "jwt",
                kind: "jwt_timestamp_usize",
                line: ts_line,
                item_name: ex_ast_core::shared::ident_to_owned(&st.ident),
                detail: format!(
                    "security-drift lint: JWT `Claims` struct must use `u64` for Unix timestamps instead of {fields_str}"
                ),
            });
            return;
        }
        if !usize_ts.is_empty() {
            usize_ts.sort();
            usize_ts.dedup();
            let fields_str = usize_ts
                .iter()
                .map(|f| format!("`{f}: usize`"))
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(SecurityAuditFinding {
                audit: "jwt",
                kind: "jwt_timestamp_usize",
                line: ts_line,
                item_name: name,
                detail: format!(
                    "security-drift lint: JWT `Claims` struct must use `u64` for Unix timestamps instead of {fields_str}"
                ),
            });
        }
    });
    findings
}

// ---------------------------------------------------------------------------
// 3. Auth extractor & security struct encapsulation
// ---------------------------------------------------------------------------

const SECURITY_STRUCT_PREFIXES: &[&str] = &[
    "Authenticated",
    "Verified",
    "Validated",
    "Authorized",
    "Elevated",
];

const SECURITY_STRUCT_NAMES: &[&str] = &[
    "Actor",
    "ActorContext",
    "HardenedRelease",
    "LaunchGate",
    "NonRootContainer",
    "AuthIssuer",
    "SessionIssuer",
    "MfaSession",
    "StoredPasskey",
    "AuthSession",
    "ScopedToken",
    "CanonicalEmail",
    "AdmittedRequest",
    "SplitJwtParts",
    "DispatchReceipt",
    "BoundedFrame",
];

/// يرفض الحقول العامة على مستخرجات `FromRequestParts` والبنى الأمنية الحرجة.
#[must_use]
pub fn audit_auth_extractor_encapsulation(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_auth_extractor_encapsulation_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_auth_extractor_encapsulation`].
#[must_use]
pub fn audit_auth_extractor_encapsulation_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut extractors: HashSet<String> = HashSet::new();
    visit_impls_with_cfg(parsed, skip_cfg_test, &mut |imp, ctx| {
        if impl_is_from_request_parts(imp, ctx.aliases)
            && let Some(ident) = last_type_ident(&imp.self_ty)
        {
            let name = strip_raw_ident(ident);
            for cand in collect_alias_candidates(&name, ctx.aliases) {
                extractors.insert(cand.to_owned());
            }
            extractors.insert(name);
        }
    });

    let mut findings = Vec::new();
    visit_structs_with_cfg(parsed, skip_cfg_test, &mut |st, _ctx| {
        let name = strip_raw_ident(&st.ident);
        let is_extractor = extractors.contains(&name);
        let is_sec_struct = SECURITY_STRUCT_PREFIXES.iter().any(|p| name.starts_with(p))
            || SECURITY_STRUCT_NAMES.contains(&name.as_str());
        if !is_extractor && !is_sec_struct {
            return;
        }
        let has_pub_field = match &st.fields {
            Fields::Named(n) => n
                .named
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited)),
            Fields::Unnamed(u) => u
                .unnamed
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited)),
            Fields::Unit => false,
        };
        if has_pub_field {
            let line = st.ident.span().start().line;
            if is_extractor {
                let detail = format!(
                    "security-drift lint: `FromRequestParts` extractor struct `{name}` must not expose `pub` fields; keep inner fields private and expose read-only/consuming accessors instead"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "auth_extractor_pub_field",
                    line,
                    item_name: name,
                    detail,
                });
            } else {
                let detail = format!(
                    "security-drift lint: public security struct `{name}` must not expose `pub` fields; keep inner fields private to prevent external forgery"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "security_struct_pub_field",
                    line,
                    item_name: name,
                    detail,
                });
            }
        }
    });
    findings
}
