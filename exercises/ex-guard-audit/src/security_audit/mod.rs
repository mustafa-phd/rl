//! مدقّق ثوابت الأمان البنيوية عبر `syn` 2 AST:
//! - حواجز بنية JWT `Claims` (رصد `aud: String` المؤهَّل/المستعار و`&str` والطوابع `usize`).
//! - دوال الزمن الثابت (`ct_eq*`, `constant_time_eq`, `ct_select*`, `ct_swap*`, `ct_lookup*`).
//! - تغليف مستخرجات المصادقة (`FromRequestParts`) وبنى الأمان العامة (`Authenticated*`, `Verified*`, ...).
//! - حواجز انحراف مصادقة الجلسة (`Session`, `Actor`, `ActorContext`, `authorize_*`).
//! - منع البنى القابلة لإلغاء التسلسل ذات حقل `trusted_builder` (التصديق الذاتي).
//! - منع `impl FromRequestParts` من الوثوق بترويسات الهوية الخام دون تحقق `Actor::authenticate`/`AuthIssuer`.

mod helpers;
use helpers::*;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use syn::spanned::Spanned;
use syn::{
    Fields, FnArg, GenericArgument, ImplItem, Item, ItemFn, ItemImpl, ItemStruct, Pat,
    PathArguments, Type, Visibility,
};

mod anti_golfing;
mod api_guard_calls;
mod async_blocking;
mod canonical_ed25519;
mod ct_and_headers;
mod extra_guards;
mod level11_guards;
mod map_entry_lookup;
mod safe_raw_ptr_write;
mod secret_guards;

pub use anti_golfing::audit_anti_golfing;
pub use api_guard_calls::audit_api_guard_calls;
pub use async_blocking::{audit_blocking_in_async, audit_typestate_builder_option};
pub use canonical_ed25519::audit_canonical_ed25519_key;
pub use ct_and_headers::{
    audit_constant_time_helpers, audit_from_request_parts_raw_headers, audit_mac_verifier_ct,
    is_ct_equality_helper_name, is_ct_select_swap_helper_name,
};
use ex_ast_core::ast::{
    ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases, collect_alias_candidates,
};
use ex_ast_core::shared::last_type_ident;
pub use extra_guards::{
    audit_app_state_and_order_by, audit_discarded_audit_log, audit_primitive_policy_enums,
    audit_prod_panics, audit_stack_buf_zeroize, audit_ttl_store_hygiene,
};
pub use level11_guards::{
    audit_level11_empty_signer, audit_level11_slsa_gate, audit_level11_traceparent,
    audit_level11_vault_xor,
};
pub use map_entry_lookup::audit_contains_key_before_insert;
pub use safe_raw_ptr_write::audit_safe_raw_ptr_write;
pub(crate) use secret_guards::contains_ascii_case_insensitive;
pub use secret_guards::{
    CrateStringAliasContext, audit_invariant_zeroize_guard,
    audit_invariant_zeroize_guard_with_context, audit_token_issuer_secret,
    audit_token_issuer_secret_with_context,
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
    ex_ast_core::audit_safe_unsafe_fn_trampolines_for_parsed(parsed)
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
    let mut findings = Vec::new();
    visit_structs(parsed, &mut |st, ctx| {
        let aliases = ctx.aliases;
        let name = st.ident.to_string();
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
            let fname = ident.to_string();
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
                st.ident.to_string()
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
                item_name: st.ident.to_string(),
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
];

/// يرفض الحقول العامة على مستخرجات `FromRequestParts` والبنى الأمنية الحرجة.
#[must_use]
pub fn audit_auth_extractor_encapsulation(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut extractors: HashSet<String> = HashSet::new();
    visit_impls(parsed, &mut |imp, ctx| {
        if impl_is_from_request_parts(imp, ctx.aliases)
            && let Some(ident) = last_type_ident(&imp.self_ty)
        {
            let name = ident.to_string();
            for cand in collect_alias_candidates(&name, ctx.aliases) {
                extractors.insert(cand.to_owned());
            }
            extractors.insert(name);
        }
    });

    let mut findings = Vec::new();
    visit_structs(parsed, &mut |st, _ctx| {
        let name = st.ident.to_string();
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

// ---------------------------------------------------------------------------
// 4. Session auth security drift guardrails
// ---------------------------------------------------------------------------

const CALLER_EXPECTED_SECRET_SUFFIXES: &[&str] = &[
    "expected_token",
    "expected_secret",
    "expected_password",
    "expected_passphrase",
    "expected_credential",
    "expected_key",
    "expected_api_key",
    "expected_mac",
    "expected_hmac",
    "expected_signature",
];

const ACTOR_PRIVILEGED_CTORS: &[&str] = &[
    "admin",
    "member",
    "moderator",
    "superuser",
    "staff",
    "operator",
    "as_admin",
    "as_member",
    "with_role",
    "from_role",
    "for_role",
];

const VERIFIER_PARAM_TYPES: &[&str] = &[
    "SessionVerifier",
    "AuthIssuer",
    "CredentialVerifier",
    "TokenVerifier",
    "AuthVerifier",
];

const CALLER_SCOPE_PARAMS: &[&str] = &[
    "caller_scopes",
    "user_scopes",
    "scopes",
    "permissions",
    "grants",
];

/// يدقّق حواجز انحراف مصادقة الجلسة والهوية والصلاحيات.
#[must_use]
pub fn audit_session_auth_drift(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();

    // 1 & 5: All functions (free, impl, trait) for expected-secret params & caller scope slices
    visit_all_fn_sigs(parsed, &mut |sig, ctx| {
        let aliases = ctx.aliases;
        let fn_name = sig.ident.to_string();
        let line = sig.ident.span().start().line;
        if is_auth_fn_name(&fn_name) {
            for arg in &sig.inputs {
                if let FnArg::Typed(pt) = arg
                    && let Some(pname) = pat_simple_ident(&pt.pat)
                {
                    let stripped = pname.strip_prefix('_').unwrap_or(&pname);
                    if matches_expected_secret_suffix(stripped) {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "caller_expected_secret_param",
                            line,
                            item_name: sig.ident.to_string(),
                            detail: format!(
                                "security-drift lint: auth/verify function `{fn_name}` must not accept caller-supplied expected secret parameter `{pname}`; verify credentials against an authoritative verifier/store instead"
                            ),
                        });
                        break;
                    }
                }
            }
        }
        if is_auth_transition_fn_name(&fn_name) {
            for arg in &sig.inputs {
                if let FnArg::Typed(pt) = arg
                    && type_is_ident_resolved(&pt.ty, "bool", aliases)
                {
                    let pname = pat_simple_ident(&pt.pat).unwrap_or_else(|| "flag".to_owned());
                    findings.push(SecurityAuditFinding {
                        audit: "security",
                        kind: "auth_raw_bool_transition",
                        line,
                        item_name: sig.ident.to_string(),
                        detail: format!(
                            "security-drift lint: auth/MFA transition `{fn_name}` must not accept raw `bool` parameter `{pname}: bool`; require a sealed cryptographic verifier or capability token instead"
                        ),
                    });
                    break;
                }
            }
        }
        if is_scope_authz_fn_name(&fn_name) {
            for arg in &sig.inputs {
                if let FnArg::Typed(pt) = arg
                    && let Some(pname) = pat_simple_ident(&pt.pat)
                {
                    let stripped = pname.strip_prefix('_').unwrap_or(&pname);
                    if CALLER_SCOPE_PARAMS.contains(&stripped)
                        && type_is_string_slice_or_vec(&pt.ty, aliases)
                    {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "caller_scope_slice_param",
                            line,
                            item_name: sig.ident.to_string(),
                            detail: format!(
                                "security-drift lint: authorization helper `{fn_name}` must not accept caller-supplied scope/permission slice parameter `{pname}`; bind issued scopes inside a sealed `ActorContext` minted by `SessionVerifier`/`AuthIssuer` instead"
                            ),
                        });
                    }
                }
            }
        }
    });

    // 2 & 4: `impl Session` & `impl Actor`/`ActorContext` (inherent + From/TryFrom/Default)
    visit_impls(parsed, &mut |imp, ctx| {
        audit_session_and_actor_impl(imp, ctx.aliases, &mut findings);
    });

    // 3: Ephemeral `RefCell<Vec<String>>` inside `*Session` structs
    visit_structs(parsed, &mut |st, ctx| {
        let aliases = ctx.aliases;
        let name = st.ident.to_string();
        if !name.ends_with("Session") {
            return;
        }
        let Fields::Named(named) = &st.fields else {
            return;
        };
        for field in &named.named {
            if type_is_refcell_vec_string(&field.ty, aliases) {
                let detail = format!(
                    "security-drift lint: `{name}` must not embed an ephemeral `RefCell<Vec<String>>` audit log field (makes Session `!Send + !Sync` and drops audit history on drop); use an external `AuditSink` instead"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "session_refcell_audit_log",
                    line: field.span().start().line,
                    item_name: name,
                    detail,
                });
                break;
            }
        }
    });

    findings
}

// ---------------------------------------------------------------------------
// 5. Self-attesting provenance structs (`#[derive(Deserialize)]` + `trusted_builder`)
// ---------------------------------------------------------------------------

/// يرفض البنى المشتقّة أو المطبّقة يدويًا لـ `Deserialize` التي تضم حقل `trusted_builder`.
#[must_use]
pub fn audit_provenance_structs(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut type_aliases: HashMap<String, String> = HashMap::new();
    visit_type_aliases(parsed, &mut |ta, _ctx| {
        if let Some(target) = last_type_ident(&ta.ty) {
            type_aliases.insert(ta.ident.to_string(), target.to_string());
        }
    });

    let mut manual_deserialize_types: HashSet<Cow<'_, str>> = HashSet::new();
    visit_impls(parsed, &mut |imp, ctx| {
        let aliases = ctx.aliases;
        if let Some((None, trait_path, _)) = &imp.trait_
            && let Some(last) = trait_path.segments.last()
        {
            let tr_name = last.ident.to_string();
            let is_deserialize = tr_name == "Deserialize"
                || (trait_path.segments.len() == 1
                    && alias_resolves_to(&tr_name, "Deserialize", aliases));
            if is_deserialize && let Some(ty_ident) = last_type_ident(&imp.self_ty) {
                let ty_name = ty_ident.to_string();
                let mut current: &str = &ty_name;
                for _ in 0..8 {
                    if let Some(targets) = aliases.get(current) {
                        for t in targets {
                            if let Some(seg) = t.rsplit("::").next() {
                                manual_deserialize_types.insert(Cow::Owned(seg.to_owned()));
                            }
                        }
                    }
                    if let Some(next) = type_aliases.get(current)
                        && next != &ty_name
                        && manual_deserialize_types.insert(Cow::Borrowed(next.as_str()))
                    {
                        current = next.as_str();
                        continue;
                    }
                    break;
                }
                manual_deserialize_types.insert(Cow::Owned(ty_name));
            }
        }
    });

    let mut findings = Vec::new();
    visit_structs(parsed, &mut |st, ctx| {
        let aliases = ctx.aliases;
        let name = st.ident.to_string();
        let is_deserializable =
            attrs_may_have_derive_with_aliases(&st.attrs, "Deserialize", aliases)
                || manual_deserialize_types.contains(name.as_str());
        if !is_deserializable {
            return;
        }
        let Fields::Named(named) = &st.fields else {
            return;
        };
        if named
            .named
            .iter()
            .any(|f| f.ident.as_ref().is_some_and(|id| id == "trusted_builder"))
        {
            let detail = format!(
                "security-drift lint: deserializable struct `{name}` must not define a self-attesting `trusted_builder` field; pin the trusted builder identity and verifying key on a non-`Deserialize` server trust root"
            );
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "self_attesting_provenance_struct",
                line: st.ident.span().start().line,
                item_name: name,
                detail,
            });
        }
    });
    findings
}

// ---------------------------------------------------------------------------
// 6. Public Newtype tuple structs must keep their inner field private
// ---------------------------------------------------------------------------

/// يرفض البنى الصفّية العامة أحادية الحقل (Newtype) التي تكشف حقلها الداخلي (`pub`, `pub(crate)`, `pub(super)`).
#[must_use]
pub fn audit_newtype_privacy(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ex_ast_core::ast::ItemWalkOptions::default().with_skip_cfg_test(true);
    ex_ast_core::ast::walk_expanded_items(parsed, opts, &mut |item, _ctx| {
        let Item::Struct(st) = item else {
            return;
        };
        if matches!(st.vis, Visibility::Inherited) {
            return;
        }
        let Fields::Unnamed(unnamed) = &st.fields else {
            return;
        };
        if unnamed.unnamed.len() != 1 {
            return;
        }
        if !matches!(unnamed.unnamed[0].vis, Visibility::Inherited) {
            let name = st.ident.to_string();
            let detail = format!(
                "newtype-privacy lint: public single-field tuple struct `{name}` exposes its inner field (must keep `Visibility::Inherited` so construction invariants cannot be bypassed)"
            );
            findings.push(SecurityAuditFinding {
                audit: "newtype_privacy",
                kind: "public_newtype_field",
                line: st.ident.span().start().line,
                item_name: name,
                detail,
            });
        }
    });
    findings
}
