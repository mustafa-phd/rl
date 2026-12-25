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

use syn::spanned::Spanned;
use syn::{
    Fields, FnArg, GenericArgument, ImplItem, Item, ItemFn, ItemImpl, ItemStruct, Pat,
    PathArguments, Type, Visibility,
};

mod async_blocking;
mod ct_and_headers;
mod extra_guards;
mod secret_guards;

use crate::ast::{
    ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases, collect_alias_candidates,
};
pub use async_blocking::{audit_blocking_in_async, audit_typestate_builder_option};
pub use ct_and_headers::{
    audit_constant_time_helpers, audit_from_request_parts_raw_headers, is_ct_equality_helper_name,
    is_ct_select_swap_helper_name,
};
pub use extra_guards::{
    audit_app_state_and_order_by, audit_primitive_policy_enums, audit_prod_panics,
    audit_stack_buf_zeroize, audit_ttl_store_hygiene,
};
pub(crate) use secret_guards::contains_ascii_case_insensitive;
pub use secret_guards::{audit_invariant_zeroize_guard, audit_token_issuer_secret};

/// نتيجة تدقيق أمني واحدة على مستوى شجرة الـ AST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityAuditFinding {
    pub audit: &'static str,
    pub kind: &'static str,
    pub line: usize,
    pub item_name: String,
    pub detail: String,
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
];

/// يرفض الحقول العامة على مستخرجات `FromRequestParts` والبنى الأمنية الحرجة.
#[must_use]
pub fn audit_auth_extractor_encapsulation(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut extractors: HashSet<String> = HashSet::new();
    visit_impls(parsed, &mut |imp, ctx| {
        if impl_is_from_request_parts(imp, ctx.aliases)
            && let Some(name) = last_type_ident(&imp.self_ty)
        {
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
                    if CALLER_EXPECTED_SECRET_SUFFIXES.contains(&stripped) {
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

    // 2 & 4: `impl Session` & `impl Actor`/`ActorContext`
    visit_impls(parsed, &mut |imp, ctx| {
        let aliases = ctx.aliases;
        if imp.trait_.is_some() {
            return;
        }
        let Some(raw_self_name) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let is_session =
            raw_self_name == "Session" || alias_resolves_to(&raw_self_name, "Session", aliases);
        if is_session {
            let state_is_authenticated = impl_self_type_args_mention(&imp.self_ty, "Authenticated")
                && !impl_self_type_args_mention(&imp.self_ty, "Unauthenticated");
            if !state_is_authenticated {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        let cname = m.sig.ident.to_string();
                        if matches!(
                            cname.as_str(),
                            "new" | "new_unauthenticated" | "unauthenticated"
                        ) && fn_params_have_role(&m.sig.inputs, aliases)
                        {
                            findings.push(SecurityAuditFinding {
                                audit: "security",
                                kind: "unauthenticated_session_role_ctor",
                                line: m.sig.ident.span().start().line,
                                item_name: format!("Session::{cname}"),
                                detail: format!(
                                    "security-drift lint: unauthenticated `Session::{cname}` must not accept caller-supplied `Role`; assign authoritative roles only after credential verification"
                                ),
                            });
                        }
                    }
                }
            }
        }
        let resolved_actor =
            if raw_self_name == "Actor" || alias_resolves_to(&raw_self_name, "Actor", aliases) {
                Some("Actor")
            } else if raw_self_name == "ActorContext"
                || alias_resolves_to(&raw_self_name, "ActorContext", aliases)
            {
                Some("ActorContext")
            } else {
                None
            };
        if let Some(self_name) = resolved_actor {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && matches!(m.vis, Visibility::Public(_))
                {
                    let fname = m.sig.ident.to_string();
                    if fn_params_have_verifier(&m.sig.inputs, aliases) {
                        continue;
                    }
                    if fn_params_have_role(&m.sig.inputs, aliases)
                        || ACTOR_PRIVILEGED_CTORS.contains(&fname.as_str())
                    {
                        findings.push(SecurityAuditFinding {
                            audit: "security",
                            kind: "unauthenticated_actor_role_mint",
                            line: m.sig.ident.span().start().line,
                            item_name: format!("{self_name}::{fname}"),
                            detail: format!(
                                "security-drift lint: unauthenticated `{self_name}::{fname}` must not mint `Role`/`ActorRole` privileges publicly; mint authenticated actors only through a sealed `SessionVerifier` or `AuthIssuer` boundary"
                            ),
                        });
                    }
                }
            }
        }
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
            type_aliases.insert(ta.ident.to_string(), target);
        }
    });

    let mut manual_deserialize_types: HashSet<String> = HashSet::new();
    visit_impls(parsed, &mut |imp, ctx| {
        let aliases = ctx.aliases;
        if let Some((None, trait_path, _)) = &imp.trait_
            && let Some(last) = trait_path.segments.last()
        {
            let tr_name = last.ident.to_string();
            let is_deserialize = tr_name == "Deserialize"
                || (trait_path.segments.len() == 1
                    && alias_resolves_to(&tr_name, "Deserialize", aliases));
            if is_deserialize && let Some(ty_name) = last_type_ident(&imp.self_ty) {
                let mut current: &str = &ty_name;
                for _ in 0..8 {
                    if let Some(targets) = aliases.get(current) {
                        for t in targets {
                            if let Some(seg) = t.rsplit("::").next() {
                                manual_deserialize_types.insert(seg.to_owned());
                            }
                        }
                    }
                    if let Some(next) = type_aliases.get(current)
                        && next != &ty_name
                        && manual_deserialize_types.insert(next.clone())
                    {
                        current = next.as_str();
                        continue;
                    }
                    break;
                }
                manual_deserialize_types.insert(ty_name);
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
