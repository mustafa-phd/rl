//! حواجز انحراف مصادقة الجلسة وبنى التصديق الذاتي وخصوصية بنى Newtype.

use std::collections::HashSet;

use ex_ast_core::ast::{
    ParsedSource, alias_resolves_to, attrs_may_have_derive_with_aliases, collect_alias_candidates,
};
use ex_ast_core::shared::{last_type_ident, strip_raw_ident};
use syn::spanned::Spanned;
use syn::{Fields, FnArg, Item, Visibility};

use super::SecurityAuditFinding;
use super::helpers::{
    audit_session_and_actor_impl, is_auth_fn_name, is_auth_transition_fn_name,
    is_scope_authz_fn_name, matches_expected_secret_suffix, pat_simple_ident,
    type_is_ident_resolved, type_is_refcell_vec_string, type_is_string_slice_or_vec,
    visit_all_fn_sigs, visit_impls, visit_structs,
};

pub(super) const CALLER_EXPECTED_SECRET_SUFFIXES: &[&str] = &[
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

pub(super) const ACTOR_PRIVILEGED_CTORS: &[&str] = &[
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

pub(super) const VERIFIER_PARAM_TYPES: &[&str] = &[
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
        let fn_name = strip_raw_ident(&sig.ident);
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
        let name = strip_raw_ident(&st.ident);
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

/// يرفض البنى المشتقّة أو المطبّقة يدويًا لـ `Deserialize` التي تضم حقل `trusted_builder`.
#[must_use]
pub fn audit_provenance_structs(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let resolver = parsed.local_type_resolver();
    let mut manual_deserialize_types: HashSet<String> = HashSet::new();
    visit_impls(parsed, &mut |imp, ctx| {
        let aliases = ctx.aliases;
        if let Some((None, trait_path, _)) = &imp.trait_
            && let Some(last) = trait_path.segments.last()
        {
            let tr_name = strip_raw_ident(&last.ident);
            let is_deserialize = tr_name == "Deserialize"
                || (trait_path.segments.len() == 1
                    && alias_resolves_to(&tr_name, "Deserialize", aliases));
            if is_deserialize {
                if let Some(ty_ident) = last_type_ident(&imp.self_ty) {
                    let ty_name = strip_raw_ident(ty_ident);
                    for cand in collect_alias_candidates(&ty_name, aliases) {
                        manual_deserialize_types.insert(cand.to_owned());
                    }
                    manual_deserialize_types.insert(ty_name);
                }
                let mut visiting = HashSet::new();
                let _ = resolver.type_matches_resolved(
                    &imp.self_ty,
                    &mut visiting,
                    &mut |resolved, _| {
                        if let Some(id) = last_type_ident(resolved) {
                            let clean = strip_raw_ident(id);
                            for cand in collect_alias_candidates(&clean, aliases) {
                                manual_deserialize_types.insert(cand.to_owned());
                            }
                            manual_deserialize_types.insert(clean);
                        }
                        false
                    },
                );
            }
        }
    });

    let mut findings = Vec::new();
    visit_structs(parsed, &mut |st, ctx| {
        let aliases = ctx.aliases;
        let name = strip_raw_ident(&st.ident);
        let is_deserializable =
            attrs_may_have_derive_with_aliases(&st.attrs, "Deserialize", aliases)
                || manual_deserialize_types.contains(name.as_str());
        if !is_deserializable {
            return;
        }
        let Fields::Named(named) = &st.fields else {
            return;
        };
        if named.named.iter().any(|f| {
            f.ident
                .as_ref()
                .is_some_and(|id| strip_raw_ident(id) == "trusted_builder")
        }) {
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
            let name = strip_raw_ident(&st.ident);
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
