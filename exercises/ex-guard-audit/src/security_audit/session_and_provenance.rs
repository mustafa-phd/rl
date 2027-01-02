//! حواجز انحراف مصادقة الجلسة وبنى التصديق الذاتي وخصوصية بنى Newtype.

use std::collections::HashSet;

use ex_ast_core::ast::attrs::attrs_have_any_derive_with_polarity;
use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::{
    alias_resolves_to, attrs_may_have_derive_with_aliases, collect_alias_candidates,
};
use ex_ast_core::shared::{
    LocalTypeResolver, ident_in_stripped_string_set, ident_to_owned_stripped, last_type_ident,
    with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Fields, FnArg, Item, Visibility};

use super::SecurityAuditFinding;
use super::helpers::{
    audit_session_and_actor_impl, is_auth_fn_name, is_auth_transition_fn_name,
    is_authoritative_verifier_ctor, is_scope_authz_fn_name, matches_expected_secret_suffix,
    pat_simple_ident, type_is_ident_in_scope, type_is_refcell_vec_string,
    type_is_string_slice_or_vec, type_mentions_any_ident_with_aliases,
    visit_all_fn_sigs_with_impl_and_cfg, visit_impls, visit_structs,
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

const EXTRA_AUTH_BOOL_FNS: &[&str] = &[
    "login",
    "step_up",
    "verify_password",
    "verify_credentials",
    "verify_totp",
    "verify_passkey",
];

const CALLER_SCOPE_PARAMS: &[&str] = &[
    "caller_scopes",
    "user_scopes",
    "scopes",
    "permissions",
    "grants",
];

const AUTH_DOMAIN_TYPES: &[&str] = &[
    "Session",
    "AuthSession",
    "MfaSession",
    "Actor",
    "ActorContext",
    "Role",
    "ActorRole",
    "ScopedToken",
    "Claims",
    "Principal",
    "Identity",
];

const AUTH_DOMAIN_PREFIXES: &[&str] = &[
    "Authenticated",
    "Verified",
    "Validated",
    "Authorized",
    "Elevated",
];

fn type_mentions_auth_domain(
    ty: &syn::Type,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    mod_path: &[String],
) -> bool {
    fn walk(
        ty: &syn::Type,
        aliases: &std::collections::HashMap<String, Vec<String>>,
        resolver: &LocalTypeResolver<'_>,
        mod_path: &[String],
        visiting: &mut HashSet<usize>,
    ) -> bool {
        resolver.type_matches_resolved_in_scope(ty, mod_path, visiting, &mut |inner, def_mod, v| {
            if type_mentions_any_ident_with_aliases(inner, AUTH_DOMAIN_TYPES, aliases) {
                return true;
            }
            match inner {
                syn::Type::Reference(r) => walk(&r.elem, aliases, resolver, def_mod, v),
                syn::Type::Slice(s) => walk(&s.elem, aliases, resolver, def_mod, v),
                syn::Type::Tuple(t) => t
                    .elems
                    .iter()
                    .any(|e| walk(e, aliases, resolver, def_mod, v)),
                syn::Type::Path(tp) => tp.path.segments.iter().any(|seg| {
                    with_stripped_ident(&seg.ident, |id| {
                        AUTH_DOMAIN_PREFIXES.iter().any(|p| id.starts_with(p))
                    }) || matches!(
                        &seg.arguments,
                        syn::PathArguments::AngleBracketed(ab)
                            if ab.args.iter().any(|a| matches!(
                                a,
                                syn::GenericArgument::Type(arg_ty)
                                    if walk(arg_ty, aliases, resolver, def_mod, v)
                            ))
                    )
                }),
                _ => false,
            }
        })
    }
    walk(ty, aliases, resolver, mod_path, &mut HashSet::new())
}

fn sig_returns_decision_or_auth(
    sig: &syn::Signature,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    mod_path: &[String],
) -> bool {
    let syn::ReturnType::Type(_, ret_ty) = &sig.output else {
        return false;
    };
    type_is_ident_in_scope(
        ret_ty,
        "bool",
        aliases,
        resolver,
        mod_path,
        &mut HashSet::new(),
    ) || resolver.type_matches_resolved_in_scope(
        ret_ty,
        mod_path,
        &mut HashSet::new(),
        &mut |inner, _, _| {
            type_mentions_any_ident_with_aliases(inner, &["Result", "Option"], aliases)
        },
    ) || type_mentions_auth_domain(ret_ty, aliases, resolver, mod_path)
}

fn sig_inputs_mention_auth_domain(
    sig: &syn::Signature,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    mod_path: &[String],
) -> bool {
    sig.inputs.iter().any(|arg| {
        matches!(arg, FnArg::Typed(pt) if type_mentions_auth_domain(&pt.ty, aliases, resolver, mod_path))
    })
}

fn is_auth_bool_param_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    [
        "mfa", "auth", "verif", "valid", "ok", "pass", "admin", "elevat", "trust", "grant",
        "allow", "permit", "confirm", "is_",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn is_caller_scope_param_name(stripped: &str) -> bool {
    CALLER_SCOPE_PARAMS.contains(&stripped)
        || stripped.ends_with("_scopes")
        || stripped.ends_with("_permissions")
        || stripped.ends_with("_grants")
}

fn collect_typed_pat_leaves<'a>(
    pat: &'a syn::Pat,
    ty: &'a syn::Type,
    out: &mut Vec<(String, &'a syn::Type)>,
) {
    let unwrapped_ty = ex_ast_core::shared::unwrap_type_parens_groups(ty);
    match pat {
        syn::Pat::Ident(pi) => out.push((ident_to_owned_stripped(&pi.ident), ty)),
        syn::Pat::Paren(pp) => collect_typed_pat_leaves(&pp.pat, ty, out),
        syn::Pat::Type(pt) => collect_typed_pat_leaves(&pt.pat, &pt.ty, out),
        syn::Pat::Reference(pr) => {
            if let syn::Type::Reference(tr) = unwrapped_ty {
                collect_typed_pat_leaves(&pr.pat, &tr.elem, out);
            } else {
                collect_typed_pat_leaves(&pr.pat, ty, out);
            }
        }
        syn::Pat::Tuple(pt) => {
            if let syn::Type::Tuple(tt) = unwrapped_ty
                && pt.elems.len() == tt.elems.len()
            {
                for (p_elem, t_elem) in pt.elems.iter().zip(tt.elems.iter()) {
                    collect_typed_pat_leaves(p_elem, t_elem, out);
                }
            } else {
                let mut names = Vec::new();
                ex_ast_core::ast::collect_pat_idents(pat, &mut names);
                for name in names {
                    out.push((name, ty));
                }
            }
        }
        _ => {}
    }
}

fn audit_session_auth_fn_sig(
    sig: &syn::Signature,
    impl_self_ty: Option<&syn::Type>,
    aliases: &std::collections::HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    mod_path: &[String],
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let (is_auth_fn, named_transition, is_scope_authz) =
        with_stripped_ident(&sig.ident, |fn_name| {
            (
                is_auth_fn_name(fn_name),
                is_auth_transition_fn_name(fn_name),
                is_scope_authz_fn_name(fn_name),
            )
        });
    let line = sig.ident.span().start().line;
    let returns_decision_or_auth = sig_returns_decision_or_auth(sig, aliases, resolver, mod_path);
    let returns_auth_domain = matches!(
        &sig.output,
        syn::ReturnType::Type(_, ret_ty)
            if type_mentions_auth_domain(ret_ty, aliases, resolver, mod_path)
    );
    let inputs_have_auth_domain = sig_inputs_mention_auth_domain(sig, aliases, resolver, mod_path);

    let mut param_leaves: Vec<(String, &syn::Type)> = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            let prev_len = param_leaves.len();
            collect_typed_pat_leaves(&pt.pat, &pt.ty, &mut param_leaves);
            if param_leaves.len() == prev_len {
                let pname = pat_simple_ident(&pt.pat).unwrap_or_else(|| "flag".to_owned());
                param_leaves.push((pname, &pt.ty));
            }
        }
    }

    if (is_auth_fn || returns_decision_or_auth || inputs_have_auth_domain)
        && !is_authoritative_verifier_ctor(sig, impl_self_ty, aliases)
    {
        for (pname, _) in &param_leaves {
            let stripped = pname.strip_prefix('_').unwrap_or(pname);
            if matches_expected_secret_suffix(stripped) {
                findings.push(SecurityAuditFinding {
                    audit: "session_auth",
                    kind: "caller_expected_secret_param",
                    line,
                    item_name: ex_ast_core::shared::ident_to_owned(&sig.ident),
                    detail: with_stripped_ident(&sig.ident, |fn_name| {
                        format!(
                            "security-drift lint: auth/verify function `{fn_name}` must not accept caller-supplied expected secret parameter `{pname}`; verify credentials against an authoritative verifier/store instead"
                        )
                    }),
                });
                break;
            }
        }
    }
    let mut reported_raw_bool = false;
    if named_transition || returns_auth_domain || inputs_have_auth_domain {
        for (pname, leaf_ty) in &param_leaves {
            if type_is_ident_in_scope(
                leaf_ty,
                "bool",
                aliases,
                resolver,
                mod_path,
                &mut HashSet::new(),
            ) {
                let structural_hit = returns_auth_domain
                    || (inputs_have_auth_domain && is_auth_bool_param_name(pname));
                if named_transition || structural_hit {
                    reported_raw_bool = true;
                    findings.push(SecurityAuditFinding {
                        audit: "session_auth",
                        kind: "auth_raw_bool_transition",
                        line,
                        item_name: ex_ast_core::shared::ident_to_owned(&sig.ident),
                        detail: with_stripped_ident(&sig.ident, |fn_name| {
                            format!(
                                "security-drift lint: auth/MFA transition `{fn_name}` must not accept raw `bool` parameter `{pname}: bool`; require a sealed cryptographic verifier or capability token instead"
                            )
                        }),
                    });
                    break;
                }
            }
        }
    }
    if !reported_raw_bool
        && with_stripped_ident(&sig.ident, |fn_name| {
            EXTRA_AUTH_BOOL_FNS.contains(&fn_name) || fn_name.starts_with("verify_password_")
        })
        && super::auth_boundary::sig_has_raw_bool_param(sig)
    {
        findings.push(SecurityAuditFinding {
            audit: "session_auth",
            kind: "extra_auth_raw_bool_param",
            line,
            item_name: ex_ast_core::shared::ident_to_owned(&sig.ident),
            detail: with_stripped_ident(&sig.ident, |fn_name| {
                format!(
                    "security-drift lint: auth/MFA transition `{fn_name}` must not accept raw `bool` parameter; require a sealed cryptographic verifier or capability token instead"
                )
            }),
        });
    }
    if is_scope_authz || returns_decision_or_auth || inputs_have_auth_domain {
        for (pname, leaf_ty) in &param_leaves {
            let stripped = pname.strip_prefix('_').unwrap_or(pname);
            if is_caller_scope_param_name(stripped)
                && type_is_string_slice_or_vec(leaf_ty, aliases, resolver, mod_path)
            {
                findings.push(SecurityAuditFinding {
                    audit: "session_auth",
                    kind: "caller_scope_slice_param",
                    line,
                    item_name: ex_ast_core::shared::ident_to_owned(&sig.ident),
                    detail: with_stripped_ident(&sig.ident, |fn_name| {
                        format!(
                            "security-drift lint: authorization helper `{fn_name}` must not accept caller-supplied scope/permission slice parameter `{pname}`; bind issued scopes inside a sealed `ActorContext` minted by `SessionVerifier`/`AuthIssuer` instead"
                        )
                    }),
                });
            }
        }
    }
}

/// يدقّق حواجز انحراف مصادقة الجلسة والهوية والصلاحيات.
#[must_use]
pub fn audit_session_auth_drift(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    let resolver = parsed.local_type_resolver();

    visit_all_fn_sigs_with_impl_and_cfg(parsed, skip_cfg_test, &mut |sig, impl_self_ty, ctx| {
        audit_session_auth_fn_sig(
            sig,
            impl_self_ty,
            ctx.aliases,
            resolver,
            ctx.mod_path,
            &mut findings,
        );
    });

    // 2 & 4: `impl Session` & `impl Actor`/`ActorContext` (inherent + From/TryFrom/Default)
    visit_impls(parsed, skip_cfg_test, &mut |imp, ctx| {
        audit_session_and_actor_impl(imp, ctx.aliases, &mut findings);
    });

    // 3: Ephemeral `RefCell<Vec<String>>` inside `*Session` structs (named and tuple structs)
    visit_structs(parsed, skip_cfg_test, &mut |st, ctx| {
        let aliases = ctx.aliases;
        if !with_stripped_ident(&st.ident, |name| name.ends_with("Session")) {
            return;
        }
        for field in &st.fields {
            if type_is_refcell_vec_string(&field.ty, aliases, resolver, ctx.mod_path) {
                let name = ident_to_owned_stripped(&st.ident);
                let detail = format!(
                    "security-drift lint: `{name}` must not embed an ephemeral `RefCell<Vec<String>>` audit log field (makes Session `!Send + !Sync` and drops audit history on drop); use an external `AuditSink` instead"
                );
                findings.push(SecurityAuditFinding {
                    audit: "session_auth",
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
pub fn audit_provenance_structs(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = parsed.local_type_resolver();
    let mut manual_deserialize_types: HashSet<String> = HashSet::new();
    visit_impls(parsed, skip_cfg_test, &mut |imp, ctx| {
        let aliases = ctx.aliases;
        if let Some((None, trait_path, _)) = &imp.trait_
            && let Some(last) = trait_path.segments.last()
        {
            let is_deserialize = with_stripped_ident(&last.ident, |tr_name| {
                tr_name == "Deserialize"
                    || (trait_path.segments.len() == 1
                        && alias_resolves_to(tr_name, "Deserialize", aliases))
            });
            if is_deserialize {
                if let Some(ty_ident) = last_type_ident(&imp.self_ty) {
                    let ty_name = ident_to_owned_stripped(ty_ident);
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
                            let clean = ident_to_owned_stripped(id);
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
    visit_structs(parsed, skip_cfg_test, &mut |st, ctx| {
        let aliases = ctx.aliases;
        let is_deserializable =
            attrs_may_have_derive_with_aliases(&st.attrs, "Deserialize", aliases)
                || ident_in_stripped_string_set(&st.ident, &manual_deserialize_types);
        if !is_deserializable {
            return;
        }
        let Fields::Named(named) = &st.fields else {
            return;
        };
        if named.named.iter().any(|f| {
            f.ident
                .as_ref()
                .is_some_and(|id| ex_ast_core::shared::ident_eq_raw(id, "trusted_builder"))
        }) {
            let name = ident_to_owned_stripped(&st.ident);
            let detail = format!(
                "security-drift lint: deserializable struct `{name}` must not define a self-attesting `trusted_builder` field; pin the trusted builder identity and verifying key on a non-`Deserialize` server trust root"
            );
            findings.push(SecurityAuditFinding {
                audit: "provenance",
                kind: "self_attesting_provenance_struct",
                line: st.ident.span().start().line,
                item_name: name,
                detail,
            });
        }
    });
    findings
}

fn type_is_zst_marker(
    ty: &syn::Type,
    aliases: &std::collections::HashMap<String, Vec<String>>,
) -> bool {
    match ex_ast_core::shared::unwrap_type_parens_groups(ty) {
        syn::Type::Tuple(t) => t.elems.is_empty(),
        syn::Type::Array(arr) => matches!(
            ex_ast_core::shared::unwrap_expr_parens_groups(&arr.len),
            syn::Expr::Lit(el) if matches!(&el.lit, syn::Lit::Int(li) if li.base10_digits() == "0")
        ),
        syn::Type::Path(tp) if tp.qself.is_none() => tp.path.segments.last().is_some_and(|seg| {
            with_stripped_ident(&seg.ident, |name| {
                matches!(name, "PhantomData" | "PhantomPinned")
                    || (tp.path.segments.len() == 1
                        && (alias_resolves_to(name, "PhantomData", aliases)
                            || alias_resolves_to(name, "PhantomPinned", aliases)))
            })
        }),
        _ => false,
    }
}

fn struct_has_dto_derive(attrs: &[syn::Attribute]) -> bool {
    attrs_have_any_derive_with_polarity(
        attrs,
        &["Serialize", "Deserialize", "Message"],
        CfgPolarity::MustHold,
    )
}

fn named_struct_is_exempt_from_newtype_privacy(st: &syn::ItemStruct, field: &syn::Field) -> bool {
    if struct_has_dto_derive(&st.attrs) {
        return true;
    }
    if with_stripped_ident(&st.ident, |name| {
        name.starts_with("CachePadded")
            || name.ends_with("Request")
            || name.ends_with("Response")
            || name.ends_with("Config")
            || name.ends_with("Options")
            || name.ends_with("Settings")
            || name.ends_with("Entry")
    }) {
        return true;
    }
    if let syn::Type::Path(tp) = ex_ast_core::shared::unwrap_type_parens_groups(&field.ty)
        && tp.qself.is_none()
        && let Some(last) = tp.path.segments.last()
        && with_stripped_ident(&last.ident, |ty_name| ty_name.starts_with("Atomic"))
    {
        return true;
    }
    false
}

fn check_newtype_privacy_item(
    item: &Item,
    walk_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    _ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let Item::Struct(st) = item else { return };
    if matches!(st.vis, Visibility::Inherited) {
        return;
    }
    let (is_named, kind_label, fields): (bool, &str, Vec<&syn::Field>) = match &st.fields {
        Fields::Unnamed(unnamed) => (false, "tuple", unnamed.unnamed.iter().collect()),
        Fields::Named(named) => (true, "named", named.named.iter().collect()),
        Fields::Unit => return,
    };
    let mut non_zst = fields
        .into_iter()
        .filter(|f| !type_is_zst_marker(&f.ty, walk_ctx.aliases));
    let Some(only_field) = non_zst.next() else {
        return;
    };
    if non_zst.next().is_some()
        || (is_named && named_struct_is_exempt_from_newtype_privacy(st, only_field))
        || matches!(only_field.vis, Visibility::Inherited)
    {
        return;
    }
    let name = ident_to_owned_stripped(&st.ident);
    let detail = format!(
        "newtype-privacy lint: public single-field {kind_label} struct `{name}` exposes its inner field (must keep `Visibility::Inherited` so construction invariants cannot be bypassed)"
    );
    findings.push(SecurityAuditFinding {
        audit: "newtype_privacy",
        kind: "public_newtype_field",
        line: st.ident.span().start().line,
        item_name: name,
        detail,
    });
}

/// قاعدة تمرير AST موحّدة لرفض البنى العامة أحادية الحقل التي تكشف حقلها الداخلي.
pub const NEWTYPE_PRIVACY_RULE: crate::audit_context::ExpandedItemPassRule =
    crate::audit_context::ExpandedItemPassRule {
        on_item: check_newtype_privacy_item,
        skip_fn_blocks: false,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };

/// يرفض البنى العامة أحادية الحقل الدلالي التي تكشف حقلها الداخلي (`pub`, `pub(crate)`, `pub(super)`).
#[must_use]
pub fn audit_newtype_privacy(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::audit_context::run_ast_pass_rules(ctx, &[&NEWTYPE_PRIVACY_RULE])
}
