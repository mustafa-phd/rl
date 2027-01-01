//! AST rules for projection/slug DTO boundaries, `PolicyAuthority` capabilities,
//! extra raw-bool auth transitions, and primitive policy enum/issuer guardrails.

use std::collections::HashSet;

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_expr_prod_prunable,
};
use ex_ast_core::ast::{ItemWalkOptions, attrs_is_test_only, walk_expanded_items};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, last_type_ident, line_of, with_stripped_ident,
};
use quote::ToTokens;
use syn::{Expr, Fields, FnArg, ImplItem, Item, Pat, Stmt, Type, Visibility};

fn has_derive_attr(attrs: &[syn::Attribute], target: &str) -> bool {
    let mut found = false;
    for attr in attrs {
        if attr.path().is_ident("derive") {
            let _ = attr.parse_nested_meta(|meta| {
                if meta
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq_raw(&s.ident, target))
                {
                    found = true;
                }
                Ok(())
            });
        }
    }
    found
}

use crate::AuditContext;
use crate::security_audit::SecurityAuditFinding;

const EXTRA_AUTH_BOOL_FNS: &[&str] = &[
    "login",
    "step_up",
    "verify_password",
    "verify_credentials",
    "verify_totp",
    "verify_passkey",
];

fn is_raw_bool_type(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => is_raw_bool_type(&g.elem),
        Type::Paren(p) => is_raw_bool_type(&p.elem),
        Type::Reference(r) => is_raw_bool_type(&r.elem),
        Type::Path(tp) => {
            if tp.qself.is_some() {
                return false;
            }
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let seg0 = &tp.path.segments[0].ident;
            let is_core_or_std = ident_eq_raw(seg0, "core") || ident_eq_raw(seg0, "std");
            let is_bool_path = (tp.path.segments.len() == 1 && ident_eq_raw(&last.ident, "bool"))
                || (tp.path.segments.len() == 3
                    && is_core_or_std
                    && ident_eq_raw(&tp.path.segments[1].ident, "primitive")
                    && ident_eq_raw(&last.ident, "bool"));
            if is_bool_path {
                return true;
            }
            let is_option = ident_eq_raw(&last.ident, "Option")
                && (tp.path.segments.len() == 1
                    || (tp.path.segments.len() == 3
                        && is_core_or_std
                        && ident_eq_raw(&tp.path.segments[1].ident, "option")));
            if is_option && let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                return ab.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner) if is_raw_bool_type(inner))
                });
            }
            false
        }
        _ => false,
    }
}

fn is_raw_string_type(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => is_raw_string_type(&g.elem),
        Type::Paren(p) => is_raw_string_type(&p.elem),
        Type::Path(tp) if tp.qself.is_none() => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            if !ident_eq_raw(&last.ident, "String") {
                return false;
            }
            let seg0 = &tp.path.segments[0].ident;
            tp.path.segments.len() == 1
                || (tp.path.segments.len() == 3
                    && (ident_eq_raw(seg0, "std") || ident_eq_raw(seg0, "alloc"))
                    && ident_eq_raw(&tp.path.segments[1].ident, "string"))
        }
        _ => false,
    }
}

fn struct_has_raw_bool_field(fields: &Fields) -> bool {
    fields.iter().any(|f| is_raw_bool_type(&f.ty))
}

fn sig_has_raw_bool_param(sig: &syn::Signature) -> bool {
    sig.inputs
        .iter()
        .any(|arg| matches!(arg, FnArg::Typed(pt) if is_raw_bool_type(&pt.ty)))
}

fn type_mentions_ident(ty: &Type, target: &str) -> bool {
    ty.to_token_stream()
        .to_string()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| tok == target)
}

fn block_mentions_role_viewer(block: &syn::Block) -> bool {
    let mut found = false;
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        if let AstEvent::Path(path) = ev {
            let segs: Vec<String> = path
                .segments
                .iter()
                .map(|s| ident_to_owned_stripped(&s.ident))
                .collect();
            if segs.windows(2).any(|w| w[0] == "Role" && w[1] == "Viewer") {
                found = true;
                return WalkAction::Break;
            }
        }
        WalkAction::Continue
    });
    found
}

fn check_can_edit_post_fn(
    sig: &syn::Signature,
    block: &syn::Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let has_can_edit = sig
        .inputs
        .iter()
        .any(|arg| matches!(arg, FnArg::Typed(pt) if type_mentions_ident(&pt.ty, "CanEditPost")));
    if has_can_edit && block_mentions_role_viewer(block) {
        with_stripped_ident(&sig.ident, |fn_name| {
            push_ab(
                findings,
                "can_edit_post_role_viewer",
                line_of(sig.ident.span()),
                fn_name,
                format!(
                    "security-drift lint: handler `{fn_name}` extracts `CanEditPost` and must match `actor.projection()` (`EditScope`) instead of handling unreachable `Role::Viewer`"
                ),
            );
        });
    }
}

fn is_bool_lit_false(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(el) => matches!(&el.lit, syn::Lit::Bool(lb) if !lb.value),
        Expr::Paren(p) => is_bool_lit_false(&p.expr),
        Expr::Group(g) => is_bool_lit_false(&g.expr),
        _ => false,
    }
}

fn collect_called_idents(block: &syn::Block) -> HashSet<String> {
    let mut out = HashSet::new();
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        if let AstEvent::Expr(Expr::Call(node)) = ev
            && let Expr::Path(ep) = node.func.as_ref()
            && ep.qself.is_none()
            && ep.path.segments.len() == 1
        {
            out.insert(ident_to_owned_stripped(&ep.path.segments[0].ident));
        }
        WalkAction::Continue
    });
    out
}

#[derive(Default)]
struct LiveAbacSummary {
    has_ct_eq: bool,
    has_untrusted_authority: bool,
    has_non_recursive_delegation: bool,
}

fn scan_live_abac_expr(
    expr: &Expr,
    owner: Option<&str>,
    called_vars: &HashSet<String>,
    out: &mut LiveAbacSummary,
) {
    let _ = walk_expr_prod_prunable(expr, false, |ev, _| {
        handle_abac_event(ev, owner, called_vars, out)
    });
}

fn handle_abac_event(
    ev: AstEvent<'_>,
    owner: Option<&str>,
    called_vars: &HashSet<String>,
    out: &mut LiveAbacSummary,
) -> WalkAction {
    match ev {
        AstEvent::Stmt(Stmt::Local(loc)) => {
            if let Some(init) = &loc.init
                && matches!(init.expr.as_ref(), Expr::Closure(_))
            {
                let var_name = match &loc.pat {
                    Pat::Ident(pi) => Some(ident_to_owned_stripped(&pi.ident)),
                    Pat::Type(pt) => match pt.pat.as_ref() {
                        Pat::Ident(pi) => Some(ident_to_owned_stripped(&pi.ident)),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(name) = var_name
                    && (name.starts_with('_') || !called_vars.contains(&name))
                {
                    return WalkAction::SkipChildren;
                }
            }
        }
        AstEvent::Stmt(Stmt::Expr(Expr::Closure(_), Some(_))) => return WalkAction::SkipChildren,
        AstEvent::Expr(Expr::If(node)) if is_bool_lit_false(&node.cond) => {
            if let Some((_, else_branch)) = &node.else_branch {
                scan_live_abac_expr(else_branch, owner, called_vars, out);
            }
            return WalkAction::SkipChildren;
        }
        AstEvent::Expr(Expr::While(node)) if is_bool_lit_false(&node.cond) => {
            return WalkAction::SkipChildren;
        }
        AstEvent::Expr(Expr::MethodCall(node)) => {
            with_stripped_ident(&node.method, |m| {
                if m == "ct_eq" || m == "verify_subject" {
                    out.has_ct_eq = true;
                }
                if m == "evaluate_abac" {
                    let is_self_recv = matches!(
                        node.receiver.as_ref(),
                        Expr::Path(ep) if ep.path.is_ident("self")
                    );
                    if !is_self_recv {
                        out.has_non_recursive_delegation = true;
                    }
                }
            });
        }
        AstEvent::Expr(Expr::Call(node)) => {
            if let Expr::Path(ep) = node.func.as_ref()
                && let Some(last) = ep.path.segments.last()
            {
                with_stripped_ident(&last.ident, |name| {
                    if name == "constant_time_eq" || name == "verify_subject" {
                        out.has_ct_eq = true;
                    }
                    if name == "evaluate_abac" {
                        let is_recursive = ep.path.segments.len() >= 2
                            && with_stripped_ident(
                                &ep.path.segments[ep.path.segments.len() - 2].ident,
                                |prev| prev == "Self" || owner.is_some_and(|o| o == prev),
                            );
                        if !is_recursive {
                            out.has_non_recursive_delegation = true;
                        }
                    }
                });
            }
        }
        AstEvent::Path(path)
            if path
                .segments
                .iter()
                .any(|s| ident_eq_raw(&s.ident, "UntrustedAuthority")) =>
        {
            out.has_untrusted_authority = true;
        }
        _ => {}
    }
    WalkAction::Continue
}

fn check_evaluate_abac_fn(
    sig: &syn::Signature,
    block: &syn::Block,
    owner: Option<&str>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if !ident_eq_raw(&sig.ident, "evaluate_abac") {
        return;
    }
    let line = line_of(sig.ident.span());
    let has_authority = matches!(owner, Some("PolicyAuthority" | "PolicyEvaluator"))
        || sig.inputs.iter().any(|arg| {
            matches!(
                arg,
                FnArg::Typed(pt)
                    if type_mentions_ident(&pt.ty, "PolicyAuthority")
                        || type_mentions_ident(&pt.ty, "PolicyEvaluator")
            )
        });
    if !has_authority {
        push_ab(
            findings,
            "evaluate_abac_missing_authority",
            line,
            "evaluate_abac",
            "security-drift lint: `fn evaluate_abac` must require a trusted `PolicyAuthority` or `PolicyEvaluator` to prevent subject forgery",
        );
        return;
    }
    let called_vars = collect_called_idents(block);
    let mut scanner = LiveAbacSummary::default();
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        handle_abac_event(ev, owner, &called_vars, &mut scanner)
    });
    let delegates = matches!(owner, Some("PolicyAuthority" | "PolicyEvaluator"))
        && scanner.has_non_recursive_delegation;
    if !delegates && !(scanner.has_ct_eq && scanner.has_untrusted_authority) {
        push_ab(
            findings,
            "evaluate_abac_missing_ct_verify",
            line,
            "evaluate_abac",
            "security-drift lint: `fn evaluate_abac` must verify subject authority tags in constant time (`ct_eq`) and fail closed with `UntrustedAuthority`",
        );
    }
}

fn push_ab(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    findings.push(SecurityAuditFinding {
        audit: "auth_boundary",
        kind,
        line,
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

fn check_extra_bool_fn(sig: &syn::Signature, findings: &mut Vec<SecurityAuditFinding>) {
    if !sig_has_raw_bool_param(sig) {
        return;
    }
    let line = line_of(sig.ident.span());
    with_stripped_ident(&sig.ident, |fn_name| {
        if EXTRA_AUTH_BOOL_FNS.contains(&fn_name) || fn_name.starts_with("verify_password_") {
            push_ab(
                findings,
                "extra_auth_raw_bool_param",
                line,
                fn_name,
                format!(
                    "security-drift lint: auth/MFA transition `{fn_name}` must not accept raw `bool` parameter; require a sealed cryptographic verifier or capability token instead"
                ),
            );
        }
        if fn_name == "split_jwt_parts" {
            push_ab(
                findings,
                "token_split_raw_bool",
                line,
                fn_name,
                "security-drift lint: `fn split_jwt_parts` must not accept raw `bool` parameters; use explicit `SignatureRequirement` enum instead",
            );
        }
        if matches!(
            fn_name,
            "validate_with_credentials" | "parse_with_credentials"
        ) {
            push_ab(
                findings,
                "cors_cred_raw_bool",
                line,
                fn_name,
                format!(
                    "security-drift lint: `CorsAllowOrigin::{fn_name}` must not accept raw `bool` parameters; use explicit `CorsCredentialsMode` enum instead"
                ),
            );
        }
        if fn_name == "sanitize_graphql_error" {
            push_ab(
                findings,
                "graphql_sanitize_raw_bool",
                line,
                fn_name,
                "security-drift lint: `fn sanitize_graphql_error` must not accept raw `bool` parameters; use explicit `FieldSuggestionPolicy` enum instead",
            );
        }
    });
}

fn check_struct_item(st: &syn::ItemStruct, findings: &mut Vec<SecurityAuditFinding>) {
    let line = line_of(st.ident.span());
    with_stripped_ident(&st.ident, |name| {
        if matches!(name, "CreateContentRequest" | "RenameSlugRequest") {
            match &st.fields {
                Fields::Named(nf) => {
                    for f in &nf.named {
                        if let Some(fi) = &f.ident {
                            with_stripped_ident(fi, |fname| {
                                if matches!(fname, "slug" | "new_slug") && is_raw_string_type(&f.ty)
                                {
                                    push_ab(
                                        findings,
                                        "raw_string_slug_dto",
                                        line_of(fi.span()),
                                        format!("{name}.{fname}"),
                                        format!(
                                            "security-drift lint: `{name}.{fname}` must use validated `Slug` (deserialized at the HTTP JSON boundary) instead of raw `String`"
                                        ),
                                    );
                                }
                            });
                        }
                    }
                }
                Fields::Unnamed(uf) => {
                    if uf.unnamed.iter().any(|f| is_raw_string_type(&f.ty)) {
                        push_ab(
                            findings,
                            "raw_string_slug_dto",
                            line,
                            format!("{name}.0"),
                            format!(
                                "security-drift lint: `{name}.0` must use validated `Slug` (deserialized at the HTTP JSON boundary) instead of raw `String`"
                            ),
                        );
                    }
                }
                Fields::Unit => {}
            }
        }
        if name == "PolicyAuthority" {
            let bad: Vec<&str> = ["Copy", "Clone"]
                .into_iter()
                .filter(|t| has_derive_attr(&st.attrs, t))
                .collect();
            if !bad.is_empty() {
                push_ab(
                    findings,
                    "policy_authority_copy_clone_derive",
                    line,
                    name,
                    format!(
                        "security-drift lint: `struct PolicyAuthority` must not derive `{}`; authority capabilities must be non-copyable and non-cloneable",
                        bad.join(", ")
                    ),
                );
            }
        }
        const POLICY_BOOL_MSGS: &[(&str, &str, &str)] = &[
            (
                "CacheKeyPolicy",
                "cache_key_policy_raw_bool",
                "security-drift lint: `struct CacheKeyPolicy` must not declare raw `bool` policy fields; use explicit `ProxyTrust` enum instead",
            ),
            (
                "JwtHeaderPolicy",
                "jwt_header_policy_raw_bool",
                "security-drift lint: `struct JwtHeaderPolicy` must not declare raw `bool` policy fields; use explicit `KidValidationMode` enum instead",
            ),
            (
                "GraphQlGuardPolicy",
                "graphql_policy_raw_bool",
                "security-drift lint: `struct GraphQlGuardPolicy` must not declare raw `bool` policy fields; use explicit `IntrospectionPolicy` and `FieldSuggestionPolicy` enums instead",
            ),
        ];
        if struct_has_raw_bool_field(&st.fields) {
            if let Some(&(_, kind, msg)) = POLICY_BOOL_MSGS.iter().find(|&&(p, _, _)| p == name) {
                push_ab(findings, kind, line, name, msg);
            }
            if st
                .fields
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited))
            {
                push_ab(findings, "struct_has_raw_bool_and_pub", line, name, "");
            }
        }
    });
}

fn impl_block_calls_expect(items: &[ImplItem]) -> bool {
    items.iter().any(|it| {
        let ImplItem::Fn(m) = it else {
            return false;
        };
        let mut found = false;
        let _ = walk_block_prod_prunable(&m.block, false, |ev, _| {
            if let AstEvent::Expr(Expr::MethodCall(node)) = ev
                && ident_eq_raw(&node.method, "expect")
            {
                found = true;
                return WalkAction::Break;
            }
            WalkAction::Continue
        });
        found
    })
}

/// Audits projection/slug boundaries, `PolicyAuthority` capabilities, extra raw-bool auth params,
/// and primitive security policy enum/issuer guardrails via `syn` 2 AST.
#[must_use]
pub fn audit_auth_boundary(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let skip_cfg_test = ctx.skip_cfg_test();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();
    let mut seen_pa_impls: HashSet<&'static str> = HashSet::new();

    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Struct(st) if !(skip_cfg_test && attrs_is_test_only(&st.attrs)) => {
            check_struct_item(st, &mut findings);
        }
        Item::Fn(func) if !(skip_cfg_test && attrs_is_test_only(&func.attrs)) => {
            check_can_edit_post_fn(&func.sig, &func.block, &mut findings);
            check_evaluate_abac_fn(&func.sig, &func.block, None, &mut findings);
            check_extra_bool_fn(&func.sig, &mut findings);
        }
        Item::Impl(imp) if !(skip_cfg_test && attrs_is_test_only(&imp.attrs)) => {
            let owner = last_type_ident(&imp.self_ty).map(ident_to_owned_stripped);
            if owner.as_deref() == Some("PolicyAuthority")
                && let Some((_, trait_path, _)) = &imp.trait_
                && let Some(last) = trait_path.segments.last()
            {
                let tname = if ident_eq_raw(&last.ident, "Copy") {
                    Some("Copy")
                } else if ident_eq_raw(&last.ident, "Clone") {
                    Some("Clone")
                } else {
                    None
                };
                if let Some(tr) = tname
                    && seen_pa_impls.insert(tr)
                {
                    push_ab(
                        &mut findings,
                        "policy_authority_copy_clone_impl",
                        imp.impl_token.span.start().line.max(1),
                        tr,
                        format!(
                            "security-drift lint: `struct PolicyAuthority` must not implement `{tr}`; authority capabilities must be non-copyable and non-cloneable"
                        ),
                    );
                }
            }
            if owner.as_deref() == Some("HttpsIssuer")
                && imp.trait_.is_none()
                && impl_block_calls_expect(&imp.items)
            {
                push_ab(
                    &mut findings,
                    "https_issuer_expect",
                    imp.impl_token.span.start().line.max(1),
                    "HttpsIssuer",
                    "security-drift lint: `impl HttpsIssuer` must not call `.expect(` inside accessors; slice pre-validated cached offsets instead",
                );
            }
            for member in &imp.items {
                if let ImplItem::Fn(m) = member
                    && !(skip_cfg_test && attrs_is_test_only(&m.attrs))
                {
                    check_can_edit_post_fn(&m.sig, &m.block, &mut findings);
                    check_evaluate_abac_fn(&m.sig, &m.block, owner.as_deref(), &mut findings);
                    check_extra_bool_fn(&m.sig, &mut findings);
                }
            }
        }
        _ => {}
    });

    findings
}
