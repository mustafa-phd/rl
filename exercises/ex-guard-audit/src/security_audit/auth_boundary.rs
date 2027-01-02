//! AST rules for projection/slug DTO boundaries, `PolicyAuthority` capabilities,
//! extra raw-bool auth transitions, and primitive policy enum/issuer guardrails.

use crate::security_audit::level_hygiene_helpers::eval_const_bool;
use crate::security_audit::{FindingSink, SecurityAuditFinding};
use crate::{AstPassKind, AstPassRule, AstPassSession, AuditContext};
use ex_ast_core::ast::attrs::attrs_have_derive_with_polarity;
use ex_ast_core::ast::cfg::CfgPolarity;
use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_expr_prod_prunable,
};
use ex_ast_core::ast::{ItemWalkContext, attrs_is_test_only};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, last_type_ident, line_of, type_mentions_ident,
    with_stripped_ident,
};
use std::collections::HashSet;
use syn::{Expr, Fields, FnArg, ImplItem, Item, Pat, Stmt, Type, Visibility};
const AUDIT: &str = "auth_boundary";
fn is_raw_bool_type(ty: &Type, bool_aliases: Option<&HashSet<String>>) -> bool {
    match ty {
        Type::Group(g) => is_raw_bool_type(&g.elem, bool_aliases),
        Type::Paren(p) => is_raw_bool_type(&p.elem, bool_aliases),
        Type::Reference(r) => is_raw_bool_type(&r.elem, bool_aliases),
        Type::Path(tp) if tp.qself.is_none() => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let segs = &tp.path.segments;
            let is_core_or_std = segs
                .first()
                .is_some_and(|s| ident_eq_raw(&s.ident, "core") || ident_eq_raw(&s.ident, "std"));
            let seg1_is = |name| {
                segs.iter()
                    .nth(1)
                    .is_some_and(|s| ident_eq_raw(&s.ident, name))
            };
            if (segs.len() == 1 && ident_eq_raw(&last.ident, "bool"))
                || (segs.len() == 3
                    && is_core_or_std
                    && seg1_is("primitive")
                    && ident_eq_raw(&last.ident, "bool"))
                || (segs.len() == 1
                    && bool_aliases
                        .is_some_and(|a| with_stripped_ident(&last.ident, |n| a.contains(n))))
            {
                return true;
            }
            let is_option = ident_eq_raw(&last.ident, "Option")
                && (segs.len() == 1 || (segs.len() == 3 && is_core_or_std && seg1_is("option")));
            is_option
                && matches!(&last.arguments, syn::PathArguments::AngleBracketed(ab) if ab.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner) if is_raw_bool_type(inner, bool_aliases))
                }))
        }
        _ => false,
    }
}
fn collect_bool_type_aliases(file: &syn::File) -> HashSet<String> {
    fn walk<'a>(items: &'a [Item], out: &mut Vec<(String, &'a Type)>) {
        for item in items {
            match item {
                Item::Type(it) => out.push((ident_to_owned_stripped(&it.ident), &it.ty)),
                Item::Mod(im) => {
                    if let Some((_, inner)) = &im.content {
                        walk(inner, out);
                    }
                }
                _ => {}
            }
        }
    }
    let mut raw = Vec::new();
    walk(&file.items, &mut raw);
    let mut resolved = HashSet::new();
    for _ in 0..8 {
        let before = resolved.len();
        for &(ref name, ty) in &raw {
            if !resolved.contains(name.as_str()) && is_raw_bool_type(ty, Some(&resolved)) {
                resolved.insert(name.as_str().to_owned());
            }
        }
        if resolved.len() == before {
            break;
        }
    }
    resolved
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
            let mut segs = tp.path.segments.iter();
            tp.path.segments.len() == 1
                || (tp.path.segments.len() == 3
                    && segs.next().is_some_and(|s| {
                        ident_eq_raw(&s.ident, "std") || ident_eq_raw(&s.ident, "alloc")
                    })
                    && segs
                        .next()
                        .is_some_and(|s| ident_eq_raw(&s.ident, "string")))
        }
        _ => false,
    }
}
fn sig_has_raw_bool_param_with(sig: &syn::Signature, aliases: Option<&HashSet<String>>) -> bool {
    sig.inputs
        .iter()
        .any(|arg| matches!(arg, FnArg::Typed(pt) if is_raw_bool_type(&pt.ty, aliases)))
}
pub(super) fn sig_has_raw_bool_param(sig: &syn::Signature) -> bool {
    sig_has_raw_bool_param_with(sig, None)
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
            if segs
                .windows(2)
                .any(|w| matches!(w, [a, b] if a == "Role" && b == "Viewer"))
            {
                found = true;
                return WalkAction::Break;
            }
        }
        WalkAction::Continue
    });
    found
}

fn check_can_edit_post_fn(sig: &syn::Signature, block: &syn::Block, sink: &mut FindingSink<'_>) {
    let has_can_edit = sig
        .inputs
        .iter()
        .any(|arg| matches!(arg, FnArg::Typed(pt) if type_mentions_ident(&pt.ty, "CanEditPost")));
    if has_can_edit && block_mentions_role_viewer(block) {
        with_stripped_ident(&sig.ident, |fn_name| {
            sink.push(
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

fn collect_called_idents(block: &syn::Block) -> HashSet<String> {
    let mut out = HashSet::new();
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        if let AstEvent::Stmt(Stmt::Item(Item::Fn(_))) = ev {
            return WalkAction::SkipChildren;
        }
        if let AstEvent::Expr(Expr::Call(node)) = ev
            && let Expr::Path(ep) = node.func.as_ref()
            && ep.qself.is_none()
            && ep.path.segments.len() == 1
            && let Some(first) = ep.path.segments.first()
        {
            out.insert(ident_to_owned_stripped(&first.ident));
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
        AstEvent::Stmt(Stmt::Item(Item::Fn(f))) => {
            let name = ident_to_owned_stripped(&f.sig.ident);
            if name.starts_with('_') || !called_vars.contains(&name) {
                return WalkAction::SkipChildren;
            }
        }
        AstEvent::Stmt(Stmt::Expr(Expr::Closure(_), Some(_))) => return WalkAction::SkipChildren,
        AstEvent::Expr(Expr::If(node)) => match eval_const_bool(&node.cond) {
            Some(false) => {
                if let Some((_, else_branch)) = &node.else_branch {
                    scan_live_abac_expr(else_branch, owner, called_vars, out);
                }
                return WalkAction::SkipChildren;
            }
            Some(true) => {
                let _ = walk_block_prod_prunable(&node.then_branch, false, |bev, _| {
                    handle_abac_event(bev, owner, called_vars, out)
                });
                return WalkAction::SkipChildren;
            }
            None => {}
        },
        AstEvent::Expr(Expr::While(node)) if eval_const_bool(&node.cond) == Some(false) => {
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
                        let is_recursive = ep.path.segments.iter().rev().nth(1).is_some_and(|s| {
                            with_stripped_ident(&s.ident, |prev| {
                                prev == "Self" || owner.is_some_and(|o| o == prev)
                            })
                        });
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
    sink: &mut FindingSink<'_>,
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
        sink.push(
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
        sink.push(
            "evaluate_abac_missing_ct_verify",
            line,
            "evaluate_abac",
            "security-drift lint: `fn evaluate_abac` must verify subject authority tags in constant time (`ct_eq`) and fail closed with `UntrustedAuthority`",
        );
    }
}

fn check_extra_bool_fn(
    sig: &syn::Signature,
    bool_aliases: &HashSet<String>,
    sink: &mut FindingSink<'_>,
) {
    if !sig_has_raw_bool_param_with(sig, Some(bool_aliases)) {
        return;
    }
    let line = line_of(sig.ident.span());
    with_stripped_ident(&sig.ident, |fn_name| {
        if fn_name == "split_jwt_parts" {
            sink.push(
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
            sink.push(
                "cors_cred_raw_bool",
                line,
                fn_name,
                format!(
                    "security-drift lint: `CorsAllowOrigin::{fn_name}` must not accept raw `bool` parameters; use explicit `CorsCredentialsMode` enum instead"
                ),
            );
        }
        if fn_name == "sanitize_graphql_error" {
            sink.push(
                "graphql_sanitize_raw_bool",
                line,
                fn_name,
                "security-drift lint: `fn sanitize_graphql_error` must not accept raw `bool` parameters; use explicit `FieldSuggestionPolicy` enum instead",
            );
        }
    });
}

fn check_struct_item(
    st: &syn::ItemStruct,
    bool_aliases: &HashSet<String>,
    sink: &mut FindingSink<'_>,
) {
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
                                    sink.push(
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
                        sink.push(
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
                .filter(|t| attrs_have_derive_with_polarity(&st.attrs, t, CfgPolarity::MayHold))
                .collect();
            if !bad.is_empty() {
                sink.push(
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
        if st
            .fields
            .iter()
            .any(|f| is_raw_bool_type(&f.ty, Some(bool_aliases)))
        {
            if let Some(&(_, kind, msg)) = POLICY_BOOL_MSGS.iter().find(|&&(p, _, _)| p == name) {
                sink.push(kind, line, name, msg);
            }
            if st
                .fields
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited))
            {
                sink.push("struct_has_raw_bool_and_pub", line, name, "");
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

#[derive(Default)]
struct AuthBoundarySession {
    seen_pa_impls: HashSet<&'static str>,
    bool_aliases: HashSet<String>,
}

impl<'ast> AstPassSession<'ast> for AuthBoundarySession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ItemWalkContext<'_>,
        ctx: &AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        let skip_cfg_test = ctx.skip_cfg_test();
        let mut sink = FindingSink::new(AUDIT, out);
        match item {
            Item::Struct(st) if !(skip_cfg_test && attrs_is_test_only(&st.attrs)) => {
                check_struct_item(st, &self.bool_aliases, &mut sink);
            }
            Item::Fn(func) if !(skip_cfg_test && attrs_is_test_only(&func.attrs)) => {
                check_can_edit_post_fn(&func.sig, &func.block, &mut sink);
                check_evaluate_abac_fn(&func.sig, &func.block, None, &mut sink);
                check_extra_bool_fn(&func.sig, &self.bool_aliases, &mut sink);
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
                        && self.seen_pa_impls.insert(tr)
                    {
                        sink.push(
                            "policy_authority_copy_clone_impl",
                            imp.impl_token.span.start().line,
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
                    sink.push(
                        "https_issuer_expect",
                        imp.impl_token.span.start().line,
                        "HttpsIssuer",
                        "security-drift lint: `impl HttpsIssuer` must not call `.expect(` inside accessors; slice pre-validated cached offsets instead",
                    );
                }
                for member in &imp.items {
                    if let ImplItem::Fn(m) = member
                        && !(skip_cfg_test && attrs_is_test_only(&m.attrs))
                    {
                        check_can_edit_post_fn(&m.sig, &m.block, &mut sink);
                        check_evaluate_abac_fn(&m.sig, &m.block, owner.as_deref(), &mut sink);
                        check_extra_bool_fn(&m.sig, &self.bool_aliases, &mut sink);
                    }
                }
            }
            _ => {}
        }
    }
}

/// قاعدة [`AstPassRule`] أحادية التمرير لحدود المصادقة وقدرات `PolicyAuthority` وDTOs.
pub struct AuthBoundaryRule;

impl AstPassRule for AuthBoundaryRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ExpandedItems
    }
    fn new_session<'ast>(&self, ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(AuthBoundarySession {
            seen_pa_impls: HashSet::new(),
            bool_aliases: collect_bool_type_aliases(ctx.parsed.file()),
        })
    }
}

/// Audits projection/slug boundaries, `PolicyAuthority` capabilities, extra raw-bool auth params,
/// and primitive security policy enum/issuer guardrails via `syn` 2 AST.
#[must_use]
pub fn audit_auth_boundary(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&AuthBoundaryRule])
}
