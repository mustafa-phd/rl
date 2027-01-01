//! AST-backed primitive facade, CMS error erasure, EdDSA order, and sealed-trait audit (`primitive_facade`).

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::{Expr, Fields, Type, TypeParamBound, UseTree, Visibility, WherePredicate};

use super::SecurityAuditFinding;

const FORBIDDEN_TOKEN_FACADE_FNS: &[&str] = &[
    "sign_jws_hs256",
    "sign_jws_hs256_with_typ",
    "verify_jws_hs256",
    "verify_jws_hs256_with_typ",
];
const CMS_TYPED_FROM_ERRORS: &[&str] = &[
    "MediaValidationError",
    "IdempotencyError",
    "SessionRegistryError",
];
const PRIMITIVE_ERASURE_KEYWORDS: &[&str] = &[
    "media",
    "idempotency",
    "session",
    "mediavalidationerror",
    "idempotencyerror",
    "sessionregistryerror",
];

fn push_pf(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: String,
    detail: String,
) {
    findings.push(SecurityAuditFinding {
        audit: "primitive_facade",
        kind,
        line,
        item_name,
        detail,
    });
}

fn collect_use_leaf_names(tree: &UseTree, out: &mut Vec<String>) {
    match tree {
        UseTree::Path(p) => collect_use_leaf_names(&p.tree, out),
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_leaf_names(item, out);
            }
        }
        UseTree::Name(n) => {
            let s = ident_to_owned_stripped(&n.ident);
            if s != "self" && s != "_" {
                out.push(s);
            }
        }
        UseTree::Rename(r) => {
            let s = ident_to_owned_stripped(&r.rename);
            if s != "_" {
                out.push(s);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn use_tree_reexports_cms_error(tree: &UseTree) -> bool {
    let UseTree::Path(p1) = tree else {
        return false;
    };
    if !ident_eq_raw(&p1.ident, "mini_cms_core") {
        return false;
    }
    let UseTree::Path(p2) = p1.tree.as_ref() else {
        return false;
    };
    if !ident_eq_raw(&p2.ident, "error") {
        return false;
    }
    match p2.tree.as_ref() {
        UseTree::Glob(_) => true,
        UseTree::Name(n) => ident_eq_raw(&n.ident, "CmsError"),
        UseTree::Group(g) => g.items.iter().any(|it| match it {
            UseTree::Name(n) => ident_eq_raw(&n.ident, "CmsError"),
            UseTree::Glob(_) => true,
            _ => false,
        }),
        _ => false,
    }
}

fn is_path_ending(expr: &Expr, a: &str, b: &str) -> bool {
    let Expr::Path(ep) = expr else {
        return false;
    };
    let segs: Vec<_> = ep.path.segments.iter().collect();
    segs.len() >= 2
        && ident_eq_raw(&segs[segs.len() - 2].ident, a)
        && ident_eq_raw(&segs[segs.len() - 1].ident, b)
}

fn check_cms_error_erasure(call: &syn::ExprCall, findings: &mut Vec<SecurityAuditFinding>) {
    if !is_path_ending(&call.func, "CmsError", "Internal") {
        return;
    }
    let Some(Expr::Call(cow_call)) = call.args.first() else {
        return;
    };
    if !is_path_ending(&cow_call.func, "Cow", "Owned") {
        return;
    }
    let Some(Expr::Macro(mac)) = cow_call.args.first() else {
        return;
    };
    if !mac
        .mac
        .path
        .segments
        .last()
        .is_some_and(|s| ident_eq_raw(&s.ident, "format"))
    {
        return;
    }
    let tokens_lower = mac.mac.tokens.to_string().to_ascii_lowercase();
    if PRIMITIVE_ERASURE_KEYWORDS
        .iter()
        .any(|kw| tokens_lower.contains(kw))
    {
        push_pf(
            findings,
            "cms_error_erasure",
            line_of(call.span()),
            "CmsError::Internal".to_owned(),
            String::new(),
        );
    }
}

fn trait_has_sealed_supertrait(tr: &syn::ItemTrait) -> bool {
    let bound_is_sealed = |b: &TypeParamBound| -> bool {
        if let TypeParamBound::Trait(tb) = b {
            let segs: Vec<_> = tb.path.segments.iter().collect();
            segs.len() >= 2
                && ident_eq_raw(&segs[segs.len() - 2].ident, "sealed")
                && ident_eq_raw(&segs[segs.len() - 1].ident, "Sealed")
        } else {
            false
        }
    };
    if tr.supertraits.iter().any(bound_is_sealed) {
        return true;
    }
    if let Some(wc) = &tr.generics.where_clause {
        for pred in &wc.predicates {
            if let WherePredicate::Type(pt) = pred
                && let Type::Path(tp) = &pt.bounded_ty
                && tp.path.is_ident("Self")
                && pt.bounds.iter().any(bound_is_sealed)
            {
                return true;
            }
        }
    }
    false
}

fn audit_eddsa_verify_fn(
    block: &syn::Block,
    fn_line: usize,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut seq = 0usize;
    let mut sig_ord: Option<usize> = None;
    let mut hdr_ord: Option<usize> = None;
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        if let AstEvent::Expr(Expr::Call(c)) = ev
            && let Expr::Path(ep) = c.func.as_ref()
        {
            seq += 1;
            let segs: Vec<_> = ep.path.segments.iter().collect();
            if segs
                .last()
                .is_some_and(|s| ident_eq_raw(&s.ident, "verify_eddsa_signature_only"))
                && sig_ord.is_none()
            {
                sig_ord = Some(seq);
            } else if segs.len() >= 2
                && ident_eq_raw(&segs[segs.len() - 2].ident, "ValidatedJwtHeader")
                && ident_eq_raw(&segs[segs.len() - 1].ident, "validate_eddsa")
                && hdr_ord.is_none()
            {
                hdr_ord = Some(seq);
            }
        }
        WalkAction::Continue
    });
    let state = match (sig_ord, hdr_ord) {
        (Some(s), Some(h)) if s < h => "ok",
        (Some(_), Some(_)) => "header_before_sig",
        _ => "missing_calls",
    };
    push_pf(
        findings,
        "eddsa_verify_fn_state",
        fn_line,
        "verify_jwt_eddsa".to_owned(),
        state.to_owned(),
    );
}

/// Audits primitive facades, `CmsError` typed `#[from]` variants/erasure, EdDSA verify ordering, and sealed traits.
#[must_use]
pub fn audit_primitive_facade(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let file = ctx.parsed.file();
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();

    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::ItemEnum(en) => {
                let name = ident_to_owned_stripped(&en.ident);
                if name == "AllowedMime" || name == "AllowedImageMime" {
                    push_pf(
                        &mut findings,
                        "mirrored_mime_enum",
                        line_of(en.ident.span()),
                        name.clone(),
                        String::new(),
                    );
                }
                if name == "TokenError" && matches!(en.vis, Visibility::Public(_)) {
                    push_pf(
                        &mut findings,
                        "forbidden_token_error_wrapper",
                        line_of(en.ident.span()),
                        name.clone(),
                        String::new(),
                    );
                }
                for v in &en.variants {
                    let fields_iter: Box<dyn Iterator<Item = &syn::Field>> = match &v.fields {
                        Fields::Unnamed(u) => Box::new(u.unnamed.iter()),
                        Fields::Named(n) => Box::new(n.named.iter()),
                        Fields::Unit => Box::new(std::iter::empty()),
                    };
                    for f in fields_iter {
                        let has_from = f.attrs.iter().any(|a| a.path().is_ident("from"));
                        if !has_from {
                            continue;
                        }
                        if let Type::Path(tp) = &f.ty
                            && let Some(last) = tp.path.segments.last()
                        {
                            let ty_name = ident_to_owned_stripped(&last.ident);
                            if CMS_TYPED_FROM_ERRORS.contains(&ty_name.as_str()) {
                                push_pf(
                                    &mut findings,
                                    "cms_typed_from_variant",
                                    line_of(f.span()),
                                    ty_name,
                                    name.clone(),
                                );
                            }
                        }
                    }
                }
            }
            AstEvent::ItemStruct(st) => {
                for f in &st.fields {
                    let ty_str = f.ty.to_token_stream().to_string();
                    if !ty_str.contains("BoundedTtlStore") {
                        continue;
                    }
                    let fname = f
                        .ident
                        .as_ref()
                        .map(ident_to_owned_stripped)
                        .unwrap_or_default();
                    let mentions_session = ty_str
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .any(|tok| tok.contains("Session"));
                    if fname == "sessions" || mentions_session {
                        push_pf(
                            &mut findings,
                            "bespoke_session_ttl",
                            line_of(st.ident.span()),
                            ident_to_owned_stripped(&st.ident),
                            fname,
                        );
                    }
                }
            }
            AstEvent::ItemUse(u) if matches!(u.vis, Visibility::Public(_)) => {
                if use_tree_reexports_cms_error(&u.tree) {
                    push_pf(
                        &mut findings,
                        "cms_error_core_reexport",
                        line_of(u.use_token.span),
                        "CmsError".to_owned(),
                        String::new(),
                    );
                }
                if let UseTree::Path(p) = &u.tree
                    && ident_eq_raw(&p.ident, "token_primitives")
                {
                    let mut syms = Vec::new();
                    collect_use_leaf_names(&p.tree, &mut syms);
                    for sym in syms {
                        push_pf(
                            &mut findings,
                            "pub_use_token_primitives_sym",
                            line_of(u.use_token.span),
                            sym,
                            String::new(),
                        );
                    }
                }
            }
            AstEvent::ItemFn(f) if matches!(f.vis, Visibility::Public(_)) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                if FORBIDDEN_TOKEN_FACADE_FNS.contains(&name.as_str()) {
                    push_pf(
                        &mut findings,
                        "forbidden_token_facade_fn",
                        line_of(f.sig.ident.span()),
                        name.clone(),
                        String::new(),
                    );
                }
                if name == "verify_jwt_eddsa" {
                    audit_eddsa_verify_fn(
                        &f.block,
                        line_of(f.sig.ident.span()),
                        skip_cfg_test,
                        &mut findings,
                    );
                }
            }
            AstEvent::ItemTrait(tr)
                if matches!(tr.vis, Visibility::Public(_)) && trait_has_sealed_supertrait(tr) =>
            {
                push_pf(
                    &mut findings,
                    "sealed_pub_trait",
                    line_of(tr.ident.span()),
                    ident_to_owned_stripped(&tr.ident),
                    String::new(),
                );
            }
            AstEvent::Expr(Expr::Call(c)) => check_cms_error_erasure(c, &mut findings),
            _ => {}
        }
        WalkAction::Continue
    });

    findings
}
