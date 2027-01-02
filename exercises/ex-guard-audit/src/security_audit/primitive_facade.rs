//! AST-backed primitive facade, CMS error erasure, EdDSA order, and sealed-trait audit (`primitive_facade`).

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, line_of, type_has_ident_matching, type_mentions_ident,
    with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{Expr, Type, TypeParamBound, UseTree, Visibility, WherePredicate};

use super::{FindingSink, SecurityAuditFinding};
use crate::audit_context::{AstPassKind, AstPassRule, AstPassSession, AuditContext};

const AUDIT: &str = "primitive_facade";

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
    let mut rev = ep.path.segments.iter().rev();
    matches!(
        (rev.next(), rev.next()),
        (Some(last), Some(prev)) if ident_eq_raw(&prev.ident, a) && ident_eq_raw(&last.ident, b)
    )
}

fn check_cms_error_erasure(call: &syn::ExprCall, sink: &mut FindingSink<'_>) {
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
        sink.push(
            "cms_error_erasure",
            line_of(call.span()),
            "CmsError::Internal",
            "",
        );
    }
}

fn trait_has_sealed_supertrait(tr: &syn::ItemTrait) -> bool {
    let bound_is_sealed = |b: &TypeParamBound| -> bool {
        if let TypeParamBound::Trait(tb) = b {
            let mut rev = tb.path.segments.iter().rev();
            matches!(
                (rev.next(), rev.next()),
                (Some(last), Some(prev))
                    if ident_eq_raw(&prev.ident, "sealed")
                        && ident_eq_raw(&last.ident, "Sealed")
            )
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
    sink: &mut FindingSink<'_>,
) {
    let mut seq = 0usize;
    let mut sig_ord: Option<usize> = None;
    let mut hdr_ord: Option<usize> = None;
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        if let AstEvent::Expr(Expr::Call(c)) = ev
            && let Expr::Path(ep) = c.func.as_ref()
        {
            seq += 1;
            let mut rev = ep.path.segments.iter().rev();
            let last = rev.next();
            let prev = rev.next();
            if last.is_some_and(|s| ident_eq_raw(&s.ident, "verify_eddsa_signature_only"))
                && sig_ord.is_none()
            {
                sig_ord = Some(seq);
            } else if prev.is_some_and(|s| ident_eq_raw(&s.ident, "ValidatedJwtHeader"))
                && last.is_some_and(|s| ident_eq_raw(&s.ident, "validate_eddsa"))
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
    sink.push("eddsa_verify_fn_state", fn_line, "verify_jwt_eddsa", state);
}

fn audit_enum_primitive_facade(en: &syn::ItemEnum, sink: &mut FindingSink<'_>) {
    with_stripped_ident(&en.ident, |name| {
        if name == "AllowedMime" || name == "AllowedImageMime" {
            sink.push("mirrored_mime_enum", line_of(en.ident.span()), name, "");
        }
        if name == "TokenError" && matches!(en.vis, Visibility::Public(_)) {
            sink.push(
                "forbidden_token_error_wrapper",
                line_of(en.ident.span()),
                name,
                "",
            );
        }
        for v in &en.variants {
            for f in v.fields.iter() {
                if !f.attrs.iter().any(|a| a.path().is_ident("from")) {
                    continue;
                }
                if let Type::Path(tp) = &f.ty
                    && let Some(last) = tp.path.segments.last()
                {
                    with_stripped_ident(&last.ident, |ty_name| {
                        if CMS_TYPED_FROM_ERRORS.contains(&ty_name) {
                            sink.push("cms_typed_from_variant", line_of(f.span()), ty_name, name);
                        }
                    });
                }
            }
        }
    });
}

struct PrimitiveFacadeSession;

impl<'ast> AstPassSession<'ast> for PrimitiveFacadeSession {
    fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        ctx: &AuditContext<'ast>,
        findings: &mut Vec<SecurityAuditFinding>,
    ) {
        let mut sink = FindingSink::new(AUDIT, findings);
        match ev {
            AstEvent::ItemEnum(en) => audit_enum_primitive_facade(en, &mut sink),
            AstEvent::ItemStruct(st) => {
                for f in &st.fields {
                    if !type_mentions_ident(&f.ty, "BoundedTtlStore") {
                        continue;
                    }
                    let fname = f
                        .ident
                        .as_ref()
                        .map(ident_to_owned_stripped)
                        .unwrap_or_default();
                    let mentions_session =
                        type_has_ident_matching(&f.ty, &mut |tok| tok.contains("Session"));
                    if fname == "sessions" || mentions_session {
                        sink.push(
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
                    sink.push(
                        "cms_error_core_reexport",
                        line_of(u.use_token.span),
                        "CmsError",
                        "",
                    );
                }
                if let UseTree::Path(p) = &u.tree
                    && ident_eq_raw(&p.ident, "token_primitives")
                {
                    let mut syms = Vec::new();
                    collect_use_leaf_names(&p.tree, &mut syms);
                    for sym in syms {
                        sink.push(
                            "pub_use_token_primitives_sym",
                            line_of(u.use_token.span),
                            sym,
                            "",
                        );
                    }
                }
            }
            AstEvent::ItemFn(f) if matches!(f.vis, Visibility::Public(_)) => {
                let skip_cfg_test = ctx.skip_cfg_test();
                with_stripped_ident(&f.sig.ident, |name| {
                    if FORBIDDEN_TOKEN_FACADE_FNS.contains(&name) {
                        sink.push(
                            "forbidden_token_facade_fn",
                            line_of(f.sig.ident.span()),
                            name,
                            "",
                        );
                    }
                    if name == "verify_jwt_eddsa" {
                        audit_eddsa_verify_fn(
                            &f.block,
                            line_of(f.sig.ident.span()),
                            skip_cfg_test,
                            &mut sink,
                        );
                    }
                });
            }
            AstEvent::ItemTrait(tr)
                if matches!(tr.vis, Visibility::Public(_)) && trait_has_sealed_supertrait(tr) =>
            {
                sink.push(
                    "sealed_pub_trait",
                    line_of(tr.ident.span()),
                    ident_to_owned_stripped(&tr.ident),
                    "",
                );
            }
            AstEvent::Expr(Expr::Call(c)) => check_cms_error_erasure(c, &mut sink),
            _ => {}
        }
    }
}

/// قاعدة [`AstPassRule`] لواجهات البدائيات وأخطاء `CmsError` وترتيب EdDSA والسمات المختومة.
pub struct PrimitiveFacadeRule;

impl AstPassRule for PrimitiveFacadeRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::FileEvents
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(PrimitiveFacadeSession)
    }
}

/// Audits primitive facades, `CmsError` typed `#[from]` variants/erasure, EdDSA verify ordering, and sealed traits.
#[must_use]
pub fn audit_primitive_facade(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&PrimitiveFacadeRule])
}
