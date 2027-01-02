//! Global expression/item drift scanner for `security_drift`.

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_file_prunable};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
    use_tree_mentions_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Expr, Lit, Type, UseTree};

use super::security_drift::{
    expr_is_at_jwt_lit, expr_is_header_typ, is_checked_arith_expr, is_some_call,
};

pub(super) fn is_hashset_string(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if !ident_eq_raw(&last.ident, "HashSet") {
        return false;
    }
    let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
        return false;
    };
    ab.args.iter().any(|arg| {
        matches!(
            arg,
            syn::GenericArgument::Type(Type::Path(inner))
                if inner.path.segments.last().is_some_and(|s| ident_eq_raw(&s.ident, "String"))
        )
    })
}

pub(super) struct GlobalDriftSummary {
    pub(super) case_sensitive_typ_line: Option<usize>,
    pub(super) checked_arith_ord_line: Option<usize>,
    pub(super) has_validate_fragment_graph: bool,
    pub(super) recursive_dfs_line: Option<usize>,
    pub(super) pasetors_implicit_line: Option<usize>,
}

pub(super) fn scan_global_drift(file: &syn::File, skip_cfg_test: bool) -> GlobalDriftSummary {
    let mut out = GlobalDriftSummary {
        case_sensitive_typ_line: None,
        checked_arith_ord_line: None,
        has_validate_fragment_graph: false,
        recursive_dfs_line: None,
        pasetors_implicit_line: None,
    };

    let _ = walk_file_prunable(file, false, |ev, _| {
        match ev {
            AstEvent::Item(it) if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) => {
                return WalkAction::SkipChildren;
            }
            AstEvent::Expr(Expr::Binary(node)) => {
                if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_))
                    && ((expr_is_header_typ(&node.left) && expr_is_at_jwt_lit(&node.right))
                        || (expr_is_at_jwt_lit(&node.left) && expr_is_header_typ(&node.right)))
                    && out.case_sensitive_typ_line.is_none()
                {
                    out.case_sensitive_typ_line = Some(node.span().start().line.max(1));
                }
                if matches!(node.op, BinOp::Lt(_) | BinOp::Le(_))
                    && is_checked_arith_expr(&node.left)
                    && is_some_call(&node.right)
                    && out.checked_arith_ord_line.is_none()
                {
                    out.checked_arith_ord_line = Some(node.span().start().line.max(1));
                }
            }
            AstEvent::Attribute(attr) => {
                if out.checked_arith_ord_line.is_none()
                    && super::any_effective_ident_name_value(
                        attr,
                        "doc",
                        ex_ast_core::ast::cfg::CfgPolarity::MayHold,
                        &mut |nv| {
                            if let Expr::Lit(el) = &nv.value
                                && let Lit::Str(ls) = &el.lit
                            {
                                let doc_text = ls.value();
                                (doc_text.contains("checked_mul(")
                                    || doc_text.contains("checked_add(")
                                    || doc_text.contains("checked_sub("))
                                    && (doc_text.contains("<= Some(")
                                        || doc_text.contains("< Some(")
                                        || doc_text.contains("<=Some(")
                                        || doc_text.contains("<Some("))
                            } else {
                                false
                            }
                        },
                    )
                {
                    out.checked_arith_ord_line = Some(attr.pound_token.span.start().line.max(1));
                }
            }
            AstEvent::ItemFn(node) => {
                if ident_eq_raw(&node.sig.ident, "validate_fragment_graph") {
                    out.has_validate_fragment_graph = true;
                }
                if ident_eq_raw(&node.sig.ident, "dfs") && out.recursive_dfs_line.is_none() {
                    out.recursive_dfs_line = Some(line_of(node.sig.ident.span()));
                }
            }
            AstEvent::Path(path) => {
                let segs: Vec<String> = path
                    .segments
                    .iter()
                    .map(|s| ident_to_owned_stripped(&s.ident))
                    .collect();
                if segs.first().is_some_and(|s| s == "pasetors")
                    && segs.iter().any(|s| s == "ImplicitAssertion")
                    && out.pasetors_implicit_line.is_none()
                {
                    out.pasetors_implicit_line = Some(path.span().start().line.max(1));
                }
            }
            AstEvent::ItemUse(node) => {
                if let UseTree::Path(p) = &node.tree
                    && ident_eq_raw(&p.ident, "pasetors")
                    && use_tree_mentions_ident(&p.tree, "ImplicitAssertion")
                    && out.pasetors_implicit_line.is_none()
                {
                    out.pasetors_implicit_line = Some(node.use_token.span.start().line.max(1));
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
    out
}
