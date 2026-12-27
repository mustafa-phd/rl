//! فحص المتغيّرات المحلية المُعدَّلة (`=`, عوامل الإسناد المركّبة، `&mut`, `&raw mut`, `ref mut`)
//! لضمان عدم معاملة أي ربط `let mut` مُعدَّل كثابت منطقي داخل `ConstBoolScope`.

use std::collections::HashSet;

use syn::{BinOp, Block, Expr, Pat, Stmt};

use super::super::unwrap_transparent_expr;
use super::super::walker::{
    AstEvent, WalkAction, WalkContext, walk_block_prunable_with_ctx, walk_expr_prunable,
};
use super::expr_taint::collect_assign_lhs_idents;

fn is_compound_assign_op(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}

fn record_mutated_expr(expr: &Expr, out: &mut HashSet<String>) {
    let mut names = Vec::new();
    collect_assign_lhs_idents(expr, &mut names);
    for name in names {
        out.insert(name);
    }
    match unwrap_transparent_expr(expr) {
        Expr::Field(ef) => record_mutated_expr(&ef.base, out),
        Expr::Index(ei) => record_mutated_expr(&ei.expr, out),
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Deref(_)) => {
            record_mutated_expr(&eu.expr, out);
        }
        _ => {}
    }
}

fn pat_has_ref_mut(pat: &Pat) -> bool {
    match pat {
        Pat::Ident(pi) => {
            (pi.by_ref.is_some() && pi.mutability.is_some())
                || pi
                    .subpat
                    .as_ref()
                    .is_some_and(|(_, sub)| pat_has_ref_mut(sub))
        }
        Pat::Type(pt) => pat_has_ref_mut(&pt.pat),
        Pat::Paren(pp) => pat_has_ref_mut(&pp.pat),
        Pat::Reference(pr) => pat_has_ref_mut(&pr.pat),
        Pat::Tuple(pt) => pt.elems.iter().any(pat_has_ref_mut),
        Pat::Slice(ps) => ps.elems.iter().any(pat_has_ref_mut),
        Pat::TupleStruct(pts) => pts.elems.iter().any(pat_has_ref_mut),
        Pat::Struct(ps) => ps.fields.iter().any(|fp| pat_has_ref_mut(&fp.pat)),
        Pat::Or(po) => po.cases.iter().any(pat_has_ref_mut),
        _ => false,
    }
}

fn collect_mutated_event(ev: AstEvent<'_>, out: &mut HashSet<String>) -> WalkAction {
    match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::ExprAssign(assign) => {
            record_mutated_expr(&assign.left, out);
            WalkAction::Continue
        }
        AstEvent::ExprBinary(bin) if is_compound_assign_op(&bin.op) => {
            record_mutated_expr(&bin.left, out);
            WalkAction::Continue
        }
        AstEvent::ExprReference(er) if er.mutability.is_some() => {
            record_mutated_expr(&er.expr, out);
            WalkAction::Continue
        }
        AstEvent::ExprRawAddr(er) if matches!(er.mutability, syn::PointerMutability::Mut(_)) => {
            record_mutated_expr(&er.expr, out);
            WalkAction::Continue
        }
        AstEvent::Local(local) if pat_has_ref_mut(&local.pat) => {
            if let Some(init) = &local.init {
                record_mutated_expr(&init.expr, out);
            }
            WalkAction::Continue
        }
        AstEvent::ExprLet(el) if pat_has_ref_mut(&el.pat) => {
            record_mutated_expr(&el.expr, out);
            WalkAction::Continue
        }
        AstEvent::ExprMethodCall(mc) => {
            record_mutated_expr(&mc.receiver, out);
            WalkAction::Continue
        }
        AstEvent::ExprMatch(em) if em.arms.iter().any(|arm| pat_has_ref_mut(&arm.pat)) => {
            record_mutated_expr(&em.expr, out);
            WalkAction::Continue
        }
        AstEvent::TokenTrees(trees) => {
            for (idx, tt) in trees.iter().enumerate() {
                let proc_macro2::TokenTree::Ident(id) = tt else {
                    continue;
                };
                let preceded_by_mut = idx > 0
                    && matches!(&trees[idx - 1], proc_macro2::TokenTree::Ident(prev) if prev == "mut");
                let followed_by_single_eq = matches!(
                    trees.get(idx + 1),
                    Some(proc_macro2::TokenTree::Punct(p))
                        if p.as_char() == '='
                            && !matches!(
                                trees.get(idx + 2),
                                Some(proc_macro2::TokenTree::Punct(p2)) if p2.as_char() == '='
                            )
                );
                if preceded_by_mut || followed_by_single_eq {
                    out.insert(id.to_string());
                }
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    }
}

pub(super) fn collect_mutated_idents_in_block(block: &Block) -> HashSet<String> {
    let mut mutated = HashSet::new();
    let _ = walk_block_prunable_with_ctx(block, WalkContext::default(), true, |ev, _| {
        collect_mutated_event(ev, &mut mutated)
    });
    mutated
}

pub(super) fn collect_mutated_idents_in_expr(expr: &Expr) -> HashSet<String> {
    let mut mutated = HashSet::new();
    let _ = walk_expr_prunable(expr, true, |ev, _| collect_mutated_event(ev, &mut mutated));
    mutated
}
