//! استنتاج نوع الخروج الصالح لحلقات `repeat_with` عند استهلاكها عبر `for` أو أساليب المكرّر.

use syn::{Block, Expr, ExprForLoop, ExprMethodCall, Stmt};

use super::super::shadow::{call_matches_name, macro_is_diverging, unwrap_transparent};
use super::super::spin_path::IterExitKind;
use super::iter_method_exit_kind;
use crate::ParsedSource;
use ex_ast_core::ast::symbol_resolver::path_is_convert_identity;
use ex_ast_core::ast::{
    ConstBoolScope, expr_is_unconditional_terminator_in, ident_eq, ident_name, pat_binds_ident,
};

fn iter_chain_preserves_repeat_with_item(expr: &Expr, parsed: &ParsedSource) -> bool {
    let mut cur = unwrap_transparent(expr);
    for _ in 0..32 {
        match cur {
            Expr::Call(ec) if call_matches_name(ec, "repeat_with", parsed) => return true,
            Expr::MethodCall(mc) => {
                let m = ident_name(&mc.method);
                if matches!(m.as_str(), "take" | "fuse" | "step_by" | "peekable") {
                    cur = unwrap_transparent(&mc.receiver);
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    false
}

fn expr_is_ident_path(expr: &Expr, target: &str) -> bool {
    matches!(
        unwrap_transparent(expr),
        Expr::Path(ep)
            if ep.qself.is_none() && ep.path.get_ident().is_some_and(|id| ident_eq(id, target))
    )
}

pub(super) fn repeat_with_consuming_exit_kind(
    mc: &ExprMethodCall,
    iter_cl: Option<&syn::ExprClosure>,
    parsed: &ParsedSource,
) -> IterExitKind {
    if !iter_chain_preserves_repeat_with_item(&mc.receiver, parsed) {
        return IterExitKind::None;
    }
    let method = ident_name(&mc.method);
    let base_kind = iter_method_exit_kind(method.as_str());
    match base_kind {
        IterExitKind::Bool(b) => {
            if let Some(cl) = iter_cl
                && cl.inputs.len() == 1
                && let Some(syn::Pat::Ident(pi)) = cl.inputs.first()
            {
                let param = ident_name(&pi.ident);
                if expr_is_ident_path(&cl.body, &param) {
                    return IterExitKind::Bool(b);
                }
                if let Expr::Unary(eu) = unwrap_transparent(&cl.body)
                    && matches!(eu.op, syn::UnOp::Not(_))
                    && expr_is_ident_path(&eu.expr, &param)
                {
                    return IterExitKind::Bool(!b);
                }
            }
            if iter_cl.is_none()
                && let Some(arg0) = mc.args.first()
                && let Expr::Path(ep) = unwrap_transparent(arg0)
                && path_is_convert_identity(ep, Some(parsed), &[])
            {
                return IterExitKind::Bool(b);
            }
            IterExitKind::None
        }
        IterExitKind::TryBreak => {
            if let Some(cl) = iter_cl
                && cl.inputs.len() == 1
                && let Some(syn::Pat::Ident(pi)) = cl.inputs.first()
                && expr_is_ident_path(&cl.body, &ident_name(&pi.ident))
            {
                return IterExitKind::TryBreak;
            }
            IterExitKind::None
        }
        IterExitKind::None => IterExitKind::None,
    }
}

fn block_unconditionally_exits_loop(block: &Block) -> bool {
    let mut empty_scope = ConstBoolScope::default();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Expr(expr, _) => {
                let cur = unwrap_transparent(expr);
                if matches!(cur, Expr::Return(_) | Expr::Break(_)) {
                    return true;
                }
                if matches!(cur, Expr::Continue(_))
                    || expr_is_unconditional_terminator_in(cur, &mut empty_scope)
                {
                    return false;
                }
            }
            Stmt::Macro(sm) if macro_is_diverging(&sm.mac) => return true,
            _ => {}
        }
    }
    false
}

pub(super) fn for_loop_repeat_with_exit_kind(
    ef: &ExprForLoop,
    parsed: &ParsedSource,
) -> IterExitKind {
    if !iter_chain_preserves_repeat_with_item(&ef.expr, parsed) {
        return IterExitKind::None;
    }
    let syn::Pat::Ident(pi) = &*ef.pat else {
        return IterExitKind::None;
    };
    let var = ident_name(&pi.ident);
    let mut empty_scope = ConstBoolScope::default();
    for stmt in &ef.body.stmts {
        match stmt {
            Stmt::Local(l) if pat_binds_ident(&l.pat, &var) => {
                return IterExitKind::None;
            }
            Stmt::Macro(sm) if macro_is_diverging(&sm.mac) => {
                return IterExitKind::None;
            }
            Stmt::Expr(expr, _) => {
                let cur = unwrap_transparent(expr);
                if let Expr::If(eif) = cur {
                    let is_pos = expr_is_ident_path(&eif.cond, &var);
                    let is_neg = matches!(
                        unwrap_transparent(&eif.cond),
                        Expr::Unary(eu)
                            if matches!(eu.op, syn::UnOp::Not(_))
                                && expr_is_ident_path(&eu.expr, &var)
                    );
                    if is_pos && block_unconditionally_exits_loop(&eif.then_branch) {
                        return IterExitKind::Bool(true);
                    }
                    if is_neg && block_unconditionally_exits_loop(&eif.then_branch) {
                        return IterExitKind::Bool(false);
                    }
                }
                if matches!(cur, Expr::Continue(_) | Expr::Break(_) | Expr::Return(_))
                    || expr_is_unconditional_terminator_in(cur, &mut empty_scope)
                {
                    return IterExitKind::None;
                }
            }
            _ => {}
        }
    }
    IterExitKind::None
}
