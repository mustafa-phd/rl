//! أدوات مساعدة مشتركة لاجتياز التعابير الفرعية المنتِجة للقيم وفحص الشرائح الفارغة
//! عبر حراس `ex-ast-core` و`ex-guard-kit`.

use std::ops::ControlFlow;

use syn::{BinOp, Expr, Stmt};

use super::aliases::ident_eq;
use super::pat_expr::{expr_int_literal, expr_is_plain_ident, unwrap_transparent_expr};

fn walk_value_expr_children<'a>(
    expr: &'a Expr,
    f: &mut impl FnMut(&'a Expr) -> ControlFlow<()>,
) -> Option<ControlFlow<()>> {
    Some(match expr {
        Expr::Paren(e) => f(&e.expr),
        Expr::Group(e) => f(&e.expr),
        Expr::Unary(e) => f(&e.expr),
        Expr::Reference(e) => f(&e.expr),
        Expr::Let(e) => f(&e.expr),
        Expr::Cast(e) => f(&e.expr),
        Expr::Field(e) => f(&e.base),
        Expr::Try(e) => f(&e.expr),
        Expr::RawAddr(e) => f(&e.expr),
        Expr::Binary(e) => [&e.left, &e.right].into_iter().try_for_each(|c| f(c)),
        Expr::Assign(e) => [&e.left, &e.right].into_iter().try_for_each(|c| f(c)),
        Expr::Index(e) => [&e.expr, &e.index].into_iter().try_for_each(|c| f(c)),
        Expr::Repeat(e) => [&e.expr, &e.len].into_iter().try_for_each(|c| f(c)),
        Expr::Range(e) => {
            if let Some(s) = &e.start
                && f(s).is_break()
            {
                return Some(ControlFlow::Break(()));
            }
            e.end.as_deref().map_or(ControlFlow::Continue(()), f)
        }
        Expr::Tuple(e) => e.elems.iter().try_for_each(f),
        Expr::Array(e) => e.elems.iter().try_for_each(f),
        Expr::Struct(e) => {
            if e.fields.iter().try_for_each(|fld| f(&fld.expr)).is_break() {
                return Some(ControlFlow::Break(()));
            }
            e.rest.as_deref().map_or(ControlFlow::Continue(()), f)
        }
        _ => return None,
    })
}

/// يزور جميع التعابير الفرعية القابلة للتقييم المباشر في التعابير المنتِجة للقيم بالترتيب:
/// `Range`, `Repeat`, `Struct`, `Tuple`, `Array`, `Binary`, `Assign`, `Unary`,
/// `Reference`, `Let`, `Cast`, `Field`, `Index`, `Try`, `RawAddr` (بالإضافة إلى `Paren`/`Group`).
///
/// يعيد `true` إذا كان التعبير من هذه المتغيّرات المغطّاة، أو `false` لغيرها.
pub fn visit_value_expr_children<'a>(expr: &'a Expr, mut f: impl FnMut(&'a Expr)) -> bool {
    walk_value_expr_children(expr, &mut |child| {
        f(child);
        ControlFlow::Continue(())
    })
    .is_some()
}

/// يتحقق بقصر الدائرة مما إذا كان أي تعبير فرعي داخل تعبير منتِج لقيمة يحقّق `pred`.
pub fn any_value_expr_child<'a>(expr: &'a Expr, mut pred: impl FnMut(&'a Expr) -> bool) -> bool {
    walk_value_expr_children(expr, &mut |child| {
        if pred(child) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_some_and(|cf| cf.is_break())
}

fn walk_stmts_exprs<'a>(
    stmts: &'a [Stmt],
    f: &mut impl FnMut(&'a Expr) -> ControlFlow<()>,
) -> ControlFlow<()> {
    for stmt in stmts {
        match stmt {
            Stmt::Expr(e, _) => f(e)?,
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    f(&init.expr)?;
                    if let Some((_, diverge)) = &init.diverge {
                        f(diverge)?;
                    }
                }
            }
            _ => {}
        }
    }
    ControlFlow::Continue(())
}

/// يزور التعابير الفرعية المباشرة لأي `syn::Expr` (بما فيها الاستدعاءات والكتل والشروط والمطابقات
/// والإغلاقات والحلقات والتعابير المنتِجة للقيم) مع دعم الإيقاف المبكر عبر [`ControlFlow`].
pub fn walk_expr_children<'a>(
    expr: &'a Expr,
    f: &mut impl FnMut(&'a Expr) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if let Some(cf) = walk_value_expr_children(expr, f) {
        return cf;
    }
    match expr {
        Expr::Await(e) => f(&e.base),
        Expr::Closure(e) => f(&e.body),
        Expr::Call(e) => {
            f(&e.func)?;
            e.args.iter().try_for_each(f)
        }
        Expr::MethodCall(e) => {
            f(&e.receiver)?;
            e.args.iter().try_for_each(f)
        }
        Expr::Block(e) => walk_stmts_exprs(&e.block.stmts, f),
        Expr::Unsafe(e) => walk_stmts_exprs(&e.block.stmts, f),
        Expr::Async(e) => walk_stmts_exprs(&e.block.stmts, f),
        Expr::TryBlock(e) => walk_stmts_exprs(&e.block.stmts, f),
        Expr::If(e) => {
            f(&e.cond)?;
            walk_stmts_exprs(&e.then_branch.stmts, f)?;
            e.else_branch
                .as_ref()
                .map_or(ControlFlow::Continue(()), |(_, el)| f(el))
        }
        Expr::Match(e) => {
            f(&e.expr)?;
            for arm in &e.arms {
                if let Some((_, guard)) = &arm.guard {
                    f(guard)?;
                }
                f(&arm.body)?;
            }
            ControlFlow::Continue(())
        }
        Expr::Loop(e) => walk_stmts_exprs(&e.body.stmts, f),
        Expr::While(e) => {
            f(&e.cond)?;
            walk_stmts_exprs(&e.body.stmts, f)
        }
        Expr::ForLoop(e) => {
            f(&e.expr)?;
            walk_stmts_exprs(&e.body.stmts, f)
        }
        Expr::Return(e) => e.expr.as_deref().map_or(ControlFlow::Continue(()), f),
        Expr::Break(e) => e.expr.as_deref().map_or(ControlFlow::Continue(()), f),
        Expr::Yield(e) => e.expr.as_deref().map_or(ControlFlow::Continue(()), f),
        _ => ControlFlow::Continue(()),
    }
}

/// يتحقق بقصر الدائرة مما إذا كان أي تعبير فرعي مباشر داخل `expr` يحقّق `pred`.
pub fn any_expr_child<'a>(expr: &'a Expr, mut pred: impl FnMut(&'a Expr) -> bool) -> bool {
    walk_expr_children(expr, &mut |child| {
        if pred(child) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

fn expr_is_buf_len_call(expr: &Expr, buf_param: &str) -> bool {
    matches!(
        unwrap_transparent_expr(expr),
        Expr::MethodCall(mc)
            if ident_eq(&mc.method, "len")
                && mc.args.is_empty()
                && expr_is_plain_ident(&mc.receiver, buf_param)
    )
}

/// يتحقق مما إذا كان الشرط يفحص فراغ الشريحة `buf_param` عبر
/// `buf.is_empty()` أو `buf.len() == 0` أو `0 == buf.len()`.
#[must_use]
pub fn expr_is_empty_slice_check(expr: &Expr, buf_param: &str) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::MethodCall(mc) => {
            ident_eq(&mc.method, "is_empty")
                && mc.args.is_empty()
                && expr_is_plain_ident(&mc.receiver, buf_param)
        }
        Expr::Binary(eb) if matches!(eb.op, BinOp::Eq(_)) => {
            (expr_is_buf_len_call(&eb.left, buf_param) && expr_int_literal(&eb.right) == Some(0))
                || (expr_int_literal(&eb.left) == Some(0)
                    && expr_is_buf_len_call(&eb.right, buf_param))
        }
        _ => false,
    }
}
