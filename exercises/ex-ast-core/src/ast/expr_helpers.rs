//! أدوات مساعدة مشتركة لاجتياز التعابير الفرعية المنتِجة للقيم وفحص الشرائح الفارغة
//! عبر حراس `ex-ast-core` و`ex-guard-kit`.

use syn::{BinOp, Expr};

use super::aliases::ident_eq;
use super::pat_expr::{expr_int_literal, expr_is_plain_ident, unwrap_transparent_expr};

/// يزور جميع التعابير الفرعية القابلة للتقييم المباشر في التعابير المنتِجة للقيم بالترتيب:
/// `Range`, `Repeat`, `Struct`, `Tuple`, `Array`, `Binary`, `Assign`, `Unary`,
/// `Reference`, `Let`, `Cast`, `Field`, `Index`, `Try`, `RawAddr` (بالإضافة إلى `Paren`/`Group`).
///
/// يعيد `true` إذا كان التعبير من هذه المتغيّرات المغطّاة، أو `false` لغيرها.
pub fn visit_value_expr_children<'a>(expr: &'a Expr, mut f: impl FnMut(&'a Expr)) -> bool {
    match expr {
        Expr::Paren(ep) => f(&ep.expr),
        Expr::Group(eg) => f(&eg.expr),
        Expr::Range(er) => {
            if let Some(start) = &er.start {
                f(start);
            }
            if let Some(end) = &er.end {
                f(end);
            }
        }
        Expr::Repeat(er) => {
            f(&er.expr);
            f(&er.len);
        }
        Expr::Struct(es) => {
            for field in &es.fields {
                f(&field.expr);
            }
            if let Some(rest) = &es.rest {
                f(rest);
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                f(elem);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                f(elem);
            }
        }
        Expr::Binary(eb) => {
            f(&eb.left);
            f(&eb.right);
        }
        Expr::Assign(ea) => {
            f(&ea.left);
            f(&ea.right);
        }
        Expr::Unary(eu) => f(&eu.expr),
        Expr::Reference(er) => f(&er.expr),
        Expr::Let(el) => f(&el.expr),
        Expr::Cast(ec) => f(&ec.expr),
        Expr::Field(ef) => f(&ef.base),
        Expr::Index(ei) => {
            f(&ei.expr);
            f(&ei.index);
        }
        Expr::Try(et) => f(&et.expr),
        Expr::RawAddr(er) => f(&er.expr),
        _ => return false,
    }
    true
}

/// يتحقق بقصر الدائرة مما إذا كان أي تعبير فرعي داخل تعبير منتِج لقيمة يحقّق `pred`.
pub fn any_value_expr_child<'a>(expr: &'a Expr, mut pred: impl FnMut(&'a Expr) -> bool) -> bool {
    let mut found = false;
    visit_value_expr_children(expr, |child| {
        if !found && pred(child) {
            found = true;
        }
    });
    found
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
