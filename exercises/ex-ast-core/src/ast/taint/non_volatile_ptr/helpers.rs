//! مساعدات مطابقة المسارات والثوابت العددية واستدعاءات `Default::default` و`write_volatile`.

use super::*;

fn path_matches_segs(path: &syn::Path, expected: &[&str]) -> bool {
    path.segments.len() == expected.len()
        && path
            .segments
            .iter()
            .zip(expected.iter())
            .all(|(s, &e)| ident_eq(&s.ident, e))
}

fn file_shadows_default(src: &ParsedSource) -> bool {
    src.file().items.iter().any(|item| match item {
        Item::Trait(i) => ident_eq(&i.ident, "Default"),
        Item::Struct(i) => ident_eq(&i.ident, "Default"),
        Item::Enum(i) => ident_eq(&i.ident, "Default"),
        Item::Type(i) => ident_eq(&i.ident, "Default"),
        Item::Mod(i) => ident_eq(&i.ident, "Default"),
        Item::Fn(i) => ident_eq(&i.sig.ident, "Default"),
        _ => false,
    }) || src.use_aliases().contains_key("Default")
}

pub(in crate::ast::taint) fn is_std_default_zero_call(
    ec: &syn::ExprCall,
    file_source: Option<&ParsedSource>,
) -> bool {
    if !ec.args.is_empty() {
        return false;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    let shadowed = file_source.is_some_and(file_shadows_default);
    if let Some(qself) = &ep.qself {
        let is_u8 = matches!(
            crate::ast::pat_expr::unwrap_transparent_type(&qself.ty),
            syn::Type::Path(tp) if tp.qself.is_none() && path_matches_segs(&tp.path, &["u8"])
        );
        return is_u8
            && (path_matches_segs(&ep.path, &["core", "default", "Default", "default"])
                || path_matches_segs(&ep.path, &["std", "default", "Default", "default"])
                || (!shadowed && path_matches_segs(&ep.path, &["Default", "default"])));
    }
    path_matches_segs(&ep.path, &["core", "default", "Default", "default"])
        || path_matches_segs(&ep.path, &["std", "default", "Default", "default"])
        || (!shadowed
            && (path_matches_segs(&ep.path, &["Default", "default"])
                || path_matches_segs(&ep.path, &["u8", "default"])))
}

pub(in crate::ast::taint) fn call_matches_write_volatile(
    ec: &syn::ExprCall,
    file_source: Option<&ParsedSource>,
) -> bool {
    if crate::ast::taint::expr_taint::expr_call_last_ident_in(ec, &["write_volatile"]) {
        return true;
    }
    let Expr::Path(ep) = unwrap_transparent_expr(&ec.func) else {
        return false;
    };
    ep.path.segments.last().is_some_and(|seg| {
        ident_eq(&seg.ident, "write_volatile")
            || file_source.is_some_and(|s| {
                crate::ast::aliases::ident_matches_with_aliases(
                    &seg.ident,
                    "write_volatile",
                    s.use_aliases(),
                )
            })
    })
}

pub(in crate::ast::taint) fn expr_const_int_opt(
    expr: &Expr,
    env: Option<&crate::ast::taint::const_eval::ConstBoolLookup<'_>>,
) -> Option<i128> {
    use syn::BinOp;
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<i128>().ok(),
            syn::Lit::Byte(lb) => Some(i128::from(lb.value())),
            _ => None,
        },
        Expr::Cast(c) => expr_const_int_opt(&c.expr, env),
        Expr::Path(ep) if ep.qself.is_none() => env.and_then(|e| {
            ep.path
                .get_ident()
                .and_then(|id| e.lookup_int(id).flatten())
        }),
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            expr_const_int_opt(&eu.expr, env).and_then(i128::checked_neg)
        }
        Expr::Binary(eb) => {
            let l = expr_const_int_opt(&eb.left, env)?;
            let r = expr_const_int_opt(&eb.right, env)?;
            match eb.op {
                BinOp::Add(_) => l.checked_add(r),
                BinOp::Sub(_) => l.checked_sub(r),
                BinOp::Mul(_) => l.checked_mul(r),
                BinOp::Div(_) => l.checked_div(r),
                BinOp::Rem(_) => l.checked_rem(r),
                BinOp::BitAnd(_) => Some(l & r),
                BinOp::BitOr(_) => Some(l | r),
                BinOp::BitXor(_) => Some(l ^ r),
                BinOp::Shl(_) => u32::try_from(r).ok().and_then(|s| l.checked_shl(s)),
                BinOp::Shr(_) => u32::try_from(r).ok().and_then(|s| l.checked_shr(s)),
                _ => None,
            }
        }
        _ => None,
    }
}
