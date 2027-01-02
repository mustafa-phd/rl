//! دوال التحقق المساعدة لبوابات SLSA/provenance (علامات الأنواع والهوية والمقارنات البسيطة).

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::shared::{ident_in_raw, strip_raw_ident_str, unwrap_expr, with_stripped_ident};
use syn::{BinOp, Block, Expr, GenericArgument, Lit, PathArguments, ReturnType, Type, UnOp};

use super::{
    SLSA_CALLER_BOOL_NAMES, SLSA_CRYPTO_VERIFIERS, SLSA_GATE_FN_NAMES, SLSA_IDENTITY_NAMES,
    block_has_used_crypto_verifier, expr_last_ident,
};

const SLSA_GATE_MARKERS: &[&str] = &["Signed", "Attested", "Verified", "Admitted"];

fn type_has_slsa_gate_marker(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.iter().any(|seg| {
            let (is_marker, is_result) = with_stripped_ident(&seg.ident, |clean| {
                (SLSA_GATE_MARKERS.contains(&clean), clean == "Result")
            });
            if is_marker {
                return true;
            }
            if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                if is_result
                    && matches!(
                        ab.args.first(),
                        Some(GenericArgument::Type(Type::Tuple(t))) if t.elems.is_empty()
                    )
                {
                    return true;
                }
                return ab.args.iter().any(|arg| match arg {
                    GenericArgument::Type(t) => type_has_slsa_gate_marker(t),
                    GenericArgument::AssocType(at) => type_has_slsa_gate_marker(&at.ty),
                    _ => false,
                });
            }
            false
        }),
        Type::Reference(r) => type_has_slsa_gate_marker(&r.elem),
        Type::Paren(p) => type_has_slsa_gate_marker(&p.elem),
        Type::Group(g) => type_has_slsa_gate_marker(&g.elem),
        Type::Tuple(t) => t.elems.iter().any(type_has_slsa_gate_marker),
        Type::Slice(s) => type_has_slsa_gate_marker(&s.elem),
        Type::Array(a) => type_has_slsa_gate_marker(&a.elem),
        _ => false,
    }
}

fn block_has_slsa_gate_marker(block: &Block) -> bool {
    walk_block_prunable(block, true, |ev, _| {
        let hit = match ev {
            AstEvent::Expr(Expr::Path(ep)) => ep
                .path
                .segments
                .iter()
                .any(|s| ident_in_raw(&s.ident, SLSA_GATE_MARKERS)),
            AstEvent::Expr(Expr::Struct(es)) => es
                .path
                .segments
                .iter()
                .any(|s| ident_in_raw(&s.ident, SLSA_GATE_MARKERS)),
            _ => false,
        };
        if hit {
            WalkAction::Break
        } else {
            WalkAction::Continue
        }
    })
}

pub(super) fn is_slsa_gate_fn(sig: &syn::Signature, block: &Block) -> bool {
    let (is_direct_gate, is_generic_gate) = with_stripped_ident(&sig.ident, |name| {
        (
            SLSA_GATE_FN_NAMES.contains(&name),
            matches!(name, "verify" | "admit" | "promote"),
        )
    });
    if is_direct_gate {
        return true;
    }
    if !is_generic_gate {
        return false;
    }
    matches!(&sig.output, ReturnType::Type(_, ty) if type_has_slsa_gate_marker(ty))
        || block_has_slsa_gate_marker(block)
}

/// يتطلب استدعاء دالة أو أسلوب تحقق تشفيري فعلي قابل للوصول وغير مظلَّل (`Expr::Call`/`Expr::MethodCall`)
/// مع استخدام نتيجته في فرع أو `?` أو `match` أو `assert!` أو قيمة إرجاع.
pub(super) fn block_has_slsa_crypto_verifier(block: &Block, parsed: &ParsedSource) -> bool {
    block_has_used_crypto_verifier(block, Some(parsed), SLSA_CRYPTO_VERIFIERS)
}

pub(super) fn expr_is_slsa_identity(expr: &Expr) -> bool {
    expr_last_ident(expr).is_some_and(|id| SLSA_IDENTITY_NAMES.contains(&strip_raw_ident_str(&id)))
}

pub(super) fn expr_is_str_lit_or_var(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(el) => matches!(el.lit, Lit::Str(_)),
        Expr::Path(_) | Expr::Field(_) => true,
        Expr::MethodCall(mc) => {
            ident_in_raw(&mc.method, &["as_str", "trim", "to_string", "to_owned"])
        }
        _ => false,
    }
}

pub(super) fn expr_is_caller_bool_gate(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => expr_is_caller_bool_gate(&u.expr),
        Expr::Binary(b) if matches!(b.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
            (expr_is_caller_bool_gate(&b.left)
                && matches!(unwrap_expr(&b.right), Expr::Lit(el) if matches!(el.lit, Lit::Bool(_))))
                || (expr_is_caller_bool_gate(&b.right)
                    && matches!(unwrap_expr(&b.left), Expr::Lit(el) if matches!(el.lit, Lit::Bool(_))))
        }
        Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => {
            expr_is_caller_bool_gate(&b.left) || expr_is_caller_bool_gate(&b.right)
        }
        other => expr_last_ident(other)
            .is_some_and(|id| SLSA_CALLER_BOOL_NAMES.contains(&strip_raw_ident_str(&id))),
    }
}

pub(super) fn macro_is_slsa_matches_gate(mac: &syn::Macro) -> bool {
    if !mac
        .path
        .segments
        .last()
        .is_some_and(|s| s.ident == "matches")
    {
        return false;
    }
    let parse_first_expr = |input: syn::parse::ParseStream<'_>| -> syn::Result<Expr> {
        let expr: Expr = input.parse()?;
        let _ = input.step(|cursor| {
            let mut rest = *cursor;
            while let Some((_, next)) = rest.token_tree() {
                rest = next;
            }
            Ok(((), rest))
        });
        Ok(expr)
    };
    ex_ast_core::ast::parse_macro_body_with(mac, parse_first_expr)
        .is_ok_and(|e| expr_is_slsa_identity(&e) || expr_is_caller_bool_gate(&e))
}

pub(super) fn call_is_plain_identity_eq(ec: &syn::ExprCall) -> bool {
    let is_eq = matches!(
        unwrap_expr(&ec.func),
        Expr::Path(ep)
            if ep
                .path
                .segments
                .last()
                .is_some_and(|s| ex_ast_core::shared::ident_in_raw(&s.ident, &["eq", "ne"]))
    );
    let mut args = ec.args.iter();
    let (Some(a), Some(b)) = (args.next(), args.next()) else {
        return false;
    };
    if !is_eq {
        return false;
    }
    (expr_is_slsa_identity(a) && expr_is_str_lit_or_var(b))
        || (expr_is_slsa_identity(b) && expr_is_str_lit_or_var(a))
}
