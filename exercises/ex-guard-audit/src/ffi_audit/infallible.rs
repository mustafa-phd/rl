//! القائمة البيضاء المغلقة للأساليب غير القابلة للذعر مقيَّدةً بنوع المستقبِل المُثبَت (`ProvenType`).

use ex_ast_core::shared::with_stripped_ident;
use syn::{Expr, Lit, UnOp};

use super::FileFfiContext;
use super::effects::{LocalTypeEnv, ProvenType, infer_expr_type};
use super::unwind::unwrap_pg;

/// أساليب المؤشرات الخام غير القابلة للذعر (`*const T` / `*mut T` فقط).
#[rustfmt::skip]
const PTR_INFALLIBLE_METHODS: &[&str] = &[
    "is_null", "is_aligned", "cast",
    "wrapping_offset", "wrapping_byte_add", "wrapping_byte_sub", "wrapping_byte_offset",
];

/// أساليب الأعداد الصحيحة الأولية غير القابلة للذعر (مع استثناء دوال القسمة والباقي).
#[rustfmt::skip]
const INT_INFALLIBLE_METHODS: &[&str] = &[
    "swap_bytes", "rotate_left", "rotate_right", "to_be", "to_le", "from_be", "from_le",
    "count_ones", "count_zeros", "leading_zeros", "trailing_zeros",
    "cast_unsigned", "cast_signed",
    "wrapping_add", "wrapping_add_signed", "wrapping_add_unsigned",
    "wrapping_sub", "wrapping_sub_signed", "wrapping_sub_unsigned",
    "wrapping_mul", "wrapping_neg", "wrapping_abs", "wrapping_pow",
    "wrapping_shl", "wrapping_shr",
    "saturating_add", "saturating_add_signed", "saturating_add_unsigned",
    "saturating_sub", "saturating_sub_signed", "saturating_sub_unsigned",
    "saturating_mul", "saturating_neg", "saturating_abs", "saturating_pow",
    "overflowing_add", "overflowing_add_signed", "overflowing_add_unsigned",
    "overflowing_sub", "overflowing_sub_signed", "overflowing_sub_unsigned",
    "overflowing_mul", "overflowing_neg", "overflowing_abs", "overflowing_pow",
    "overflowing_shl", "overflowing_shr",
    "checked_add", "checked_add_signed", "checked_add_unsigned",
    "checked_sub", "checked_sub_signed", "checked_sub_unsigned",
    "checked_mul", "checked_div", "checked_rem",
    "checked_div_euclid", "checked_rem_euclid", "checked_div_exact",
    "checked_neg", "checked_abs", "checked_pow",
    "checked_shl", "checked_shr",
    "checked_ilog", "checked_ilog2", "checked_ilog10",
    "checked_next_multiple_of", "checked_next_power_of_two",
    "checked_isqrt", "checked_signed_diff",
];

/// أساليب `Option<Primitive>` غير القابلة للذعر.
const OPTION_INFALLIBLE_METHODS: &[&str] = &["unwrap_or", "map_or"];

#[derive(Clone, Copy, Debug)]
enum NumericLit {
    Int { neg: bool, mag: u128 },
    Float(f64),
}

fn parse_numeric_lit(mut expr: &Expr) -> Option<NumericLit> {
    let mut neg = false;
    loop {
        expr = unwrap_pg(expr);
        match expr {
            Expr::Unary(u) if matches!(u.op, UnOp::Neg(_)) => {
                neg = !neg;
                expr = &u.expr;
            }
            Expr::Lit(el) => {
                return match &el.lit {
                    Lit::Int(li) => {
                        let mag = li.base10_digits().parse::<u128>().ok()?;
                        Some(NumericLit::Int {
                            neg: neg && mag != 0,
                            mag,
                        })
                    }
                    Lit::Float(lf) => {
                        let val = if lf.suffix() == "f32" {
                            let v = lf.base10_parse::<f32>().ok()?;
                            f64::from(if neg { -v } else { v })
                        } else {
                            let v = lf.base10_parse::<f64>().ok()?;
                            if neg { -v } else { v }
                        };
                        val.is_finite().then_some(NumericLit::Float(val))
                    }
                    _ => None,
                };
            }
            _ => return None,
        }
    }
}

fn numeric_lit_le(min: NumericLit, max: NumericLit) -> bool {
    match (min, max) {
        (
            NumericLit::Int {
                neg: neg_a,
                mag: mag_a,
            },
            NumericLit::Int {
                neg: neg_b,
                mag: mag_b,
            },
        ) => match (neg_a, neg_b) {
            (true, false) => true,
            (false, true) => false,
            (false, false) => mag_a <= mag_b,
            (true, true) => mag_a >= mag_b,
        },
        (NumericLit::Float(a), NumericLit::Float(b)) => a.is_finite() && b.is_finite() && a <= b,
        _ => false,
    }
}

fn clamp_call_is_infallible(mc: &syn::ExprMethodCall) -> bool {
    let mut args = mc.args.iter();
    let (Some(a0), Some(a1), None) = (args.next(), args.next(), args.next()) else {
        return false;
    };
    let (Some(min), Some(max)) = (parse_numeric_lit(a0), parse_numeric_lit(a1)) else {
        return false;
    };
    numeric_lit_le(min, max)
}

/// يتحقق من أن استدعاء الأسلوب غير قابل للذعر اعتمادًا على نوع المستقبِل المُثبَت في `LocalTypeEnv`.
pub(super) fn method_is_infallible(
    mc: &syn::ExprMethodCall,
    env: &LocalTypeEnv,
    ctx: &FileFfiContext<'_>,
    mod_path: &[String],
) -> bool {
    let recv = infer_expr_type(&mc.receiver, env, ctx, mod_path);
    with_stripped_ident(&mc.method, |n| {
        if n == "clamp" {
            return matches!(recv, ProvenType::PrimitiveInt | ProvenType::PrimitiveFloat)
                && clamp_call_is_infallible(mc);
        }
        if PTR_INFALLIBLE_METHODS.contains(&n) {
            return recv == ProvenType::RawPtr;
        }
        if INT_INFALLIBLE_METHODS.contains(&n) {
            return recv == ProvenType::PrimitiveInt;
        }
        if OPTION_INFALLIBLE_METHODS.contains(&n) {
            return recv == ProvenType::OptionPrimitive;
        }
        false
    })
}
