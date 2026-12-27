//! القائمة البيضاء المغلقة لدوال الأساليب غير القابلة للذعر ومقارن ثوابت `clamp(min, max)`.

use syn::{Expr, Lit, UnOp};

use super::unwind::unwrap_pg;

/// قائمة مغلقة بالأساليب القياسية المضمون عدم إطلاقها لـ `panic!` لأي مدخلات.
///
/// تُستثنى صراحةً جميع دوال القسمة والباقي القابلة للذعر عند الصفر (`wrapping_div`,
/// `wrapping_rem`, `wrapping_div_euclid`, `wrapping_rem_euclid`, `overflowing_div`,
/// `overflowing_rem`, `overflowing_div_euclid`, `overflowing_rem_euclid`, `saturating_div`).
#[rustfmt::skip]
const INFALLIBLE_METHODS: &[&str] = &[
    // Bitwise, endianness, pointer & combinator primitives
    "swap_bytes", "rotate_left", "rotate_right", "to_be", "to_le", "from_be", "from_le",
    "count_ones", "count_zeros", "leading_zeros", "trailing_zeros", "cast_unsigned",
    "cast_signed", "is_null", "is_aligned", "cast", "unwrap_or", "map_or",
    // Wrapping arithmetic (non-div/rem) & wrapping pointer offsets
    "wrapping_add", "wrapping_add_signed", "wrapping_add_unsigned",
    "wrapping_sub", "wrapping_sub_signed", "wrapping_sub_unsigned",
    "wrapping_mul", "wrapping_neg", "wrapping_abs", "wrapping_pow",
    "wrapping_shl", "wrapping_shr",
    "wrapping_offset", "wrapping_byte_add", "wrapping_byte_sub", "wrapping_byte_offset",
    // Saturating arithmetic (non-div)
    "saturating_add", "saturating_add_signed", "saturating_add_unsigned",
    "saturating_sub", "saturating_sub_signed", "saturating_sub_unsigned",
    "saturating_mul", "saturating_neg", "saturating_abs", "saturating_pow",
    // Overflowing arithmetic (non-div/rem)
    "overflowing_add", "overflowing_add_signed", "overflowing_add_unsigned",
    "overflowing_sub", "overflowing_sub_signed", "overflowing_sub_unsigned",
    "overflowing_mul", "overflowing_neg", "overflowing_abs", "overflowing_pow",
    "overflowing_shl", "overflowing_shr",
    // Checked arithmetic (returns Option instead of panicking)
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
    if mc.args.len() != 2 {
        return false;
    }
    let (Some(min), Some(max)) = (
        parse_numeric_lit(&mc.args[0]),
        parse_numeric_lit(&mc.args[1]),
    ) else {
        return false;
    };
    numeric_lit_le(min, max)
}

pub(super) fn method_name_is_infallible(mc: &syn::ExprMethodCall) -> bool {
    let n = mc.method.to_string();
    if n == "clamp" {
        return clamp_call_is_infallible(mc);
    }
    INFALLIBLE_METHODS.contains(&n.as_str())
}
