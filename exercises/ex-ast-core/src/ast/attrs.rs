//! فحص السمات (`#[derive]`, `#[repr]`, `#[allow]`, `#[expect]`, `#[unsafe(...)]`)
//! ومطابقتها البنيوية المباشرة على `syn::Meta` دون نسخ `TokenStream` أو ضغط سلاسل نصية.

use std::collections::HashMap;

use proc_macro2::TokenStream;
use syn::buffer::Cursor;
use syn::parse::{ParseStream, Parser};
use syn::{Attribute, Expr, ExprLit, Lit, Meta, Path, Signature, Token, Visibility};

use super::aliases::ident_matches_with_aliases;
use super::cfg::{CfgPolarity, any_effective_meta_with_polarity, attrs_cfg_is_false_in_prod};
use crate::shared::{ident_eq_raw, path_is_ident_raw, path_last_ident_eq, with_stripped_ident};

fn path_args_structurally_eq(a: &syn::PathArguments, b: &syn::PathArguments) -> bool {
    #[cfg(feature = "extra-traits")]
    {
        a == b
    }
    #[cfg(not(feature = "extra-traits"))]
    {
        matches!((a, b), (syn::PathArguments::None, syn::PathArguments::None))
    }
}

fn delimiters_eq(a: &syn::MacroDelimiter, b: &syn::MacroDelimiter) -> bool {
    matches!(
        (a, b),
        (syn::MacroDelimiter::Paren(_), syn::MacroDelimiter::Paren(_))
            | (syn::MacroDelimiter::Brace(_), syn::MacroDelimiter::Brace(_))
            | (
                syn::MacroDelimiter::Bracket(_),
                syn::MacroDelimiter::Bracket(_)
            )
    )
}

fn attr_styles_eq(a: &syn::AttrStyle, b: &syn::AttrStyle) -> bool {
    matches!(
        (a, b),
        (syn::AttrStyle::Outer, syn::AttrStyle::Outer)
            | (syn::AttrStyle::Inner(_), syn::AttrStyle::Inner(_))
    )
}

fn meta_exprs_structurally_eq(a: &Expr, b: &Expr) -> bool {
    #[cfg(feature = "extra-traits")]
    {
        a == b
    }
    #[cfg(not(feature = "extra-traits"))]
    {
        match (a, b) {
            (Expr::Lit(ExprLit { lit: la, .. }), Expr::Lit(ExprLit { lit: lb, .. })) => {
                match (la, lb) {
                    (Lit::Str(x), Lit::Str(y)) => x.value() == y.value(),
                    (Lit::ByteStr(x), Lit::ByteStr(y)) => x.value() == y.value(),
                    (Lit::CStr(x), Lit::CStr(y)) => x.value() == y.value(),
                    (Lit::Byte(x), Lit::Byte(y)) => x.value() == y.value(),
                    (Lit::Char(x), Lit::Char(y)) => x.value() == y.value(),
                    (Lit::Int(x), Lit::Int(y)) => x.base10_digits() == y.base10_digits(),
                    (Lit::Float(x), Lit::Float(y)) => x.base10_digits() == y.base10_digits(),
                    (Lit::Bool(x), Lit::Bool(y)) => x.value == y.value,
                    _ => false,
                }
            }
            (Expr::Path(pa), Expr::Path(pb)) => {
                pa.qself.is_none()
                    && pb.qself.is_none()
                    && paths_structurally_eq(&pa.path, &pb.path)
            }
            _ => false,
        }
    }
}

/// مقارنة بنيوية مباشرة بين مسارَين (`syn::Path`) بتجاهل فروق المسافات والـ spans.
pub(super) fn paths_structurally_eq(a: &Path, b: &Path) -> bool {
    a.leading_colon.is_some() == b.leading_colon.is_some()
        && a.segments.len() == b.segments.len()
        && a.segments.iter().zip(b.segments.iter()).all(|(sa, sb)| {
            with_stripped_ident(&sa.ident, |a_name| ident_eq_raw(&sb.ident, a_name))
                && path_args_structurally_eq(&sa.arguments, &sb.arguments)
        })
}

/// مقارنة بنيوية مباشرة بين مؤشّرَي `syn::buffer::Cursor` دون أي نسخ لـ `TokenStream` أو سلاسل.
fn cursors_structurally_eq(mut ca: Cursor<'_>, mut cb: Cursor<'_>) -> bool {
    loop {
        if ca.eof() && cb.eof() {
            return true;
        }
        if ca.eof() || cb.eof() {
            return false;
        }
        if let (Some((ia, na)), Some((ib, nb))) = (ca.ident(), cb.ident()) {
            if !with_stripped_ident(&ia, |a_name| ident_eq_raw(&ib, a_name)) {
                return false;
            }
            ca = na;
            cb = nb;
            continue;
        }
        if let (Some((pa, na)), Some((pb, nb))) = (ca.punct(), cb.punct()) {
            if pa.as_char() != pb.as_char() {
                return false;
            }
            ca = na;
            cb = nb;
            continue;
        }
        if let (Some((la, na)), Some((lb, nb))) = (ca.literal(), cb.literal()) {
            if la.to_string() != lb.to_string() {
                return false;
            }
            ca = na;
            cb = nb;
            continue;
        }
        if let (Some((la, na)), Some((lb, nb))) = (ca.lifetime(), cb.lifetime()) {
            if la.ident != lb.ident {
                return false;
            }
            ca = na;
            cb = nb;
            continue;
        }
        if let (Some((ga, da, _, na)), Some((gb, db, _, nb))) = (ca.any_group(), cb.any_group()) {
            if da != db || !cursors_structurally_eq(ga, gb) {
                return false;
            }
            ca = na;
            cb = nb;
            continue;
        }
        return false;
    }
}

fn parse_streams_structurally_eq(ia: ParseStream<'_>, ib: ParseStream<'_>) -> syn::Result<bool> {
    let eq = ia.step(|ca| {
        let mut out = false;
        let _ = ib.step(|cb| {
            out = cursors_structurally_eq(*ca, *cb);
            Ok(((), Cursor::empty()))
        });
        Ok((out, Cursor::empty()))
    })?;
    Ok(eq)
}

/// مقارنة بنيوية مباشرة بين عقدتَي `syn::Meta` (`Path` / `NameValue` / `List`).
pub(super) fn meta_structurally_eq(a: &Meta, b: &Meta) -> bool {
    match (a, b) {
        (Meta::Path(pa), Meta::Path(pb)) => paths_structurally_eq(pa, pb),
        (Meta::NameValue(na), Meta::NameValue(nb)) => {
            paths_structurally_eq(&na.path, &nb.path)
                && meta_exprs_structurally_eq(&na.value, &nb.value)
        }
        (Meta::List(la), Meta::List(lb)) => {
            paths_structurally_eq(&la.path, &lb.path)
                && delimiters_eq(&la.delimiter, &lb.delimiter)
                && la
                    .parse_args_with(|ia: ParseStream<'_>| {
                        lb.parse_args_with(|ib: ParseStream<'_>| {
                            parse_streams_structurally_eq(ia, ib)
                        })
                    })
                    .unwrap_or(false)
        }
        _ => false,
    }
}

/// يحلّل سمة خارجية نصية (مثل `"#[forbid(unsafe_code)]"`) إلى `syn::Attribute` للمطابقة البنيوية.
pub(super) fn parse_expected_outer_attr(raw: &str) -> Option<Attribute> {
    let mut attrs = Attribute::parse_outer.parse_str(raw.trim()).ok()?;
    (attrs.len() == 1).then(|| attrs.pop()).flatten()
}

/// يحلّل سمة داخلية نصية (مثل `"#![no_std]"`) إلى `syn::Attribute` للمطابقة البنيوية.
pub(super) fn parse_expected_inner_attr(raw: &str) -> Option<Attribute> {
    let mut attrs = Attribute::parse_inner.parse_str(raw.trim()).ok()?;
    (attrs.len() == 1).then(|| attrs.pop()).flatten()
}

/// يقارن سمتَين (`syn::Attribute`) بنيويًا (النمط الداخلي/الخارجي + `syn::Meta`).
pub(super) fn attr_structurally_eq(attr: &Attribute, expected: &Attribute) -> bool {
    attr_styles_eq(&attr.style, &expected.style) && meta_structurally_eq(&attr.meta, &expected.meta)
}

#[allow(dead_code)]
pub(crate) fn attrs_have_derive(attrs: &[Attribute], trait_name: &str) -> bool {
    attrs_have_derive_with_aliases(attrs, trait_name, &HashMap::new())
}

pub(crate) fn attrs_have_derive_with_aliases(
    attrs: &[Attribute],
    trait_name: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs_have_derive_with_aliases_polarity(attrs, trait_name, aliases, CfgPolarity::MustHold)
}

pub fn attrs_may_have_derive_with_aliases(
    attrs: &[Attribute],
    trait_name: &str,
    aliases: &HashMap<String, Vec<String>>,
) -> bool {
    attrs_have_derive_with_aliases_polarity(attrs, trait_name, aliases, CfgPolarity::MayHold)
}

/// يعيد رقم السطر (بدءًا من 1) لأول سمة `#[derive(...)]` تطابق `trait_name`
/// (بما في ذلك عبر `#[cfg_attr(..., derive(...))]`) وفق قطبية `polarity`.
#[must_use]
pub fn attrs_derive_line_with_polarity(
    attrs: &[Attribute],
    trait_name: &str,
    polarity: CfgPolarity,
) -> Option<usize> {
    let mut found_line = None;
    for attr in attrs {
        let _ = any_effective_meta_with_polarity(&attr.meta, polarity, &mut |meta| {
            let Meta::List(list) = meta else {
                return false;
            };
            if !path_is_ident_raw(&list.path, "derive") {
                return false;
            }
            let _ = list.parse_nested_meta(|nested| {
                if found_line.is_none()
                    && let Some(seg) = nested.path.segments.last()
                    && ident_eq_raw(&seg.ident, trait_name)
                {
                    found_line = Some(seg.ident.span().start().line.max(1));
                }
                Ok(())
            });
            found_line.is_some()
        });
        if found_line.is_some() {
            break;
        }
    }
    found_line
}

/// يتحقق مما إذا كانت السمات تتضمّن `#[derive(...)]` للسمة `trait_name`
/// (بما في ذلك عبر `#[cfg_attr]`) وفق قطبية `polarity`.
#[must_use]
pub fn attrs_have_derive_with_polarity(
    attrs: &[Attribute],
    trait_name: &str,
    polarity: CfgPolarity,
) -> bool {
    attrs_derive_line_with_polarity(attrs, trait_name, polarity).is_some()
}

/// يتحقق مما إذا كانت السمات تتضمّن `#[derive(...)]` لأي سمة ضمن `trait_names`
/// (بما في ذلك عبر `#[cfg_attr]`) وفق قطبية `polarity`.
#[must_use]
pub fn attrs_have_any_derive_with_polarity(
    attrs: &[Attribute],
    trait_names: &[&str],
    polarity: CfgPolarity,
) -> bool {
    trait_names
        .iter()
        .any(|&name| attrs_have_derive_with_polarity(attrs, name, polarity))
}

fn attrs_have_derive_with_aliases_polarity(
    attrs: &[Attribute],
    trait_name: &str,
    aliases: &HashMap<String, Vec<String>>,
    polarity: CfgPolarity,
) -> bool {
    attrs.iter().any(|attr| {
        any_effective_meta_with_polarity(&attr.meta, polarity, &mut |meta| {
            let Meta::List(list) = meta else {
                return false;
            };
            if !path_is_ident_raw(&list.path, "derive") {
                return false;
            }
            let mut matched = false;
            let _ =
                list.parse_nested_meta(|nested| {
                    if nested.path.segments.last().is_some_and(|seg| {
                        ident_matches_with_aliases(&seg.ident, trait_name, aliases)
                    }) {
                        matched = true;
                    }
                    Ok(())
                });
            matched
        })
    })
}

pub(super) fn attrs_have_non_exhaustive(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        any_effective_meta_with_polarity(
            &attr.meta,
            CfgPolarity::MustHold,
            &mut |meta| matches!(meta, Meta::Path(path) if path_is_ident_raw(path, "non_exhaustive")),
        )
    })
}

/// يتحقق بنيويًا عبر `list.parse_nested_meta` (صفر نسخ لـ `list.tokens`) من وجود توجيه `repr`
/// يطابق `expected_meta` (مثل `C`، `transparent`، `packed`، `align(64)`).
pub(super) fn attrs_have_repr(attrs: &[Attribute], expected_meta: &Meta) -> bool {
    attrs.iter().any(|attr| {
        any_effective_meta_with_polarity(&attr.meta, CfgPolarity::MustHold, &mut |meta| {
            let Meta::List(list) = meta else {
                return false;
            };
            if !path_is_ident_raw(&list.path, "repr") {
                return false;
            }
            let mut matched = false;
            let _ = list.parse_nested_meta(|nested| {
                if nested.input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in nested.input);
                    if let Meta::List(exp_list) = expected_meta
                        && paths_structurally_eq(&nested.path, &exp_list.path)
                        && exp_list
                            .parse_args_with(|ib: ParseStream<'_>| {
                                parse_streams_structurally_eq(&content, ib)
                            })
                            .unwrap_or(false)
                    {
                        matched = true;
                    }
                    let _ = content.step(|_| Ok(((), Cursor::empty())));
                    return Ok(());
                }
                if nested.input.peek(Token![=]) {
                    let val: Expr = nested.value()?.parse()?;
                    if let Meta::NameValue(exp_nv) = expected_meta
                        && paths_structurally_eq(&nested.path, &exp_nv.path)
                        && meta_exprs_structurally_eq(&val, &exp_nv.value)
                    {
                        matched = true;
                    }
                    return Ok(());
                }
                if let Meta::Path(exp_path) = expected_meta
                    && paths_structurally_eq(&nested.path, exp_path)
                {
                    matched = true;
                }
                Ok(())
            });
            matched
        })
    })
}

pub(super) fn meta_allows_lint(meta: &Meta, lint_name: &str) -> bool {
    any_effective_meta_with_polarity(meta, CfgPolarity::MayHold, &mut |effective| {
        let Meta::List(list) = effective else {
            return false;
        };
        let is_allow_or_expect =
            path_last_ident_eq(&list.path, "allow") || path_last_ident_eq(&list.path, "expect");
        if !is_allow_or_expect {
            return false;
        }

        let mut matched = false;
        let _ = list.parse_nested_meta(|nested| {
            if nested.input.peek(Token![=]) {
                let _ = nested.value()?.parse::<Expr>()?;
                return Ok(());
            }
            if nested.input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in nested.input);
                let _: TokenStream = content.parse()?;
                return Ok(());
            }
            if path_last_ident_eq(&nested.path, lint_name) {
                matched = true;
            }
            Ok(())
        });
        matched
    })
}

pub(super) fn attr_matches_unsafe(
    attr: &Attribute,
    attr_name: &str,
    expected_value: Option<&str>,
) -> bool {
    if !path_is_ident_raw(attr.path(), "unsafe") {
        return false;
    }
    let Meta::List(list) = &attr.meta else {
        return false;
    };
    let Ok(inner) = list.parse_args::<Meta>() else {
        return false;
    };
    match (&inner, expected_value) {
        (Meta::Path(p), None) => path_is_ident_raw(p, attr_name),
        (Meta::NameValue(nv), Some(expected)) => {
            path_is_ident_raw(&nv.path, attr_name)
                && matches!(
                    &nv.value,
                    Expr::Lit(ExprLit { lit: Lit::Str(s), .. }) if s.value() == expected
                )
        }
        _ => false,
    }
}

pub(super) fn foreign_verbatim_is_safe_fn(ts: &TokenStream, fn_name: &str) -> bool {
    if ts.is_empty() {
        return false;
    }
    let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<bool> {
        let attrs = input.call(Attribute::parse_outer)?;
        if attrs_cfg_is_false_in_prod(&attrs) {
            return Ok(false);
        }
        let _vis: Visibility = input.parse()?;
        let safe_kw: syn::Ident = input.parse()?;
        if !ident_eq_raw(&safe_kw, "safe") {
            return Ok(false);
        }
        let sig: Signature = input.parse()?;
        let _semi: Token![;] = input.parse()?;
        if !input.is_empty() {
            return Ok(false);
        }
        Ok(sig.unsafety.is_none() && ident_eq_raw(&sig.ident, fn_name))
    };
    parser.parse_str(&ts.to_string()).unwrap_or(false)
}
