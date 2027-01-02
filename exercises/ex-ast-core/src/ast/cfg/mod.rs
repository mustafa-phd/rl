//! محلّل تعابير `#[cfg(...)]` و`#[cfg_attr(...)]` في Rust 2024 مع منطق Kleene ثلاثي القيم
//! وممر تطبيع شامل لشجرة الصياغة المجردة (`syn::visit_mut::VisitMut`).
//!
//! يغلق هذا النموذج جميع ثغرات التحايل عبر الشيفرة الميتة المشروطة:
//! - تحليل صريح للقيم المنطقية في Rust 2024 (`true` / `false`) و`all(...)` و`any(...)` و`not(...)`
//!   والمعرّفات وأزواج `key = "value"` مع الإخفاق الآمن (fail-closed) عند أي صياغة مشوّهة.
//! - تقييم ثلاثي القيم (`TriBool`: `True` / `False` / `Unknown`) تحت بيئتَي `Prod` (`test = False`)
//!   و`Test` (`test = True`).
//! - فكّ `#[cfg_attr(...)]` بوعي القطبية (`MustHold` للحراس الإيجابيين، `MayHold` للحراس السلبيين)
//!   بعمق محدود بـ [`MAX_ATTR_UNWRAP_DEPTH`].

#[cfg(feature = "cfg-normalize")]
mod normalizer;
mod parser;
mod policy;
mod shadowing;
mod validator;

use parser::parse_cfg_attr_meta_list;

#[cfg(feature = "cfg-normalize")]
pub(crate) use normalizer::{normalize_block_cfg, normalize_file_cfg};
#[cfg(not(feature = "cfg-normalize"))]
pub(crate) fn normalize_file_cfg(
    _file: &mut syn::File,
    _strip_cfg_test: bool,
) -> Result<(), String> {
    Ok(())
}
#[cfg(not(feature = "cfg-normalize"))]
pub(crate) fn normalize_block_cfg(
    _block: &mut syn::Block,
    _strip_cfg_test: bool,
) -> Result<(), String> {
    Ok(())
}
pub(in crate::ast) use shadowing::{expr_attrs, item_attrs, stmt_attrs};
pub(crate) use validator::validate_file_cfg;
pub use validator::{attrs_is_false_in_prod, attrs_is_test_only, visit_prod_items};

use proc_macro2::TokenStream;
use syn::parse::{ParseStream, Parser};
use syn::{Attribute, ForeignItem, Meta};

use super::MAX_ATTR_UNWRAP_DEPTH;
use crate::shared::path_is_ident_raw;

const MAX_CFG_EXPR_DEPTH: usize = 32;

/// قيمة منطقية ثلاثية وفق منطق Kleene القوي ($K_3$).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    #[must_use]
    pub(crate) const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    #[must_use]
    pub(crate) const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub(crate) const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

/// بيئة تقييم شرط الترجمة: الإنتاج (`test = False`) أو الاختبار (`test = True`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CfgEnv {
    Prod,
    Test,
}

/// نتيجة تقييم شرط `cfg` تحت كلٍّ من بيئة الإنتاج وبيئة الاختبار.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CfgOutcome {
    pub(crate) prod: TriBool,
    pub(crate) test: TriBool,
}

impl CfgOutcome {
    pub(crate) const ALWAYS_TRUE: Self = Self {
        prod: TriBool::True,
        test: TriBool::True,
    };

    #[must_use]
    pub(crate) const fn and(self, rhs: Self) -> Self {
        Self {
            prod: self.prod.and(rhs.prod),
            test: self.test.and(rhs.test),
        }
    }

    /// صحيح فقط عندما يكون الشرط كاذبًا حتمًا في بيئتَي الإنتاج والاختبار معًا
    /// (مثل `cfg(false)`، `cfg(any())`، `cfg(not(all()))`).
    #[must_use]
    pub(crate) const fn is_always_false(self) -> bool {
        matches!((self.prod, self.test), (TriBool::False, TriBool::False))
    }

    /// صحيح عندما يُعطَّل العقدة في `cfg(test)` لكنها ليست كاذبة دائمًا في الإنتاج
    /// (مثل `cfg(not(test))`، `cfg(all(unix, not(test)))`، `cfg(not(any(test, windows)))`).
    #[must_use]
    pub(crate) const fn is_false_in_test_only(self) -> bool {
        matches!(self.test, TriBool::False) && !matches!(self.prod, TriBool::False)
    }

    /// صحيح عندما يكون الشرط كاذبًا في الإنتاج (سواءً كان `cfg(test)` أو كاذبًا دائمًا).
    #[must_use]
    pub(crate) const fn is_false_in_prod(self) -> bool {
        matches!(self.prod, TriBool::False)
    }

    /// صحيح عندما يكون الشرط خاصًا بالاختبار فقط (كاذب في الإنتاج وليس كاذبًا في الاختبار).
    #[must_use]
    pub(crate) const fn is_test_only(self) -> bool {
        matches!(self.prod, TriBool::False) && !matches!(self.test, TriBool::False)
    }

    /// يتحقق مما إذا كانت النتيجة تستوفي قطبية الحارس المطلوبة.
    #[must_use]
    pub(crate) const fn satisfies(self, polarity: CfgPolarity) -> bool {
        match polarity {
            CfgPolarity::MustHold => {
                matches!((self.prod, self.test), (TriBool::True, TriBool::True))
            }
            CfgPolarity::MustHoldInProd => matches!(self.prod, TriBool::True),
            CfgPolarity::MayHold => {
                !matches!(self.prod, TriBool::False) || !matches!(self.test, TriBool::False)
            }
        }
    }
}

/// قطبية فكّ `#[cfg_attr(...)]`:
/// - `MustHold`: للحراس الإيجابيين (يجب أن يتحقق الشرط في كلٍّ من الإنتاج والاختبار).
/// - `MustHoldInProd`: للحراس الإيجابيين في الإنتاج (مثل `#![cfg_attr(not(test), no_std)]` و`#[cfg_attr(all(), repr(C))]`).
/// - `MayHold`: للحراس السلبيين (يُفعَّل الحارس إن أمكن تحقق الشرط في الإنتاج أو الاختبار).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgPolarity {
    MustHold,
    MustHoldInProd,
    MayHold,
}

/// شجرة تعبير `cfg(...)` المطبّعة في Rust 2024.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CfgExpr {
    True,
    False,
    Ident(String),
    NameValue { key: String, value: String },
    All(Vec<CfgExpr>),
    Any(Vec<CfgExpr>),
    Not(Box<CfgExpr>),
}

impl CfgExpr {
    /// يقيّم التعبير تحت بيئة محددة (`Prod` أو `Test`) باستخدام منطق Kleene ثلاثي القيم.
    #[must_use]
    pub(crate) fn eval(&self, env: CfgEnv) -> TriBool {
        match self {
            Self::True => TriBool::True,
            Self::False => TriBool::False,
            Self::Ident(name) => {
                if name == "test" {
                    match env {
                        CfgEnv::Prod => TriBool::False,
                        CfgEnv::Test => TriBool::True,
                    }
                } else {
                    TriBool::Unknown
                }
            }
            Self::NameValue { .. } => TriBool::Unknown,
            Self::All(items) => items
                .iter()
                .fold(TriBool::True, |acc, item| acc.and(item.eval(env))),
            Self::Any(items) => items
                .iter()
                .fold(TriBool::False, |acc, item| acc.or(item.eval(env))),
            Self::Not(inner) => inner.eval(env).not(),
        }
    }

    /// يقيّم التعبير تحت بيئتَي الإنتاج والاختبار معًا.
    #[must_use]
    pub(crate) fn eval_both(&self) -> CfgOutcome {
        CfgOutcome {
            prod: self.eval(CfgEnv::Prod),
            test: self.eval(CfgEnv::Test),
        }
    }

    /// يتحقق عوديًا مما إذا كان تعبير `cfg(...)` يشير إيجابيًا إلى المعرّف `target`
    /// مباشرةً أو داخل مركّبات `all(...)` / `any(...)` (ولا يحتسب النفي `not(...)`).
    #[must_use]
    pub(crate) fn matches_positive_ident(&self, target: &str) -> bool {
        match self {
            Self::Ident(name) => name == target,
            Self::All(items) | Self::Any(items) => {
                items.iter().any(|item| item.matches_positive_ident(target))
            }
            Self::True | Self::False | Self::NameValue { .. } | Self::Not(_) => false,
        }
    }
}

/// يتحقق عوديًا مما إذا كانت السمات تحتوي شرط `#[cfg(...)]` يشير إيجابيًا إلى `target`
/// (بما في ذلك المركّبات `#[cfg(all(kani, ...))]` و`#[cfg(any(kani, ...))]`).
#[must_use]
pub fn attrs_has_cfg_ident(attrs: &[Attribute], target: &str) -> bool {
    attrs.iter().any(|attr| {
        if !path_is_ident_raw(attr.path(), "cfg") {
            return false;
        }
        let Meta::List(list) = &attr.meta else {
            return false;
        };
        CfgExpr::parse_meta_list(list).is_ok_and(|expr| expr.matches_positive_ident(target))
    })
}

/// يتحقق من سلامة سمة `#[cfg(...)]` أو `#[cfg_attr(...)]` بشكل عودي بعمق محدود
/// ويقيّم كل سمة `cfg(...)` ناتجة وفق منطق Kleene ثلاثي القيم مع الإغلاق الآمن.
pub(super) fn validate_single_cfg_or_cfg_attr(
    attr: &Attribute,
) -> Result<Option<CfgOutcome>, String> {
    if path_is_ident_raw(attr.path(), "cfg") {
        let Meta::List(list) = &attr.meta else {
            return Err(
                "انتهاك صياغة `#[cfg(...)]`: يجب أن تكون السمة على صورة قائمة `#[cfg(predicate)]`."
                    .to_string(),
            );
        };
        let expr = CfgExpr::parse_meta_list(list)?;
        return Ok(Some(expr.eval_both()));
    }

    if path_is_ident_raw(attr.path(), "cfg_attr") {
        let outcome = validate_cfg_attr_meta(&attr.meta, CfgOutcome::ALWAYS_TRUE, 0)?;
        return Ok(Some(outcome));
    }

    Ok(None)
}

fn validate_cfg_attr_meta(
    meta: &Meta,
    accumulated_pred: CfgOutcome,
    depth: usize,
) -> Result<CfgOutcome, String> {
    if depth >= MAX_ATTR_UNWRAP_DEPTH {
        return Err(format!(
            "انتهاك عمق `cfg_attr`: تجاوز تداخل `cfg_attr` الحد الأقصى ({MAX_ATTR_UNWRAP_DEPTH})."
        ));
    }
    let Meta::List(list) = meta else {
        return Err(
            "انتهاك صياغة `#[cfg_attr(...)]`: يجب أن تكون السمة على صورة قائمة `#[cfg_attr(predicate, attr...)]`."
                .to_string(),
        );
    };
    let (pred, nested_metas) = parse_cfg_attr_meta_list(list)?;
    let next_pred = accumulated_pred.and(pred.eval_both());
    let mut combined = CfgOutcome::ALWAYS_TRUE;

    for nested in &nested_metas {
        if path_is_ident_raw(nested.path(), "cfg_attr") {
            let nested_outcome = validate_cfg_attr_meta(nested, next_pred, depth + 1)?;
            combined = combined.and(nested_outcome);
        } else if path_is_ident_raw(nested.path(), "cfg") {
            let Meta::List(cfg_list) = nested else {
                return Err(
                    "انتهاك صياغة `cfg(...)` داخل `cfg_attr`: يجب أن تكون على صورة `cfg(predicate)`."
                        .to_string(),
                );
            };
            let inner_expr = CfgExpr::parse_meta_list(cfg_list)?;
            let inner_outcome = inner_expr.eval_both();

            if (next_pred.prod == TriBool::Unknown && inner_outcome.prod == TriBool::False)
                || (next_pred.test == TriBool::Unknown && inner_outcome.test == TriBool::False)
            {
                return Err(
                    "انتهاك شرط الترجمة (`#[cfg_attr(...)]`): يُمنع إصدار `cfg(...)` مُعطِّل تحت شرط `cfg_attr` غير محسوم (`Unknown`) لمنع الكتل التمويهية وتقسيم الإنتاج/الاختبار."
                        .to_string(),
                );
            }

            let effective = CfgOutcome {
                prod: next_pred.prod.not().or(inner_outcome.prod),
                test: next_pred.test.not().or(inner_outcome.test),
            };
            combined = combined.and(effective);
        }
    }
    Ok(combined)
}

/// يفحص جميع سمات `#[cfg(...)]` و`#[cfg_attr(...)]` على عقدة واحدة ويعيد النتيجة المجمّعة لـ `cfg`.
pub(crate) fn eval_attrs_cfg(attrs: &[Attribute]) -> Result<CfgOutcome, String> {
    let mut combined = CfgOutcome::ALWAYS_TRUE;
    for attr in attrs {
        if let Some(outcome) = validate_single_cfg_or_cfg_attr(attr)? {
            combined = combined.and(outcome);
        }
    }
    Ok(combined)
}

/// يعيد `true` إذا كانت سمات `#[cfg(...)]` كاذبة في الإنتاج (مثل `#[cfg(test)]` أو `#[cfg(false)]`)
/// أو إذا تعذّر تحليلها (فشل مغلق).
pub(crate) fn attrs_cfg_is_false_in_prod(attrs: &[Attribute]) -> bool {
    match eval_attrs_cfg(attrs) {
        Ok(outcome) => outcome.is_false_in_prod(),
        Err(_) => true,
    }
}

pub(super) fn foreign_item_eval_cfg(item: &ForeignItem) -> Result<CfgOutcome, String> {
    if let ForeignItem::Verbatim(ts) = item {
        if ts.is_empty() {
            return Ok(CfgOutcome::ALWAYS_TRUE);
        }
        let parser = |input: ParseStream<'_>| -> syn::Result<Vec<Attribute>> {
            let attrs = input.call(Attribute::parse_outer)?;
            let _: TokenStream = input.parse()?;
            Ok(attrs)
        };
        if let Ok(attrs) = parser.parse_str(&ts.to_string()) {
            return eval_attrs_cfg(&attrs);
        }
        return Ok(CfgOutcome::ALWAYS_TRUE);
    }
    eval_attrs_cfg(shadowing::foreign_item_attrs(item))
}

/// يفحص سمة `syn::Meta` مع فكّ جميع طبقات `#[cfg_attr(..., inner...)]` المتداخلة بوعي القطبية
/// وبعمق محدود بـ [`MAX_ATTR_UNWRAP_DEPTH`].
pub fn any_effective_meta_with_polarity(
    meta: &Meta,
    polarity: CfgPolarity,
    predicate: &mut impl FnMut(&Meta) -> bool,
) -> bool {
    any_effective_meta_polarity_bounded(meta, CfgOutcome::ALWAYS_TRUE, polarity, 0, predicate)
}

/// يفحص قائمة سمات `syn::Attribute` مع تقييم شروط `#[cfg_attr(...)]` وفق القطبية المطلوبة.
pub fn attrs_any_effective_meta(
    attrs: &[Attribute],
    polarity: CfgPolarity,
    predicate: &mut impl FnMut(&Meta) -> bool,
) -> bool {
    attrs
        .iter()
        .any(|attr| any_effective_meta_with_polarity(&attr.meta, polarity, predicate))
}

/// يتحقق مما إذا كانت السمات تفعّل سمة مسارية بسيطة بالمعرّف `ident` حتمًا في بيئة الإنتاج
/// (بما في ذلك عبر `#[cfg_attr(...)]` المتداخلة، مع تجاهل الشروط غير الحتمية مثل `doc` و`miri` و`windows`).
#[must_use]
pub fn attrs_has_effective_ident_in_prod(attrs: &[Attribute], ident: &str) -> bool {
    attrs_any_effective_meta(
        attrs,
        CfgPolarity::MustHoldInProd,
        &mut |meta| matches!(meta, Meta::Path(path) if path_is_ident_raw(path, ident)),
    )
}

fn any_effective_meta_polarity_bounded(
    meta: &Meta,
    accumulated: CfgOutcome,
    polarity: CfgPolarity,
    depth: usize,
    predicate: &mut impl FnMut(&Meta) -> bool,
) -> bool {
    if depth >= MAX_ATTR_UNWRAP_DEPTH {
        return false;
    }
    if let Meta::List(list) = meta
        && path_is_ident_raw(&list.path, "cfg_attr")
    {
        let Ok((cfg_expr, nested_metas)) = parse_cfg_attr_meta_list(list) else {
            return false;
        };
        let next_outcome = accumulated.and(cfg_expr.eval_both());
        if !next_outcome.satisfies(polarity) {
            return false;
        }
        return nested_metas.iter().any(|nested| {
            any_effective_meta_polarity_bounded(
                nested,
                next_outcome,
                polarity,
                depth + 1,
                predicate,
            )
        });
    }
    accumulated.satisfies(polarity) && predicate(meta)
}
