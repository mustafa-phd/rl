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
//! - ممر `VisitMut` واحد يفحص ويطبّع جميع مواضع الـ AST: العناصر العليا، الوحدات المتداخلة،
//!   عناصر `impl`/`trait`/`extern`، أجسام الدوال، الجمل، التعابير، أذرع `match`، حقول البنى،
//!   متغيرات التعدادات، ومعاملات الدوال.

use std::collections::HashSet;

use proc_macro2::TokenStream;
use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, Block, Expr, ExprTuple, FieldsNamed, FieldsUnnamed, File, FnArg, ForeignItem,
    ImplItem, Item, ItemEnum, ItemForeignMod, ItemImpl, ItemMod, ItemTrait, LitBool, LitStr, Meta,
    Stmt, Token, TraitItem,
};

use super::{MAX_ATTR_UNWRAP_DEPTH, type_root_ident};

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
            CfgPolarity::MayHold => {
                !matches!(self.prod, TriBool::False) || !matches!(self.test, TriBool::False)
            }
        }
    }
}

/// قطبية فكّ `#[cfg_attr(...)]`:
/// - `MustHold`: للحراس الإيجابيين (يجب أن يتحقق الشرط في كلٍّ من الإنتاج والاختبار).
/// - `MayHold`: للحراس السلبيين (يُفعَّل الحارس إن أمكن تحقق الشرط في الإنتاج أو الاختبار).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CfgPolarity {
    MustHold,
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
    /// يحلّل تيار رموز `cfg(...)` بالكامل ويفشل بإغلاق آمن عند وجود أي رموز مشوّهة أو زائدة.
    pub(crate) fn parse_tokens(tokens: TokenStream) -> Result<Self, String> {
        let parser = |input: ParseStream<'_>| -> syn::Result<Self> {
            let expr = parse_cfg_expr_bounded(input, 0)?;
            if !input.is_empty() {
                return Err(input.error("رموز زائدة غير متوقعة داخل تعبير `cfg(...)`"));
            }
            Ok(expr)
        };
        parser
            .parse2(tokens)
            .map_err(|err| format!("انتهاك صياغة شرط الترجمة `cfg(...)`: {err}"))
    }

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
}

fn parse_cfg_expr_bounded(input: ParseStream<'_>, depth: usize) -> syn::Result<CfgExpr> {
    if depth >= MAX_CFG_EXPR_DEPTH {
        return Err(input.error("عمق تداخل تعبير `cfg(...)` يتجاوز الحد المسموح"));
    }

    if input.peek(LitBool) {
        let lit: LitBool = input.parse()?;
        return Ok(if lit.value {
            CfgExpr::True
        } else {
            CfgExpr::False
        });
    }

    let ident: syn::Ident = input.parse()?;
    let name = ident.to_string();

    if input.peek(syn::token::Paren) {
        let content;
        syn::parenthesized!(content in input);
        return match name.as_str() {
            "all" => {
                let items = parse_cfg_expr_list(&content, depth + 1)?;
                Ok(CfgExpr::All(items))
            }
            "any" => {
                let items = parse_cfg_expr_list(&content, depth + 1)?;
                Ok(CfgExpr::Any(items))
            }
            "not" => {
                if content.is_empty() {
                    return Err(content.error("يتطلب `not(...)` شرطًا فرعيًا واحدًا"));
                }
                let inner = parse_cfg_expr_bounded(&content, depth + 1)?;
                if !content.is_empty() {
                    return Err(content.error("يتطلب `not(...)` شرطًا فرعيًا واحدًا فقط"));
                }
                Ok(CfgExpr::Not(Box::new(inner)))
            }
            _ => Err(syn::Error::new(
                ident.span(),
                format!("مركّب `cfg` غير معروف: `{name}(...)`"),
            )),
        };
    }

    if matches!(name.as_str(), "all" | "any" | "not") {
        return Err(syn::Error::new(
            ident.span(),
            format!("يتطلب المركّب `{name}` قوسين `(...)` داخل `cfg`"),
        ));
    }

    if input.peek(Token![=]) {
        let _eq: Token![=] = input.parse()?;
        let val: LitStr = input.parse()?;
        return Ok(CfgExpr::NameValue {
            key: name,
            value: val.value(),
        });
    }

    Ok(CfgExpr::Ident(name))
}

fn parse_cfg_expr_list(input: ParseStream<'_>, depth: usize) -> syn::Result<Vec<CfgExpr>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        items.push(parse_cfg_expr_bounded(input, depth)?);
        if input.is_empty() {
            break;
        }
        let _comma: Token![,] = input.parse()?;
    }
    Ok(items)
}

/// يحلّل محتوى `cfg_attr(pred, meta1, meta2, ...)` إلى `(CfgExpr, Vec<Meta>)` مع فشل مغلق.
pub(crate) fn parse_cfg_attr_tokens(tokens: TokenStream) -> Result<(CfgExpr, Vec<Meta>), String> {
    let parser = |input: ParseStream<'_>| -> syn::Result<(CfgExpr, Vec<Meta>)> {
        if input.is_empty() {
            return Err(input.error("تعبير `cfg_attr(...)` فارغ"));
        }
        let pred = parse_cfg_expr_bounded(input, 0)?;
        let mut metas = Vec::new();
        if !input.is_empty() {
            let _comma: Token![,] = input.parse()?;
            let parsed = Punctuated::<Meta, Token![,]>::parse_terminated(input)?;
            metas.extend(parsed);
        }
        Ok((pred, metas))
    };
    parser
        .parse2(tokens)
        .map_err(|err| format!("انتهاك صياغة سمة `cfg_attr(...)`: {err}"))
}

/// يتحقق من سلامة سمة `#[cfg(...)]` أو `#[cfg_attr(...)]` بشكل عودي بعمق محدود
/// ويقيّم كل سمة `cfg(...)` ناتجة وفق منطق Kleene ثلاثي القيم مع الإغلاق الآمن.
fn validate_single_cfg_or_cfg_attr(attr: &Attribute) -> Result<Option<CfgOutcome>, String> {
    if attr.path().is_ident("cfg") {
        let Meta::List(list) = &attr.meta else {
            return Err(
                "انتهاك صياغة `#[cfg(...)]`: يجب أن تكون السمة على صورة قائمة `#[cfg(predicate)]`."
                    .to_string(),
            );
        };
        let expr = CfgExpr::parse_tokens(list.tokens.clone())?;
        return Ok(Some(expr.eval_both()));
    }

    if attr.path().is_ident("cfg_attr") {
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
    let (pred, nested_metas) = parse_cfg_attr_tokens(list.tokens.clone())?;
    let next_pred = accumulated_pred.and(pred.eval_both());
    let mut combined = CfgOutcome::ALWAYS_TRUE;

    for nested in &nested_metas {
        if nested.path().is_ident("cfg_attr") {
            let nested_outcome = validate_cfg_attr_meta(nested, next_pred, depth + 1)?;
            combined = combined.and(nested_outcome);
        } else if nested.path().is_ident("cfg") {
            let Meta::List(cfg_list) = nested else {
                return Err(
                    "انتهاك صياغة `cfg(...)` داخل `cfg_attr`: يجب أن تكون على صورة `cfg(predicate)`."
                        .to_string(),
                );
            };
            let inner_expr = CfgExpr::parse_tokens(cfg_list.tokens.clone())?;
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

fn foreign_item_eval_cfg(item: &ForeignItem) -> Result<CfgOutcome, String> {
    if let ForeignItem::Verbatim(ts) = item {
        let parser = |input: ParseStream<'_>| -> syn::Result<Vec<Attribute>> {
            let attrs = input.call(Attribute::parse_outer)?;
            let _: TokenStream = input.parse()?;
            Ok(attrs)
        };
        if let Ok(attrs) = parser.parse2(ts.clone()) {
            return eval_attrs_cfg(&attrs);
        }
        return Ok(CfgOutcome::ALWAYS_TRUE);
    }
    eval_attrs_cfg(foreign_item_attrs(item))
}

/// يفحص سمة `syn::Meta` مع فكّ جميع طبقات `#[cfg_attr(..., inner...)]` المتداخلة بوعي القطبية
/// وبعمق محدود بـ [`MAX_ATTR_UNWRAP_DEPTH`].
pub(crate) fn any_effective_meta_with_polarity(
    meta: &Meta,
    polarity: CfgPolarity,
    predicate: &mut impl FnMut(&Meta) -> bool,
) -> bool {
    any_effective_meta_polarity_bounded(meta, CfgOutcome::ALWAYS_TRUE, polarity, 0, predicate)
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
        && list.path.is_ident("cfg_attr")
    {
        let Ok((cfg_expr, nested_metas)) = parse_cfg_attr_tokens(list.tokens.clone()) else {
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

// ============================================================================
// ممر التطبيع الشامل لشجرة الصياغة المجردة (`syn::visit_mut::VisitMut`)
// ============================================================================

/// يطبّع جميع سمات `cfg` و`cfg_attr` في ملف `syn::File` كامل عبر ممر `VisitMut` واحد.
pub(crate) fn normalize_file_cfg(file: &mut File, allow_cfg_not_test: bool) -> Result<(), String> {
    let mut normalizer = CfgNormalizer {
        allow_cfg_not_test,
        error: None,
    };
    normalizer.visit_file_mut(file);
    if let Some(err) = normalizer.error {
        return Err(err);
    }
    Ok(())
}

/// يطبّع جميع سمات `cfg` و`cfg_attr` داخل كتلة `syn::Block` مستقلة عبر ممر `VisitMut` واحد.
pub(crate) fn normalize_block_cfg(
    block: &mut Block,
    allow_cfg_not_test: bool,
) -> Result<(), String> {
    let mut normalizer = CfgNormalizer {
        allow_cfg_not_test,
        error: None,
    };
    normalizer.visit_block_mut(block);
    if let Some(err) = normalizer.error {
        return Err(err);
    }
    Ok(())
}

struct CfgNormalizer {
    allow_cfg_not_test: bool,
    error: Option<String>,
}

impl CfgNormalizer {
    fn set_err(&mut self, err: String) {
        if self.error.is_none() {
            self.error = Some(err);
        }
    }

    /// يقيّم سمات عقدة ويرفض `cfg(not(test))` وما يكافئه عند منع ذلك، ويعيد `true` إذا كانت
    /// العقدة يجب الإبقاء عليها في الشجرة الإنتاجية، أو `false` إذا وجب تجريدها.
    fn check_and_decide_keep(&mut self, attrs: &[Attribute], context: &str) -> bool {
        if self.error.is_some() {
            return false;
        }
        let outcome = match eval_attrs_cfg(attrs) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.set_err(err);
                return false;
            }
        };
        if outcome.is_always_false() {
            return false;
        }
        if !self.allow_cfg_not_test && outcome.is_false_in_test_only() {
            self.set_err(format!(
                "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام شرط ترجمة يُعطَّل في `cfg(test)` {context} للالتفاف على الفحص البنيوي."
            ));
            return false;
        }
        !outcome.is_false_in_prod()
    }

    fn normalize_item_list(&mut self, items: &mut Vec<Item>) {
        if self.error.is_some() {
            return;
        }

        let mut outcomes = Vec::with_capacity(items.len());
        for item in items.iter() {
            let outcome = match eval_attrs_cfg(item_attrs(item)) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.set_err(err);
                    return;
                }
            };
            if !outcome.is_always_false()
                && !self.allow_cfg_not_test
                && outcome.is_false_in_test_only()
            {
                self.set_err(
                    "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` لتقسيم الشيفرة بين الإنتاج والاختبار والالتفاف على الفحص البنيوي."
                        .to_string(),
                );
                return;
            }
            outcomes.push(outcome);
        }

        // فحص تظليل `#[cfg(test)]` لجميع أنواع العناصر الإحدى عشرة المطلوبة قبل التجريد.
        if let Err(err) = check_item_slice_shadowing(items, &outcomes) {
            self.set_err(err);
            return;
        }

        // جمع أساليب الإنتاج على مستوى الوحدة للتحقق من التظليل عبر كتل `impl` المتعددة للنوع نفسه.
        let prod_methods = collect_prod_impl_methods(items, &outcomes);

        // تجريد جميع العناصر الكاذبة في الإنتاج (سواءً `cfg(test)` أو كاذبة دائمًا).
        let mut idx = 0usize;
        items.retain(|_| {
            let keep = !outcomes[idx].is_false_in_prod();
            idx += 1;
            keep
        });

        for item in items.iter_mut() {
            if self.error.is_some() {
                return;
            }
            if let Item::Impl(imp) = item {
                self.normalize_impl_with_scope_methods(imp, &prod_methods);
            } else {
                self.visit_item_mut(item);
            }
        }
    }

    fn normalize_impl_with_scope_methods(
        &mut self,
        imp: &mut ItemImpl,
        scope_prod_methods: &HashSet<(String, String)>,
    ) {
        if self.error.is_some() {
            return;
        }

        let mut outcomes = Vec::with_capacity(imp.items.len());
        for ii in &imp.items {
            let outcome = match eval_attrs_cfg(impl_item_attrs(ii)) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.set_err(err);
                    return;
                }
            };
            if !outcome.is_always_false()
                && !self.allow_cfg_not_test
                && outcome.is_false_in_test_only()
            {
                self.set_err(
                    "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل كتلة `impl` لتقسيم الشيفرة بين الإنتاج والاختبار."
                        .to_string(),
                );
                return;
            }
            outcomes.push(outcome);
        }

        let self_ty = type_root_ident(&imp.self_ty);
        let mut local_prod_fns = HashSet::new();
        let mut local_prod_consts = HashSet::new();
        let mut local_prod_types = HashSet::new();

        for (ii, outcome) in imp.items.iter().zip(&outcomes) {
            if outcome.is_false_in_prod() {
                continue;
            }
            match ii {
                ImplItem::Fn(m) => {
                    local_prod_fns.insert(m.sig.ident.to_string());
                }
                ImplItem::Const(c) => {
                    local_prod_consts.insert(c.ident.to_string());
                }
                ImplItem::Type(t) => {
                    local_prod_types.insert(t.ident.to_string());
                }
                _ => {}
            }
        }

        for (ii, outcome) in imp.items.iter().zip(&outcomes) {
            if !outcome.is_test_only() {
                continue;
            }
            match ii {
                ImplItem::Fn(m) => {
                    let mname = m.sig.ident.to_string();
                    let shadows_scope = self_ty.as_ref().is_some_and(|st| {
                        scope_prod_methods.contains(&(st.clone(), mname.clone()))
                    });
                    if local_prod_fns.contains(&mname) || shadows_scope {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {mname}` يظلّل أسلوبًا إنتاجيًا داخل `impl`."
                        ));
                        return;
                    }
                }
                ImplItem::Const(c) => {
                    let cname = c.ident.to_string();
                    if local_prod_consts.contains(&cname) {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {cname}` يظلّل ثابتًا إنتاجيًا داخل `impl`."
                        ));
                        return;
                    }
                }
                ImplItem::Type(t) => {
                    let tname = t.ident.to_string();
                    if local_prod_types.contains(&tname) {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف نوع `#[cfg(test)] type {tname}` يظلّل نوعًا إنتاجيًا داخل `impl`."
                        ));
                        return;
                    }
                }
                _ => {}
            }
        }

        let mut idx = 0usize;
        imp.items.retain(|_| {
            let keep = !outcomes[idx].is_false_in_prod();
            idx += 1;
            keep
        });

        visit_mut::visit_item_impl_mut(self, imp);
    }
}

impl VisitMut for CfgNormalizer {
    fn visit_file_mut(&mut self, file: &mut File) {
        if self.error.is_some() {
            return;
        }
        let outcome = match eval_attrs_cfg(&file.attrs) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.set_err(err);
                return;
            }
        };
        if outcome.is_always_false() {
            file.items.clear();
            return;
        }
        if !self.allow_cfg_not_test && outcome.is_false_in_test_only() {
            self.set_err(
                "انتهاك شرط الترجمة (`#![cfg(not(test))]`): يُمنع استخدام `#![cfg(not(test))]` على مستوى الملف للالتفاف على الفحص البنيوي."
                    .to_string(),
            );
            return;
        }
        if outcome.is_false_in_prod() {
            file.items.clear();
            return;
        }

        self.normalize_item_list(&mut file.items);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if self.error.is_some() {
            return;
        }
        for attr in &mut node.attrs {
            self.visit_attribute_mut(attr);
        }
        if let Some((_, sub_items)) = &mut node.content {
            self.normalize_item_list(sub_items);
        }
    }

    fn visit_item_impl_mut(&mut self, node: &mut ItemImpl) {
        self.normalize_impl_with_scope_methods(node, &HashSet::new());
    }

    fn visit_item_trait_mut(&mut self, node: &mut ItemTrait) {
        if self.error.is_some() {
            return;
        }
        let mut outcomes = Vec::with_capacity(node.items.len());
        for ti in &node.items {
            let outcome = match eval_attrs_cfg(trait_item_attrs(ti)) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.set_err(err);
                    return;
                }
            };
            if !outcome.is_always_false()
                && !self.allow_cfg_not_test
                && outcome.is_false_in_test_only()
            {
                self.set_err(
                    "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل `trait` لتقسيم الشيفرة بين الإنتاج والاختبار."
                        .to_string(),
                );
                return;
            }
            outcomes.push(outcome);
        }

        let mut prod_fns = HashSet::new();
        let mut prod_consts = HashSet::new();
        let mut prod_types = HashSet::new();
        for (ti, outcome) in node.items.iter().zip(&outcomes) {
            if outcome.is_false_in_prod() {
                continue;
            }
            match ti {
                TraitItem::Fn(m) => {
                    prod_fns.insert(m.sig.ident.to_string());
                }
                TraitItem::Const(c) => {
                    prod_consts.insert(c.ident.to_string());
                }
                TraitItem::Type(t) => {
                    prod_types.insert(t.ident.to_string());
                }
                _ => {}
            }
        }

        for (ti, outcome) in node.items.iter().zip(&outcomes) {
            if !outcome.is_test_only() {
                continue;
            }
            match ti {
                TraitItem::Fn(m) => {
                    let name = m.sig.ident.to_string();
                    if prod_fns.contains(&name) {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {name}` يظلّل أسلوبًا إنتاجيًا داخل `trait`."
                        ));
                        return;
                    }
                }
                TraitItem::Const(c) => {
                    let name = c.ident.to_string();
                    if prod_consts.contains(&name) {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {name}` يظلّل ثابتًا إنتاجيًا داخل `trait`."
                        ));
                        return;
                    }
                }
                TraitItem::Type(t) => {
                    let name = t.ident.to_string();
                    if prod_types.contains(&name) {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف نوع `#[cfg(test)] type {name}` يظلّل نوعًا إنتاجيًا داخل `trait`."
                        ));
                        return;
                    }
                }
                _ => {}
            }
        }

        let mut idx = 0usize;
        node.items.retain(|_| {
            let keep = !outcomes[idx].is_false_in_prod();
            idx += 1;
            keep
        });

        visit_mut::visit_item_trait_mut(self, node);
    }

    fn visit_item_foreign_mod_mut(&mut self, node: &mut ItemForeignMod) {
        if self.error.is_some() {
            return;
        }
        let mut outcomes = Vec::with_capacity(node.items.len());
        for fi in &node.items {
            let outcome = match foreign_item_eval_cfg(fi) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.set_err(err);
                    return;
                }
            };
            if !outcome.is_always_false()
                && !self.allow_cfg_not_test
                && outcome.is_false_in_test_only()
            {
                self.set_err(
                    "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل كتلة `extern`."
                        .to_string(),
                );
                return;
            }
            outcomes.push(outcome);
        }

        let mut idx = 0usize;
        node.items.retain(|_| {
            let keep = !outcomes[idx].is_false_in_prod();
            idx += 1;
            keep
        });

        visit_mut::visit_item_foreign_mod_mut(self, node);
    }

    fn visit_fields_named_mut(&mut self, fields: &mut FieldsNamed) {
        if self.error.is_some() {
            return;
        }
        retain_punctuated(&mut fields.named, |field| {
            self.check_and_decide_keep(&field.attrs, "على حقل بنية")
        });
        if self.error.is_some() {
            return;
        }
        visit_mut::visit_fields_named_mut(self, fields);
    }

    fn visit_fields_unnamed_mut(&mut self, fields: &mut FieldsUnnamed) {
        if self.error.is_some() {
            return;
        }
        retain_punctuated(&mut fields.unnamed, |field| {
            self.check_and_decide_keep(&field.attrs, "على حقل بنية صفّية")
        });
        if self.error.is_some() {
            return;
        }
        visit_mut::visit_fields_unnamed_mut(self, fields);
    }

    fn visit_item_enum_mut(&mut self, node: &mut ItemEnum) {
        if self.error.is_some() {
            return;
        }
        retain_punctuated(&mut node.variants, |variant| {
            self.check_and_decide_keep(&variant.attrs, "على متغير تعداد `enum`")
        });
        if self.error.is_some() {
            return;
        }
        visit_mut::visit_item_enum_mut(self, node);
    }

    fn visit_signature_mut(&mut self, sig: &mut syn::Signature) {
        if self.error.is_some() {
            return;
        }
        retain_punctuated(&mut sig.inputs, |arg| {
            let attrs = match arg {
                FnArg::Receiver(r) => &r.attrs,
                FnArg::Typed(pt) => &pt.attrs,
            };
            self.check_and_decide_keep(attrs, "على معامل دالة")
        });
        if self.error.is_some() {
            return;
        }
        visit_mut::visit_signature_mut(self, sig);
    }

    fn visit_block_mut(&mut self, block: &mut Block) {
        if self.error.is_some() {
            return;
        }

        // فحص تظليل العناصر المحلية (`Stmt::Item`) داخل الكتلة نفسها قبل التجريد.
        let mut local_items = Vec::new();
        let mut local_outcomes = Vec::new();
        for stmt in &block.stmts {
            if let Stmt::Item(item) = stmt {
                let outcome = match eval_attrs_cfg(item_attrs(item)) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        self.set_err(err);
                        return;
                    }
                };
                if !outcome.is_always_false()
                    && !self.allow_cfg_not_test
                    && outcome.is_false_in_test_only()
                {
                    self.set_err(
                        "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل جسم دالة أو كتلة للالتفاف على الفحص البنيوي."
                            .to_string(),
                    );
                    return;
                }
                local_items.push(item);
                local_outcomes.push(outcome);
            }
        }
        if !local_items.is_empty()
            && let Err(err) = check_item_ref_slice_shadowing(&local_items, &local_outcomes)
        {
            self.set_err(err);
            return;
        }

        let mut keep_flags = Vec::with_capacity(block.stmts.len());
        for stmt in &block.stmts {
            let attrs = stmt_attrs(stmt);
            let keep = self.check_and_decide_keep(attrs, "داخل جسم دالة أو كتلة");
            if self.error.is_some() {
                return;
            }
            keep_flags.push(keep);
        }

        let mut idx = 0usize;
        block.stmts.retain(|_| {
            let keep = keep_flags[idx];
            idx += 1;
            keep
        });

        visit_mut::visit_block_mut(self, block);
    }

    fn visit_expr_match_mut(&mut self, node: &mut syn::ExprMatch) {
        if self.error.is_some() {
            return;
        }
        let mut keep_flags = Vec::with_capacity(node.arms.len());
        for arm in &node.arms {
            let keep = self.check_and_decide_keep(&arm.attrs, "على ذراع `match`");
            if self.error.is_some() {
                return;
            }
            keep_flags.push(keep);
        }
        let mut idx = 0usize;
        node.arms.retain(|_| {
            let keep = keep_flags[idx];
            idx += 1;
            keep
        });
        visit_mut::visit_expr_match_mut(self, node);
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.error.is_some() {
            return;
        }
        if !self.check_and_decide_keep(expr_attrs(expr), "على تعبير داخل دالة") {
            if self.error.is_none() {
                *expr = empty_tuple_expr();
            }
            return;
        }

        match expr {
            Expr::Call(call) => {
                retain_punctuated(&mut call.args, |arg| {
                    self.check_and_decide_keep(expr_attrs(arg), "على وسيط استدعاء دالة")
                });
            }
            Expr::MethodCall(mc) => {
                retain_punctuated(&mut mc.args, |arg| {
                    self.check_and_decide_keep(expr_attrs(arg), "على وسيط استدعاء أسلوب")
                });
            }
            Expr::Array(arr) => {
                retain_punctuated(&mut arr.elems, |elem| {
                    self.check_and_decide_keep(expr_attrs(elem), "على عنصر مصفوفة")
                });
            }
            Expr::Tuple(tup) => {
                retain_punctuated(&mut tup.elems, |elem| {
                    self.check_and_decide_keep(expr_attrs(elem), "على عنصر صف")
                });
            }
            Expr::Struct(st) => {
                retain_punctuated(&mut st.fields, |fv| {
                    self.check_and_decide_keep(&fv.attrs, "على حقل تهيئة بنية")
                });
            }
            _ => {}
        }

        if self.error.is_some() {
            return;
        }
        visit_mut::visit_expr_mut(self, expr);
    }

    fn visit_attribute_mut(&mut self, attr: &mut Attribute) {
        if self.error.is_some() {
            return;
        }
        if let Err(err) = validate_single_cfg_or_cfg_attr(attr) {
            self.set_err(err);
        }
    }
}

fn empty_tuple_expr() -> Expr {
    Expr::Tuple(ExprTuple {
        attrs: Vec::new(),
        paren_token: Default::default(),
        elems: Punctuated::new(),
    })
}

fn retain_punctuated<T, P>(list: &mut Punctuated<T, P>, mut keep: impl FnMut(&mut T) -> bool)
where
    P: Default,
{
    let old = std::mem::take(list);
    let mut kept = Punctuated::new();
    for mut item in old {
        if keep(&mut item) {
            kept.push(item);
        }
    }
    *list = kept;
}

fn impl_trait_and_self_key(imp: &ItemImpl) -> Option<(Option<String>, String)> {
    let self_ty = type_root_ident(&imp.self_ty)?;
    let trait_name = imp
        .trait_
        .as_ref()
        .and_then(|(_, path, _)| path.segments.last().map(|s| s.ident.to_string()));
    Some((trait_name, self_ty))
}

fn collect_prod_impl_methods(items: &[Item], outcomes: &[CfgOutcome]) -> HashSet<(String, String)> {
    let mut prod_methods = HashSet::new();
    for (item, outcome) in items.iter().zip(outcomes) {
        if outcome.is_false_in_prod() {
            continue;
        }
        if let Item::Impl(imp) = item
            && let Some((_, self_ty)) = impl_trait_and_self_key(imp)
        {
            for ii in &imp.items {
                if let Ok(ii_outcome) = eval_attrs_cfg(impl_item_attrs(ii))
                    && !ii_outcome.is_false_in_prod()
                    && let ImplItem::Fn(m) = ii
                {
                    prod_methods.insert((self_ty.clone(), m.sig.ident.to_string()));
                }
            }
        }
    }
    prod_methods
}

fn check_item_slice_shadowing(items: &[Item], outcomes: &[CfgOutcome]) -> Result<(), String> {
    let refs: Vec<&Item> = items.iter().collect();
    check_item_ref_slice_shadowing(&refs, outcomes)
}

fn check_item_ref_slice_shadowing(items: &[&Item], outcomes: &[CfgOutcome]) -> Result<(), String> {
    let mut prod_fns = HashSet::new();
    let mut prod_values = HashSet::new();
    let mut prod_types = HashSet::new();
    let mut prod_traits = HashSet::new();
    let mut prod_mods = HashSet::new();
    let mut prod_trait_impls = HashSet::new();
    let mut prod_methods: HashSet<(String, String)> = HashSet::new();

    for (&item, outcome) in items.iter().zip(outcomes) {
        if outcome.is_false_in_prod() {
            continue;
        }
        match item {
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                prod_fns.insert(name.clone());
                prod_values.insert(name);
            }
            Item::Const(c) => {
                prod_values.insert(c.ident.to_string());
            }
            Item::Static(s) => {
                prod_values.insert(s.ident.to_string());
            }
            Item::Struct(s) => {
                prod_types.insert(s.ident.to_string());
            }
            Item::Enum(e) => {
                prod_types.insert(e.ident.to_string());
            }
            Item::Union(u) => {
                prod_types.insert(u.ident.to_string());
            }
            Item::Type(t) => {
                prod_types.insert(t.ident.to_string());
            }
            Item::Trait(tr) => {
                let name = tr.ident.to_string();
                prod_traits.insert(name.clone());
                prod_types.insert(name);
            }
            Item::TraitAlias(ta) => {
                let name = ta.ident.to_string();
                prod_traits.insert(name.clone());
                prod_types.insert(name);
            }
            Item::Mod(m) => {
                prod_mods.insert(m.ident.to_string());
            }
            Item::Impl(imp) => {
                if let Some((trait_opt, self_ty)) = impl_trait_and_self_key(imp) {
                    if let Some(tr) = trait_opt {
                        prod_trait_impls.insert((tr, self_ty.clone()));
                    }
                    for ii in &imp.items {
                        if let Ok(ii_outcome) = eval_attrs_cfg(impl_item_attrs(ii))
                            && !ii_outcome.is_false_in_prod()
                            && let ImplItem::Fn(m) = ii
                        {
                            prod_methods.insert((self_ty.clone(), m.sig.ident.to_string()));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (&item, outcome) in items.iter().zip(outcomes) {
        if !outcome.is_test_only() {
            continue;
        }
        match item {
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                if prod_fns.contains(&name) || prod_values.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف دالة `#[cfg(test)] fn {name}` تظلّل الدالة الإنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::Const(c) => {
                let name = c.ident.to_string();
                if prod_values.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {name}` يظلّل رمزًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Static(s) => {
                let name = s.ident.to_string();
                if prod_values.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف عنصر `#[cfg(test)] static {name}` يظلّل رمزًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Struct(s) => {
                let name = s.ident.to_string();
                if prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف بنية `#[cfg(test)] struct {name}` تظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Enum(e) => {
                let name = e.ident.to_string();
                if prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف تعداد `#[cfg(test)] enum {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Union(u) => {
                let name = u.ident.to_string();
                if prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اتحاد `#[cfg(test)] union {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                if prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف اسم بديل `#[cfg(test)] type {name}` يظلّل نوعًا إنتاجيًا بالاسم نفسه."
                    ));
                }
            }
            Item::Trait(tr) => {
                let name = tr.ident.to_string();
                if prod_traits.contains(&name) || prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة `#[cfg(test)] trait {name}` تظلّل سمة إنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::TraitAlias(ta) => {
                let name = ta.ident.to_string();
                if prod_traits.contains(&name) || prod_types.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف سمة بديلة `#[cfg(test)] trait {name}` تظلّل سمة إنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::Mod(m) => {
                let name = m.ident.to_string();
                if prod_mods.contains(&name) {
                    return Err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف وحدة `#[cfg(test)] mod {name}` تظلّل وحدة إنتاجية بالاسم نفسه."
                    ));
                }
            }
            Item::Impl(imp) => {
                if let Some((trait_opt, self_ty)) = impl_trait_and_self_key(imp) {
                    if let Some(tr) = trait_opt {
                        if prod_trait_impls.contains(&(tr.clone(), self_ty.clone())) {
                            return Err(format!(
                                "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف `#[cfg(test)] impl {tr} for {self_ty}` يظلّل تطبيقًا إنتاجيًا."
                            ));
                        }
                    } else {
                        for ii in &imp.items {
                            if let ImplItem::Fn(m) = ii {
                                let mname = m.sig.ident.to_string();
                                if prod_methods.contains(&(self_ty.clone(), mname.clone())) {
                                    return Err(format!(
                                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {self_ty}::{mname}` يظلّل أسلوبًا إنتاجيًا."
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn foreign_item_attrs(item: &ForeignItem) -> &[Attribute] {
    match item {
        ForeignItem::Fn(i) => &i.attrs,
        ForeignItem::Static(i) => &i.attrs,
        ForeignItem::Type(i) => &i.attrs,
        ForeignItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn stmt_attrs(stmt: &Stmt) -> &[Attribute] {
    match stmt {
        Stmt::Local(l) => &l.attrs,
        Stmt::Item(item) => item_attrs(item),
        Stmt::Expr(expr, _) => expr_attrs(expr),
        Stmt::Macro(m) => &m.attrs,
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}
