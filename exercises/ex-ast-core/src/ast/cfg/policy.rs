//! مقيّم سياسة `#[cfg(...)]` و`#[cfg_attr(...)]` الموحّد (`CfgPolicyEvaluator`).
//!
//! يجمع هذا المقيّم منطق التحقق من `#[cfg(not(test))]` وفحص تظليل `#[cfg(test)]`
//! لجميع مواضع الـ AST مرةً واحدة بحيث يشترك فيه ممر التحقق القرائي (`CfgValidator`)
//! وممر التطبيع القابل للتعديل (`CfgNormalizer`) دون أي تكرار أو تباين.

use std::collections::HashSet;

use syn::{
    Arm, Attribute, Block, ForeignItem, ImplItem, Item, ItemForeignMod, ItemImpl, ItemTrait, Stmt,
    TraitItem,
};

use super::super::type_root_ident;
use super::shadowing::{
    OwnedPair, check_item_ref_slice_shadowing, check_item_slice_shadowing,
    collect_prod_impl_methods, impl_item_attrs, item_attrs, pair_set_contains, stmt_attrs,
    trait_item_attrs,
};
use super::{CfgOutcome, eval_attrs_cfg, foreign_item_eval_cfg, validate_single_cfg_or_cfg_attr};
use crate::shared::{ident_in_string_set, ident_to_owned, with_raw_ident, with_stripped_ident};

/// مقيّم سياسة `#[cfg]` الموحّد المشترك بين وضعي القراءة (`CfgValidator`) والتعديل (`CfgNormalizer`).
pub(super) struct CfgPolicyEvaluator {
    allow_cfg_not_test: bool,
    error: Option<String>,
}

impl CfgPolicyEvaluator {
    #[inline]
    pub(super) fn new(allow_cfg_not_test: bool) -> Self {
        Self {
            allow_cfg_not_test,
            error: None,
        }
    }

    #[inline]
    pub(super) fn has_error(&self) -> bool {
        self.error.is_some()
    }

    #[inline]
    pub(super) fn set_err(&mut self, err: String) {
        if self.error.is_none() {
            self.error = Some(err);
        }
    }

    #[inline]
    pub(super) fn into_result(self) -> Result<(), String> {
        match self.error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(super) fn check_attr(&mut self, attr: &Attribute) {
        if self.error.is_some() {
            return;
        }
        if let Err(err) = validate_single_cfg_or_cfg_attr(attr) {
            self.set_err(err);
        }
    }

    pub(super) fn check_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if self.error.is_some() {
                return;
            }
            self.check_attr(attr);
        }
    }

    fn eval_with_not_test_guard(
        &mut self,
        res: Result<CfgOutcome, String>,
        not_test_msg: &str,
    ) -> Option<CfgOutcome> {
        if self.error.is_some() {
            return None;
        }
        let outcome = match res {
            Ok(outcome) => outcome,
            Err(err) => {
                self.set_err(err);
                return None;
            }
        };
        if !outcome.is_always_false() && !self.allow_cfg_not_test && outcome.is_false_in_test_only()
        {
            self.set_err(not_test_msg.to_owned());
            return None;
        }
        Some(outcome)
    }

    /// يقيّم سمات عقدة ويرفض `cfg(not(test))` وما يكافئه عند منع ذلك، ويعيد `true` إذا كانت
    /// العقدة يجب الإبقاء عليها في الشجرة الإنتاجية، أو `false` إذا وجب تجريدها أو تخطّيها.
    pub(super) fn check_and_decide_keep(&mut self, attrs: &[Attribute], context: &str) -> bool {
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

    pub(super) fn eval_file_attrs(&mut self, attrs: &[Attribute]) -> Option<CfgOutcome> {
        self.eval_with_not_test_guard(
            eval_attrs_cfg(attrs),
            "انتهاك شرط الترجمة (`#![cfg(not(test))]`): يُمنع استخدام `#![cfg(not(test))]` على مستوى الملف للالتفاف على الفحص البنيوي.",
        )
    }

    pub(super) fn eval_item_list_policy(
        &mut self,
        items: &[Item],
    ) -> Option<(Vec<CfgOutcome>, HashSet<OwnedPair>)> {
        if self.error.is_some() {
            return None;
        }
        let mut outcomes = Vec::with_capacity(items.len());
        for item in items {
            let outcome = self.eval_with_not_test_guard(
                eval_attrs_cfg(item_attrs(item)),
                "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` لتقسيم الشيفرة بين الإنتاج والاختبار والالتفاف على الفحص البنيوي.",
            )?;
            outcomes.push(outcome);
        }
        if let Err(err) = check_item_slice_shadowing(items, &outcomes) {
            self.set_err(err);
            return None;
        }
        let prod_methods = collect_prod_impl_methods(items, &outcomes);
        Some((outcomes, prod_methods))
    }

    pub(super) fn eval_impl_items_policy(
        &mut self,
        imp: &ItemImpl,
        scope_prod_methods: &HashSet<OwnedPair>,
    ) -> Option<Vec<CfgOutcome>> {
        if self.error.is_some() {
            return None;
        }
        let mut outcomes = Vec::with_capacity(imp.items.len());
        for ii in &imp.items {
            let outcome = self.eval_with_not_test_guard(
                eval_attrs_cfg(impl_item_attrs(ii)),
                "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل كتلة `impl` لتقسيم الشيفرة بين الإنتاج والاختبار.",
            )?;
            outcomes.push(outcome);
        }
        self.check_impl_items_shadowing(imp, &outcomes, scope_prod_methods)?;
        Some(outcomes)
    }

    fn check_impl_items_shadowing(
        &mut self,
        imp: &ItemImpl,
        outcomes: &[CfgOutcome],
        scope_prod_methods: &HashSet<OwnedPair>,
    ) -> Option<()> {
        let self_ty = type_root_ident(&imp.self_ty);
        let (mut prod_fns, mut prod_consts, mut prod_types) =
            (HashSet::new(), HashSet::new(), HashSet::new());

        for (ii, outcome) in imp.items.iter().zip(outcomes) {
            if outcome.is_false_in_prod() {
                continue;
            }
            match ii {
                ImplItem::Fn(m) => {
                    prod_fns.insert(ident_to_owned(&m.sig.ident));
                }
                ImplItem::Const(c) => {
                    prod_consts.insert(ident_to_owned(&c.ident));
                }
                ImplItem::Type(t) => {
                    prod_types.insert(ident_to_owned(&t.ident));
                }
                _ => {}
            }
        }

        for (ii, outcome) in imp.items.iter().zip(outcomes) {
            if !outcome.is_test_only() {
                continue;
            }
            match ii {
                ImplItem::Fn(m) => {
                    let shadows = with_raw_ident(&m.sig.ident, |mname| {
                        prod_fns.contains(mname)
                            || self_ty.is_some_and(|st| {
                                with_stripped_ident(st, |st_name| {
                                    pair_set_contains(scope_prod_methods, st_name, mname)
                                })
                            })
                    });
                    if shadows {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {}` يظلّل أسلوبًا إنتاجيًا داخل `impl`.",
                            m.sig.ident
                        ));
                        return None;
                    }
                }
                ImplItem::Const(c) if ident_in_string_set(&c.ident, &prod_consts) => {
                    self.set_err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {}` يظلّل ثابتًا إنتاجيًا داخل `impl`.",
                        c.ident
                    ));
                    return None;
                }
                ImplItem::Type(t) if ident_in_string_set(&t.ident, &prod_types) => {
                    self.set_err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف نوع `#[cfg(test)] type {}` يظلّل نوعًا إنتاجيًا داخل `impl`.",
                        t.ident
                    ));
                    return None;
                }
                _ => {}
            }
        }
        Some(())
    }

    pub(super) fn eval_trait_items_policy(&mut self, node: &ItemTrait) -> Option<Vec<CfgOutcome>> {
        if self.error.is_some() {
            return None;
        }
        let mut outcomes = Vec::with_capacity(node.items.len());
        for ti in &node.items {
            let outcome = self.eval_with_not_test_guard(
                eval_attrs_cfg(trait_item_attrs(ti)),
                "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل `trait` لتقسيم الشيفرة بين الإنتاج والاختبار.",
            )?;
            outcomes.push(outcome);
        }
        self.check_trait_items_shadowing(node, &outcomes)?;
        Some(outcomes)
    }

    fn check_trait_items_shadowing(
        &mut self,
        node: &ItemTrait,
        outcomes: &[CfgOutcome],
    ) -> Option<()> {
        let (mut prod_fns, mut prod_consts, mut prod_types) =
            (HashSet::new(), HashSet::new(), HashSet::new());

        for (ti, outcome) in node.items.iter().zip(outcomes) {
            if outcome.is_false_in_prod() {
                continue;
            }
            match ti {
                TraitItem::Fn(m) => {
                    prod_fns.insert(ident_to_owned(&m.sig.ident));
                }
                TraitItem::Const(c) => {
                    prod_consts.insert(ident_to_owned(&c.ident));
                }
                TraitItem::Type(t) => {
                    prod_types.insert(ident_to_owned(&t.ident));
                }
                _ => {}
            }
        }

        for (ti, outcome) in node.items.iter().zip(outcomes) {
            if !outcome.is_test_only() {
                continue;
            }
            match ti {
                TraitItem::Fn(m) if ident_in_string_set(&m.sig.ident, &prod_fns) => {
                    self.set_err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {}` يظلّل أسلوبًا إنتاجيًا داخل `trait`.",
                        m.sig.ident
                    ));
                    return None;
                }
                TraitItem::Const(c) if ident_in_string_set(&c.ident, &prod_consts) => {
                    self.set_err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {}` يظلّل ثابتًا إنتاجيًا داخل `trait`.",
                        c.ident
                    ));
                    return None;
                }
                TraitItem::Type(t) if ident_in_string_set(&t.ident, &prod_types) => {
                    self.set_err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف نوع `#[cfg(test)] type {}` يظلّل نوعًا إنتاجيًا داخل `trait`.",
                        t.ident
                    ));
                    return None;
                }
                _ => {}
            }
        }
        Some(())
    }

    pub(super) fn eval_foreign_mod_policy(
        &mut self,
        node: &ItemForeignMod,
    ) -> Option<Vec<CfgOutcome>> {
        if self.error.is_some() {
            return None;
        }
        let mut outcomes = Vec::with_capacity(node.items.len());
        for fi in &node.items {
            let outcome = self.eval_foreign_item(fi)?;
            outcomes.push(outcome);
        }
        Some(outcomes)
    }

    fn eval_foreign_item(&mut self, fi: &ForeignItem) -> Option<CfgOutcome> {
        self.eval_with_not_test_guard(
            foreign_item_eval_cfg(fi),
            "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل كتلة `extern`.",
        )
    }

    pub(super) fn eval_block_stmts_policy(&mut self, block: &Block) -> Option<Vec<bool>> {
        if self.error.is_some() {
            return None;
        }
        let mut local_items = Vec::new();
        let mut local_outcomes = Vec::new();
        for stmt in &block.stmts {
            if let Stmt::Item(item) = stmt {
                let outcome = self.eval_with_not_test_guard(
                    eval_attrs_cfg(item_attrs(item)),
                    "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل جسم دالة أو كتلة للالتفاف على الفحص البنيوي.",
                )?;
                local_items.push(item);
                local_outcomes.push(outcome);
            }
        }
        if !local_items.is_empty()
            && let Err(err) = check_item_ref_slice_shadowing(&local_items, &local_outcomes)
        {
            self.set_err(err);
            return None;
        }

        let mut keep_flags = Vec::with_capacity(block.stmts.len());
        for stmt in &block.stmts {
            let keep = self.check_and_decide_keep(stmt_attrs(stmt), "داخل جسم دالة أو كتلة");
            if self.error.is_some() {
                return None;
            }
            keep_flags.push(keep);
        }
        Some(keep_flags)
    }

    pub(super) fn eval_match_arms_policy(&mut self, arms: &[Arm]) -> Option<Vec<bool>> {
        if self.error.is_some() {
            return None;
        }
        let mut keep_flags = Vec::with_capacity(arms.len());
        for arm in arms {
            let keep = self.check_and_decide_keep(&arm.attrs, "على ذراع `match`");
            if self.error.is_some() {
                return None;
            }
            keep_flags.push(keep);
        }
        Some(keep_flags)
    }
}
