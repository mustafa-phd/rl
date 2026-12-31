//! ممر التطبيع الشامل لشجرة الصياغة المجردة (`syn::visit_mut::VisitMut`) وفحص تظليل `#[cfg(test)]`.
//!
//! يفحص هذا الممر جميع مواضع الـ AST: العناصر العليا، الوحدات المتداخلة، عناصر `impl`/`trait`/`extern`،
//! أجسام الدوال، الجمل، التعابير، أذرع `match`، حقول البنى، متغيرات التعدادات، ومعاملات الدوال،
//! مع استخدام مفاتيح بحث مستعارة بلا تخصيص (`PairKey`) عند فحص التظليل.

mod visitor;

use std::collections::HashSet;

use syn::punctuated::Punctuated;
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, Block, Expr, ExprTuple, FieldsNamed, FieldsUnnamed, File, FnArg, ImplItem, Item,
    ItemEnum, ItemForeignMod, ItemImpl, ItemMod, ItemTrait, Stmt, TraitItem,
};

use super::super::type_root_ident;
use super::shadowing::{
    OwnedPair, check_item_ref_slice_shadowing, check_item_slice_shadowing,
    collect_prod_impl_methods, expr_attrs, impl_item_attrs, item_attrs, pair_set_contains,
    stmt_attrs, trait_item_attrs,
};
use super::{eval_attrs_cfg, foreign_item_eval_cfg, validate_single_cfg_or_cfg_attr};
use crate::shared::{ident_in_string_set, ident_to_owned, with_raw_ident};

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
        scope_prod_methods: &HashSet<OwnedPair>,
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
                    local_prod_fns.insert(ident_to_owned(&m.sig.ident));
                }
                ImplItem::Const(c) => {
                    local_prod_consts.insert(ident_to_owned(&c.ident));
                }
                ImplItem::Type(t) => {
                    local_prod_types.insert(ident_to_owned(&t.ident));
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
                    let shadows = with_raw_ident(&m.sig.ident, |mname| {
                        local_prod_fns.contains(mname)
                            || self_ty.is_some_and(|st| {
                                crate::shared::with_stripped_ident(st, |st_name| {
                                    pair_set_contains(scope_prod_methods, st_name, mname)
                                })
                            })
                    });
                    if shadows {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف أسلوب `#[cfg(test)] fn {}` يظلّل أسلوبًا إنتاجيًا داخل `impl`.",
                            m.sig.ident
                        ));
                        return;
                    }
                }
                ImplItem::Const(c) => {
                    if ident_in_string_set(&c.ident, &local_prod_consts) {
                        self.set_err(format!(
                            "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف ثابت `#[cfg(test)] const {}` يظلّل ثابتًا إنتاجيًا داخل `impl`.",
                            c.ident
                        ));
                        return;
                    }
                }
                ImplItem::Type(t) if ident_in_string_set(&t.ident, &local_prod_types) => {
                    self.set_err(format!(
                        "انتهاك تظليل `#[cfg(test)]`: يُمنع تعريف نوع `#[cfg(test)] type {}` يظلّل نوعًا إنتاجيًا داخل `impl`.",
                        t.ident
                    ));
                    return;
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
