//! ممر التحقق القرائي الصفري النسخ لشروط `#[cfg(...)]` و`#[cfg_attr(...)]`.
//!
//! يتحقق من جميع شروط الترجمة ومنع `#[cfg(not(test))]` وتظليل `#[cfg(test)]`
//! دون استنساخ أو تعديل `syn::File` ودون استخدام `syn::visit::Visit`.

mod expr_checks;

use std::collections::HashSet;

use syn::{
    Attribute, Block, Expr, Field, Fields, File, FnArg, ForeignItem, ImplItem, Item, ItemEnum,
    ItemForeignMod, ItemImpl, ItemMod, ItemStruct, ItemTrait, ItemUnion, Stmt, TraitItem,
};

use super::super::type_root_ident;
use super::shadowing::{
    OwnedPair, check_item_ref_slice_shadowing, check_item_slice_shadowing,
    collect_prod_impl_methods, expr_attrs, impl_item_attrs, item_attrs, pair_set_contains,
    stmt_attrs, trait_item_attrs,
};
use super::{eval_attrs_cfg, foreign_item_eval_cfg, validate_single_cfg_or_cfg_attr};

/// يعيد `true` إذا كانت سمات العنصر تجعله كاذبًا في بيئة الإنتاج (مثل `#[cfg(test)]` أو `#[cfg(false)]`).
#[must_use]
pub fn attrs_is_false_in_prod(attrs: &[Attribute]) -> bool {
    eval_attrs_cfg(attrs).is_ok_and(|outcome| outcome.is_false_in_prod())
}

/// يعيد `true` إذا كانت سمات العنصر مخصّصة للاختبار فقط (كاذبة في الإنتاج وصحيحة/مجهولة في الاختبار،
/// مثل `#[cfg(test)]` أو `#[cfg(all(unix, test))]`).
#[must_use]
pub fn attrs_is_test_only(attrs: &[Attribute]) -> bool {
    eval_attrs_cfg(attrs).is_ok_and(|outcome| outcome.is_test_only())
}

struct ProdItemVisitor<'a> {
    f: &'a mut dyn FnMut(&Item),
}

impl<'ast> syn::visit::Visit<'ast> for ProdItemVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if attrs_is_false_in_prod(item_attrs(node)) {
            return;
        }
        (self.f)(node);
        syn::visit::visit_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if attrs_is_false_in_prod(&node.attrs) {
            return;
        }
        syn::visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if attrs_is_false_in_prod(&node.attrs) {
            return;
        }
        syn::visit::visit_trait_item_fn(self, node);
    }
}

fn visit_prod_items_dyn(items: &[Item], f: &mut dyn FnMut(&Item)) {
    let mut visitor = ProdItemVisitor { f };
    for item in items {
        syn::visit::Visit::visit_item(&mut visitor, item);
    }
}

/// يتجوّل عبر جميع العناصر الإنتاجية في `items` (بما فيها الوحدات وأجسام الدوال) مع تخطّي `#[cfg(test)]`
/// والعناصر الكاذبة في الإنتاج عبر `syn::visit::Visit` دون استنساخ `syn::File`.
pub fn visit_prod_items(items: &[Item], f: &mut impl FnMut(&Item)) {
    visit_prod_items_dyn(items, f);
}

/// يتحقق من جميع شروط `#[cfg(...)]` و`#[cfg_attr(...)]` ومنع `#[cfg(not(test))]` ومنع تظليل
/// الرموز الإنتاجية عبر `#[cfg(test)]` بصورة قرائية صفريّة النسخ دون تعديل أو استنساخ `syn::File`.
pub(crate) fn validate_file_cfg(file: &File, allow_cfg_not_test: bool) -> Result<(), String> {
    let mut validator = CfgValidator {
        allow_cfg_not_test,
        error: None,
    };
    validator.check_attrs(&file.attrs);
    validator.validate_item_list(&file.items);
    if let Some(err) = validator.error {
        return Err(err);
    }
    Ok(())
}

struct CfgValidator {
    allow_cfg_not_test: bool,
    error: Option<String>,
}

impl CfgValidator {
    fn set_err(&mut self, err: String) {
        if self.error.is_none() {
            self.error = Some(err);
        }
    }

    fn check_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if self.error.is_some() {
                return;
            }
            if let Err(err) = validate_single_cfg_or_cfg_attr(attr) {
                self.set_err(err);
            }
        }
    }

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

    fn validate_item_list(&mut self, items: &[Item]) {
        if self.error.is_some() {
            return;
        }
        let mut outcomes = Vec::with_capacity(items.len());
        for item in items {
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

        if let Err(err) = check_item_slice_shadowing(items, &outcomes) {
            self.set_err(err);
            return;
        }

        let prod_methods = collect_prod_impl_methods(items, &outcomes);

        for (item, outcome) in items.iter().zip(&outcomes) {
            if self.error.is_some() {
                return;
            }
            if outcome.is_false_in_prod() {
                continue;
            }
            if let Item::Impl(imp) = item {
                self.validate_impl_with_scope_methods(imp, &prod_methods);
            } else {
                self.validate_item(item);
            }
        }
    }

    fn validate_item(&mut self, item: &Item) {
        if self.error.is_some() {
            return;
        }
        self.check_attrs(item_attrs(item));
        match item {
            Item::Mod(m) => self.validate_mod(m),
            Item::Fn(f) => {
                self.validate_sig(&f.sig);
                self.validate_block(&f.block);
            }
            Item::Trait(t) => self.validate_trait(t),
            Item::ForeignMod(fm) => self.validate_foreign_mod(fm),
            Item::Struct(ItemStruct { fields, .. }) => self.validate_fields(fields),
            Item::Union(ItemUnion { fields, .. }) => self.validate_named_fields(&fields.named),
            Item::Enum(e) => self.validate_enum(e),
            Item::Const(c) => self.validate_expr(&c.expr),
            Item::Static(s) => self.validate_expr(&s.expr),
            Item::Impl(imp) => self.validate_impl_with_scope_methods(imp, &HashSet::new()),
            _ => {}
        }
    }

    fn validate_mod(&mut self, node: &ItemMod) {
        if let Some((_, items)) = &node.content {
            self.validate_item_list(items);
        }
    }

    fn validate_trait(&mut self, node: &ItemTrait) {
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
                    "انتهاك شرط الترجمة (`#[cfg(not(test))]`): يُمنع استخدام `#[cfg(not(test))]` داخل تعريف `trait`."
                        .to_string(),
                );
                return;
            }
            outcomes.push(outcome);
        }
        for (ti, outcome) in node.items.iter().zip(&outcomes) {
            if self.error.is_some() {
                return;
            }
            if !outcome.is_false_in_prod() {
                self.check_attrs(trait_item_attrs(ti));
                match ti {
                    TraitItem::Fn(f) => {
                        self.validate_sig(&f.sig);
                        if let Some(b) = &f.default {
                            self.validate_block(b);
                        }
                    }
                    TraitItem::Const(c) => {
                        if let Some((_, e)) = &c.default {
                            self.validate_expr(e);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn validate_foreign_mod(&mut self, node: &ItemForeignMod) {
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
            if !outcome.is_false_in_prod()
                && let ForeignItem::Fn(f) = fi
            {
                self.check_attrs(&f.attrs);
                self.validate_sig(&f.sig);
            }
        }
    }
}
