//! ممر التحقق القرائي الصفري النسخ لشروط `#[cfg(...)]` و`#[cfg_attr(...)]` فوق [`CfgPolicyEvaluator`].

mod expr_checks;

use std::collections::HashSet;

use syn::{
    Attribute, Block, Expr, Field, Fields, File, FnArg, ForeignItem, ImplItem, Item, ItemEnum,
    ItemForeignMod, ItemImpl, ItemMod, ItemStruct, ItemTrait, ItemUnion, Stmt, TraitItem,
};

use super::eval_attrs_cfg;
use super::policy::CfgPolicyEvaluator;
use super::shadowing::{OwnedPair, expr_attrs, impl_item_attrs, item_attrs, trait_item_attrs};
use crate::ast::walker::AstTraversalKernel;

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
        policy: CfgPolicyEvaluator::new(allow_cfg_not_test),
    };
    if let Some(outcome) = validator.policy.eval_file_attrs(&file.attrs)
        && !outcome.is_false_in_prod()
    {
        validator.validate_item_list(&file.items);
    }
    validator.policy.into_result()
}

struct CfgValidator {
    policy: CfgPolicyEvaluator,
}

impl CfgValidator {
    fn validate_item_list(&mut self, items: &[Item]) {
        let Some((outcomes, prod_methods)) = self.policy.eval_item_list_policy(items) else {
            return;
        };
        for (item, outcome) in items.iter().zip(&outcomes) {
            if self.policy.has_error() {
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
        if self.policy.has_error() {
            return;
        }
        self.policy.check_attrs(item_attrs(item));
        match item {
            Item::Mod(m) => self.validate_mod(m),
            Item::Fn(f) => {
                self.validate_sig(&f.sig);
                self.walk_block(&f.block, ());
            }
            Item::Trait(t) => self.validate_trait(t),
            Item::ForeignMod(fm) => self.validate_foreign_mod(fm),
            Item::Struct(ItemStruct { fields, .. }) => self.validate_fields(fields),
            Item::Union(ItemUnion { fields, .. }) => self.validate_named_fields(&fields.named),
            Item::Enum(e) => self.validate_enum(e),
            Item::Const(c) => self.walk_expr(&c.expr, ()),
            Item::Static(s) => self.walk_expr(&s.expr, ()),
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
        let Some(outcomes) = self.policy.eval_trait_items_policy(node) else {
            return;
        };
        for (ti, outcome) in node.items.iter().zip(&outcomes) {
            if self.policy.has_error() {
                return;
            }
            if !outcome.is_false_in_prod() {
                self.policy.check_attrs(trait_item_attrs(ti));
                match ti {
                    TraitItem::Fn(f) => {
                        self.validate_sig(&f.sig);
                        if let Some(b) = &f.default {
                            self.walk_block(b, ());
                        }
                    }
                    TraitItem::Const(c) => {
                        if let Some((_, e)) = &c.default {
                            self.walk_expr(e, ());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn validate_foreign_mod(&mut self, node: &ItemForeignMod) {
        let Some(outcomes) = self.policy.eval_foreign_mod_policy(node) else {
            return;
        };
        for (fi, outcome) in node.items.iter().zip(&outcomes) {
            if self.policy.has_error() {
                return;
            }
            if !outcome.is_false_in_prod()
                && let ForeignItem::Fn(f) = fi
            {
                self.policy.check_attrs(&f.attrs);
                self.validate_sig(&f.sig);
            }
        }
    }
}
