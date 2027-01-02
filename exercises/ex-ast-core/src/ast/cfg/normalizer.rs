//! ممر التطبيع القابل للتعديل (`syn::visit_mut::VisitMut`) فوق [`CfgPolicyEvaluator`].

mod visitor;

use std::collections::HashSet;

use syn::punctuated::Punctuated;
use syn::visit_mut::{self, VisitMut};
use syn::{
    Attribute, Block, Expr, ExprTuple, FieldsNamed, FieldsUnnamed, File, FnArg, Item, ItemEnum,
    ItemForeignMod, ItemImpl, ItemMod, ItemTrait,
};

use super::policy::CfgPolicyEvaluator;
use super::shadowing::{OwnedPair, expr_attrs};

/// يطبّع جميع سمات `cfg` و`cfg_attr` في ملف `syn::File` كامل عبر ممر `VisitMut` واحد.
pub(crate) fn normalize_file_cfg(file: &mut File, allow_cfg_not_test: bool) -> Result<(), String> {
    let mut normalizer = CfgNormalizer::new(allow_cfg_not_test);
    normalizer.visit_file_mut(file);
    normalizer.policy.into_result()
}

/// يطبّع جميع سمات `cfg` و`cfg_attr` داخل كتلة `syn::Block` مستقلة عبر ممر `VisitMut` واحد.
pub(crate) fn normalize_block_cfg(
    block: &mut Block,
    allow_cfg_not_test: bool,
) -> Result<(), String> {
    let mut normalizer = CfgNormalizer::new(allow_cfg_not_test);
    normalizer.visit_block_mut(block);
    normalizer.policy.into_result()
}

struct CfgNormalizer {
    policy: CfgPolicyEvaluator,
}

impl CfgNormalizer {
    fn new(allow_cfg_not_test: bool) -> Self {
        Self {
            policy: CfgPolicyEvaluator::new(allow_cfg_not_test),
        }
    }

    fn normalize_item_list(&mut self, items: &mut Vec<Item>) {
        let Some((outcomes, prod_methods)) = self.policy.eval_item_list_policy(items) else {
            return;
        };
        retain_by_outcomes(items, &outcomes);

        for item in items.iter_mut() {
            if self.policy.has_error() {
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
        let Some(outcomes) = self.policy.eval_impl_items_policy(imp, scope_prod_methods) else {
            return;
        };
        retain_by_outcomes(&mut imp.items, &outcomes);
        visit_mut::visit_item_impl_mut(self, imp);
    }
}

fn retain_by_outcomes<T>(items: &mut Vec<T>, outcomes: &[super::CfgOutcome]) {
    let mut idx = 0usize;
    items.retain(|_| {
        let keep = outcomes
            .get(idx)
            .is_none_or(|outcome| !outcome.is_false_in_prod());
        idx += 1;
        keep
    });
}

fn retain_by_flags<T>(items: &mut Vec<T>, keep_flags: &[bool]) {
    let mut idx = 0usize;
    items.retain(|_| {
        let keep = keep_flags.get(idx).copied().unwrap_or(true);
        idx += 1;
        keep
    });
}
