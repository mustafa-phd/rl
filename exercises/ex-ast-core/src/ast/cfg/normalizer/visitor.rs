//! تنفيذ `syn::visit_mut::VisitMut` لمُطبِّع `#[cfg(...)]` (`CfgNormalizer`) فوق [`CfgPolicyEvaluator`].

use super::*;

impl VisitMut for CfgNormalizer {
    fn visit_file_mut(&mut self, file: &mut File) {
        let Some(outcome) = self.policy.eval_file_attrs(&file.attrs) else {
            return;
        };
        if outcome.is_false_in_prod() {
            file.items.clear();
            return;
        }
        self.normalize_item_list(&mut file.items);
    }

    fn visit_item_mod_mut(&mut self, node: &mut ItemMod) {
        if self.policy.has_error() {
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
        let Some(outcomes) = self.policy.eval_trait_items_policy(node) else {
            return;
        };
        retain_by_outcomes(&mut node.items, &outcomes);
        visit_mut::visit_item_trait_mut(self, node);
    }

    fn visit_item_foreign_mod_mut(&mut self, node: &mut ItemForeignMod) {
        let Some(outcomes) = self.policy.eval_foreign_mod_policy(node) else {
            return;
        };
        retain_by_outcomes(&mut node.items, &outcomes);
        visit_mut::visit_item_foreign_mod_mut(self, node);
    }

    fn visit_fields_named_mut(&mut self, fields: &mut FieldsNamed) {
        if self.policy.has_error() {
            return;
        }
        retain_punctuated(&mut fields.named, |field| {
            self.policy
                .check_and_decide_keep(&field.attrs, "على حقل بنية")
        });
        if !self.policy.has_error() {
            visit_mut::visit_fields_named_mut(self, fields);
        }
    }

    fn visit_fields_unnamed_mut(&mut self, fields: &mut FieldsUnnamed) {
        if self.policy.has_error() {
            return;
        }
        retain_punctuated(&mut fields.unnamed, |field| {
            self.policy
                .check_and_decide_keep(&field.attrs, "على حقل بنية صفّية")
        });
        if !self.policy.has_error() {
            visit_mut::visit_fields_unnamed_mut(self, fields);
        }
    }

    fn visit_item_enum_mut(&mut self, node: &mut ItemEnum) {
        if self.policy.has_error() {
            return;
        }
        retain_punctuated(&mut node.variants, |variant| {
            self.policy
                .check_and_decide_keep(&variant.attrs, "على متغير تعداد `enum`")
        });
        if !self.policy.has_error() {
            visit_mut::visit_item_enum_mut(self, node);
        }
    }

    fn visit_signature_mut(&mut self, sig: &mut syn::Signature) {
        if self.policy.has_error() {
            return;
        }
        retain_punctuated(&mut sig.inputs, |arg| {
            let attrs = match arg {
                FnArg::Receiver(r) => &r.attrs,
                FnArg::Typed(pt) => &pt.attrs,
            };
            self.policy.check_and_decide_keep(attrs, "على معامل دالة")
        });
        if !self.policy.has_error() {
            visit_mut::visit_signature_mut(self, sig);
        }
    }

    fn visit_block_mut(&mut self, block: &mut Block) {
        let Some(keep_flags) = self.policy.eval_block_stmts_policy(block) else {
            return;
        };
        retain_by_flags(&mut block.stmts, &keep_flags);
        visit_mut::visit_block_mut(self, block);
    }

    fn visit_expr_match_mut(&mut self, node: &mut syn::ExprMatch) {
        let Some(keep_flags) = self.policy.eval_match_arms_policy(&node.arms) else {
            return;
        };
        retain_by_flags(&mut node.arms, &keep_flags);
        visit_mut::visit_expr_match_mut(self, node);
    }

    fn visit_expr_mut(&mut self, expr: &mut Expr) {
        if self.policy.has_error() {
            return;
        }
        if !self
            .policy
            .check_and_decide_keep(expr_attrs(expr), "على تعبير داخل دالة")
        {
            if !self.policy.has_error() {
                *expr = empty_tuple_expr();
            }
            return;
        }

        match expr {
            Expr::Call(call) => retain_punctuated(&mut call.args, |arg| {
                self.policy
                    .check_and_decide_keep(expr_attrs(arg), "على وسيط استدعاء دالة")
            }),
            Expr::MethodCall(mc) => retain_punctuated(&mut mc.args, |arg| {
                self.policy
                    .check_and_decide_keep(expr_attrs(arg), "على وسيط استدعاء أسلوب")
            }),
            Expr::Array(arr) => retain_punctuated(&mut arr.elems, |elem| {
                self.policy
                    .check_and_decide_keep(expr_attrs(elem), "على عنصر مصفوفة")
            }),
            Expr::Tuple(tup) => retain_punctuated(&mut tup.elems, |elem| {
                self.policy
                    .check_and_decide_keep(expr_attrs(elem), "على عنصر صف")
            }),
            Expr::Struct(st) => retain_punctuated(&mut st.fields, |fv| {
                self.policy
                    .check_and_decide_keep(&fv.attrs, "على حقل تهيئة بنية")
            }),
            _ => {}
        }

        if !self.policy.has_error() {
            visit_mut::visit_expr_mut(self, expr);
        }
    }

    fn visit_attribute_mut(&mut self, attr: &mut Attribute) {
        self.policy.check_attr(attr);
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
