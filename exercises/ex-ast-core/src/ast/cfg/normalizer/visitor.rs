//! تنفيذ `syn::visit_mut::VisitMut` لمُطبِّع `#[cfg(...)]` (`CfgNormalizer`).

use super::*;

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
