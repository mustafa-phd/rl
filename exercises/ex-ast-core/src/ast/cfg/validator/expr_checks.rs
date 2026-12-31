//! فحوصات سمات `#[cfg(...)]` على التعبيرات والكتل في `CfgValidator`.

use super::*;
use crate::shared::{ident_in_string_set, ident_to_owned, with_raw_ident};

impl CfgValidator {
    pub(super) fn validate_impl_with_scope_methods(
        &mut self,
        imp: &ItemImpl,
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

        self.check_attrs(&imp.attrs);
        for (ii, outcome) in imp.items.iter().zip(&outcomes) {
            if self.error.is_some() {
                return;
            }
            if !outcome.is_false_in_prod() {
                self.check_attrs(impl_item_attrs(ii));
                match ii {
                    ImplItem::Fn(f) => {
                        self.validate_sig(&f.sig);
                        self.validate_block(&f.block);
                    }
                    ImplItem::Const(c) => self.validate_expr(&c.expr),
                    _ => {}
                }
            }
        }
    }

    pub(super) fn validate_fields(&mut self, fields: &Fields) {
        match fields {
            Fields::Named(n) => self.validate_named_fields(&n.named),
            Fields::Unnamed(u) => {
                for field in &u.unnamed {
                    if self.check_and_decide_keep(&field.attrs, "على حقل بنية صفّية")
                    {
                        self.check_attrs(&field.attrs);
                    }
                }
            }
            Fields::Unit => {}
        }
    }

    pub(super) fn validate_named_fields(
        &mut self,
        fields: &syn::punctuated::Punctuated<Field, syn::Token![,]>,
    ) {
        for field in fields {
            if self.check_and_decide_keep(&field.attrs, "على حقل بنية") {
                self.check_attrs(&field.attrs);
            }
        }
    }

    pub(super) fn validate_enum(&mut self, node: &ItemEnum) {
        for variant in &node.variants {
            if self.check_and_decide_keep(&variant.attrs, "على متغير تعداد `enum`") {
                self.check_attrs(&variant.attrs);
                self.validate_fields(&variant.fields);
                if let Some((_, e)) = &variant.discriminant {
                    self.validate_expr(e);
                }
            }
        }
    }

    pub(super) fn validate_sig(&mut self, sig: &syn::Signature) {
        for arg in &sig.inputs {
            let attrs = match arg {
                FnArg::Receiver(r) => &r.attrs,
                FnArg::Typed(pt) => &pt.attrs,
            };
            if self.check_and_decide_keep(attrs, "على معامل دالة") {
                self.check_attrs(attrs);
            }
        }
    }

    pub(super) fn validate_block(&mut self, block: &Block) {
        if self.error.is_some() {
            return;
        }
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
        for stmt in &block.stmts {
            if self.error.is_some() {
                return;
            }
            if !self.check_and_decide_keep(stmt_attrs(stmt), "داخل جسم دالة أو كتلة")
            {
                continue;
            }
            match stmt {
                Stmt::Local(l) => {
                    self.check_attrs(&l.attrs);
                    if let Some(init) = &l.init {
                        self.validate_expr(&init.expr);
                        if let Some((_, div)) = &init.diverge {
                            self.validate_expr(div);
                        }
                    }
                }
                Stmt::Item(it) => self.validate_item(it),
                Stmt::Expr(e, _) => self.validate_expr(e),
                Stmt::Macro(m) => self.check_attrs(&m.attrs),
            }
        }
    }

    pub(super) fn validate_expr(&mut self, expr: &Expr) {
        if self.error.is_some() {
            return;
        }
        let attrs = expr_attrs(expr);
        if !self.check_and_decide_keep(attrs, "على تعبير داخل دالة") {
            return;
        }
        self.check_attrs(attrs);
        match expr {
            Expr::Array(e) => e.elems.iter().for_each(|x| self.validate_expr(x)),
            Expr::Assign(e) => {
                self.validate_expr(&e.left);
                self.validate_expr(&e.right);
            }
            Expr::Async(e) => self.validate_block(&e.block),
            Expr::Await(e) => self.validate_expr(&e.base),
            Expr::Binary(e) => {
                self.validate_expr(&e.left);
                self.validate_expr(&e.right);
            }
            Expr::Block(e) => self.validate_block(&e.block),
            Expr::Break(e) => {
                if let Some(x) = &e.expr {
                    self.validate_expr(x);
                }
            }
            Expr::Call(e) => {
                self.validate_expr(&e.func);
                e.args.iter().for_each(|x| self.validate_expr(x));
            }
            Expr::Cast(e) => self.validate_expr(&e.expr),
            Expr::Closure(e) => self.validate_expr(&e.body),
            Expr::Const(e) => self.validate_block(&e.block),
            Expr::Field(e) => self.validate_expr(&e.base),
            Expr::ForLoop(e) => {
                self.validate_expr(&e.expr);
                self.validate_block(&e.body);
            }
            Expr::Group(e) => self.validate_expr(&e.expr),
            Expr::If(e) => {
                self.validate_expr(&e.cond);
                self.validate_block(&e.then_branch);
                if let Some((_, eb)) = &e.else_branch {
                    self.validate_expr(eb);
                }
            }
            Expr::Index(e) => {
                self.validate_expr(&e.expr);
                self.validate_expr(&e.index);
            }
            Expr::Let(e) => self.validate_expr(&e.expr),
            Expr::Loop(e) => self.validate_block(&e.body),
            Expr::Match(e) => {
                self.validate_expr(&e.expr);
                for arm in &e.arms {
                    if self.check_and_decide_keep(&arm.attrs, "على ذراع `match`") {
                        self.check_attrs(&arm.attrs);
                        if let Some((_, g)) = &arm.guard {
                            self.validate_expr(g);
                        }
                        self.validate_expr(&arm.body);
                    }
                }
            }
            Expr::MethodCall(e) => {
                self.validate_expr(&e.receiver);
                e.args.iter().for_each(|x| self.validate_expr(x));
            }
            Expr::Paren(e) => self.validate_expr(&e.expr),
            Expr::Range(e) => {
                if let Some(x) = &e.start {
                    self.validate_expr(x);
                }
                if let Some(x) = &e.end {
                    self.validate_expr(x);
                }
            }
            Expr::Reference(e) => self.validate_expr(&e.expr),
            Expr::Repeat(e) => {
                self.validate_expr(&e.expr);
                self.validate_expr(&e.len);
            }
            Expr::Return(e) => {
                if let Some(x) = &e.expr {
                    self.validate_expr(x);
                }
            }
            Expr::Struct(e) => {
                for f in &e.fields {
                    self.validate_expr(&f.expr);
                }
                if let Some(r) = &e.rest {
                    self.validate_expr(r);
                }
            }
            Expr::Try(e) => self.validate_expr(&e.expr),
            Expr::TryBlock(e) => self.validate_block(&e.block),
            Expr::Tuple(e) => e.elems.iter().for_each(|x| self.validate_expr(x)),
            Expr::Unary(e) => self.validate_expr(&e.expr),
            Expr::Unsafe(e) => self.validate_block(&e.block),
            Expr::While(e) => {
                self.validate_expr(&e.cond);
                self.validate_block(&e.body);
            }
            Expr::Yield(e) => {
                if let Some(x) = &e.expr {
                    self.validate_expr(x);
                }
            }
            _ => {}
        }
    }
}
