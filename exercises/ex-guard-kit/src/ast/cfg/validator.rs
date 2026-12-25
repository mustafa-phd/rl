//! ممر التحقق القرائي الصفري النسخ لشروط `#[cfg(...)]` و`#[cfg_attr(...)]`.
//!
//! يتحقق من جميع شروط الترجمة ومنع `#[cfg(not(test))]` وتظليل `#[cfg(test)]`
//! دون استنساخ أو تعديل `syn::File` ودون استخدام `syn::visit::Visit`.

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
pub(crate) fn attrs_is_false_in_prod(attrs: &[Attribute]) -> bool {
    eval_attrs_cfg(attrs).is_ok_and(|outcome| outcome.is_false_in_prod())
}

/// يعيد `true` إذا كانت سمات العنصر مخصّصة للاختبار فقط (كاذبة في الإنتاج وصحيحة/مجهولة في الاختبار،
/// مثل `#[cfg(test)]` أو `#[cfg(all(unix, test))]`).
#[must_use]
pub(crate) fn attrs_is_test_only(attrs: &[Attribute]) -> bool {
    eval_attrs_cfg(attrs).is_ok_and(|outcome| outcome.is_test_only())
}

/// يتجوّل عبر جميع العناصر الإنتاجية في `items` (بما فيها الوحدات وأجسام الدوال) مع تخطّي `#[cfg(test)]`
/// والعناصر الكاذبة في الإنتاج دون استنساخ `syn::File`.
pub(crate) fn visit_prod_items(items: &[Item], f: &mut impl FnMut(&Item)) {
    for item in items {
        if attrs_is_false_in_prod(item_attrs(item)) {
            continue;
        }
        f(item);
        match item {
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    visit_prod_items(sub, f);
                }
            }
            Item::Fn(func) => visit_prod_block(&func.block, f),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !attrs_is_false_in_prod(&m.attrs)
                    {
                        visit_prod_block(&m.block, f);
                    }
                }
            }
            _ => {}
        }
    }
}

fn visit_prod_block(block: &Block, f: &mut impl FnMut(&Item)) {
    for stmt in &block.stmts {
        if let Stmt::Item(item) = stmt {
            visit_prod_items(std::slice::from_ref(item), f);
        }
    }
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

    fn validate_impl_with_scope_methods(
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
                    let shadows_scope = self_ty
                        .as_deref()
                        .is_some_and(|st| pair_set_contains(scope_prod_methods, st, &mname));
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

    fn validate_fields(&mut self, fields: &Fields) {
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

    fn validate_named_fields(
        &mut self,
        fields: &syn::punctuated::Punctuated<Field, syn::Token![,]>,
    ) {
        for field in fields {
            if self.check_and_decide_keep(&field.attrs, "على حقل بنية") {
                self.check_attrs(&field.attrs);
            }
        }
    }

    fn validate_enum(&mut self, node: &ItemEnum) {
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

    fn validate_sig(&mut self, sig: &syn::Signature) {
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

    fn validate_block(&mut self, block: &Block) {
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

    fn validate_expr(&mut self, expr: &Expr) {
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
