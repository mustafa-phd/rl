//! فحوصات سمات `#[cfg(...)]` على `impl` والحقول والكتل والتعابير في `CfgValidator`
//! عبر النواة الموحّدة [`AstTraversalKernel`].

use super::*;

impl CfgValidator {
    pub(super) fn validate_impl_with_scope_methods(
        &mut self,
        imp: &ItemImpl,
        scope_prod_methods: &HashSet<OwnedPair>,
    ) {
        let Some(outcomes) = self.policy.eval_impl_items_policy(imp, scope_prod_methods) else {
            return;
        };
        self.policy.check_attrs(&imp.attrs);
        for (ii, outcome) in imp.items.iter().zip(&outcomes) {
            if self.policy.has_error() {
                return;
            }
            if !outcome.is_false_in_prod() {
                self.policy.check_attrs(impl_item_attrs(ii));
                match ii {
                    ImplItem::Fn(f) => {
                        self.validate_sig(&f.sig);
                        self.walk_block(&f.block, ());
                    }
                    ImplItem::Const(c) => self.walk_expr(&c.expr, ()),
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
                    if self
                        .policy
                        .check_and_decide_keep(&field.attrs, "على حقل بنية صفّية")
                    {
                        self.policy.check_attrs(&field.attrs);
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
            if self
                .policy
                .check_and_decide_keep(&field.attrs, "على حقل بنية")
            {
                self.policy.check_attrs(&field.attrs);
            }
        }
    }

    pub(super) fn validate_enum(&mut self, node: &ItemEnum) {
        for variant in &node.variants {
            if self
                .policy
                .check_and_decide_keep(&variant.attrs, "على متغير تعداد `enum`")
            {
                self.policy.check_attrs(&variant.attrs);
                self.validate_fields(&variant.fields);
                if let Some((_, e)) = &variant.discriminant {
                    self.walk_expr(e, ());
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
            if self.policy.check_and_decide_keep(attrs, "على معامل دالة") {
                self.policy.check_attrs(attrs);
            }
        }
    }
}

impl<'ast> AstTraversalKernel<'ast> for CfgValidator {
    type Ctx = ();

    #[inline]
    fn should_stop(&self) -> bool {
        self.policy.has_error()
    }

    fn visit_block(&mut self, block: &'ast Block, _ctx: ()) {
        let Some(keep_flags) = self.policy.eval_block_stmts_policy(block) else {
            return;
        };
        for (stmt, keep) in block.stmts.iter().zip(keep_flags) {
            if self.should_stop() {
                return;
            }
            if !keep {
                continue;
            }
            match stmt {
                Stmt::Local(l) => {
                    self.policy.check_attrs(&l.attrs);
                    if let Some(init) = &l.init {
                        self.visit_expr(&init.expr, ());
                        if let Some((_, div)) = &init.diverge {
                            self.visit_expr(div, ());
                        }
                    }
                }
                Stmt::Item(it) => self.validate_item(it),
                Stmt::Expr(e, _) => self.visit_expr(e, ()),
                Stmt::Macro(m) => self.policy.check_attrs(&m.attrs),
            }
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr, _ctx: ()) {
        if self.should_stop() {
            return;
        }
        let attrs = expr_attrs(expr);
        if !self
            .policy
            .check_and_decide_keep(attrs, "على تعبير داخل دالة")
        {
            return;
        }
        self.policy.check_attrs(attrs);
        match expr {
            Expr::Match(em) => {
                self.visit_expr(&em.expr, ());
                let Some(keep_flags) = self.policy.eval_match_arms_policy(&em.arms) else {
                    return;
                };
                for (arm, keep) in em.arms.iter().zip(keep_flags) {
                    if self.should_stop() {
                        return;
                    }
                    if keep {
                        self.policy.check_attrs(&arm.attrs);
                        if let Some((_, g)) = &arm.guard {
                            self.visit_expr(g, ());
                        }
                        self.visit_expr(&arm.body, ());
                    }
                }
            }
            Expr::Struct(es) => {
                for fv in &es.fields {
                    if self.should_stop() {
                        return;
                    }
                    if self
                        .policy
                        .check_and_decide_keep(&fv.attrs, "على حقل تهيئة بنية")
                    {
                        self.policy.check_attrs(&fv.attrs);
                        self.visit_expr(&fv.expr, ());
                    }
                }
                if let Some(rest) = &es.rest {
                    self.visit_expr(rest, ());
                }
            }
            _ => self.walk_expr_default(expr, ()),
        }
    }
}
