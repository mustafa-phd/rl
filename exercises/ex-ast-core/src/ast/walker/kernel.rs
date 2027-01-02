//! نواة الاجتياز الموحّدة (`AstTraversalKernel`) لكتل وجمل وتعابير `syn` 2.
//!
//! تجمع هذه النواة الموزّع القانوني الوحيد لأبناء `Block` و`Stmt` و`Expr` مع خطافات
//! صفرية الكلفة للتوقّف المبكر والتقليم ودخول/خروج النطاق المعجمي وتوسيع الماكروات.

use syn::{Block, Expr, ImplItem, Item, Macro, Stmt, TraitItem};

use super::super::cfg::{attrs_is_false_in_prod, item_attrs};

/// النواة القانونية الموحّدة لاجتياز الكتل والجمل والتعابير في `syn` 2.
///
/// تعتمد عليها كل من [`super::MacroExpandingWalker`] و[`super::ScopedAstWalker`]
/// وأدوات التدقيق الأخرى دون تكرار شجرة تفكيك `syn::Expr`.
pub trait AstTraversalKernel<'ast> {
    /// نوع السياق الخفيف الممرّر عبر شجرة الاستدعاءات.
    type Ctx: Copy;

    /// يعيد `true` عند الحاجة لإيقاف الاجتياز مبكرًا.
    #[inline]
    fn should_stop(&self) -> bool {
        false
    }

    /// خطاف تقليم صفري الكلفة قبل الهبوط في كتلة [`Block`].
    #[inline]
    fn should_prune_block(&self, _block: &'ast Block, _ctx: Self::Ctx) -> bool {
        false
    }

    /// خطاف تقليم صفري الكلفة قبل الهبوط في جملة [`Stmt`].
    #[inline]
    fn should_prune_stmt(&self, _stmt: &'ast Stmt, _ctx: Self::Ctx) -> bool {
        false
    }

    /// خطاف تقليم صفري الكلفة قبل الهبوط في تعبير [`Expr`].
    #[inline]
    fn should_prune_expr(&self, _expr: &'ast Expr, _ctx: Self::Ctx) -> bool {
        false
    }

    /// خطاف تقليم صفري الكلفة قبل الهبوط في عنصر متداخل [`Item`].
    #[inline]
    fn should_prune_item(&self, _item: &'ast Item, _ctx: Self::Ctx) -> bool {
        false
    }

    /// خطاف يُستدعى عند دخول نطاق معجمي جديد (مثل كتلة `{ ... }`).
    #[inline]
    fn on_scope_enter(&mut self) {}

    /// خطاف يُستدعى عند مغادرة النطاق المعجمي الحالي.
    #[inline]
    fn on_scope_exit(&mut self) {}

    /// ينفّذ `f` داخل نطاق معجمي جديد؛ يمكن تجاوزه لاستخدام حارس RAII.
    #[inline]
    fn with_lexical_scope(&mut self, f: impl FnOnce(&mut Self))
    where
        Self: Sized,
    {
        self.on_scope_enter();
        f(self);
        self.on_scope_exit();
    }

    /// يُستدعى عند الدخول إلى كتلة [`Block`].
    fn visit_block(&mut self, block: &'ast Block, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if self.should_stop() || self.should_prune_block(block, ctx) {
            return;
        }
        self.with_lexical_scope(|this| this.walk_block_default(block, ctx));
    }

    /// يُستدعى عند كل جملة [`Stmt`] داخل الكتلة مع إشارة `is_tail` للتعبير الذيل دون فاصلة منقوطة.
    fn visit_stmt(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, is_tail: bool)
    where
        Self: Sized,
    {
        if self.should_stop() || self.should_prune_stmt(stmt, ctx) {
            return;
        }
        self.walk_stmt_default(stmt, ctx, is_tail);
    }

    /// يُستدعى عند كل تعبير [`Expr`].
    fn visit_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if self.should_stop() || self.should_prune_expr(expr, ctx) {
            return;
        }
        self.walk_expr_default(expr, ctx);
    }

    /// يُستدعى عند كل عنصر متداخل (`Stmt::Item`) داخل كتلة.
    fn visit_item(&mut self, item: &'ast Item, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if self.should_stop() || self.should_prune_item(item, ctx) {
            return;
        }
        self.walk_item_default(item, ctx);
    }

    /// يُستدعى عند كل استدعاء ماكرو (`Stmt::Macro` أو `Expr::Macro`).
    fn visit_macro(&mut self, _mac: &'ast Macro, _ctx: Self::Ctx) {}

    /// التنفيذ القانوني الافتراضي لاجتياز جمل الكتلة بالترتيب مع تمرير `is_tail`.
    fn walk_block_default(&mut self, block: &'ast Block, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        let last_idx = block.stmts.len().saturating_sub(1);
        for (idx, stmt) in block.stmts.iter().enumerate() {
            if self.should_stop() {
                break;
            }
            let is_tail = idx == last_idx && matches!(stmt, Stmt::Expr(_, None));
            self.visit_stmt(stmt, ctx, is_tail);
        }
    }

    /// التنفيذ القانوني الافتراضي لاجتياز جملة [`Stmt`].
    fn walk_stmt_default(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, _is_tail: bool)
    where
        Self: Sized,
    {
        if self.should_stop() {
            return;
        }
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    self.visit_expr(&init.expr, ctx);
                    if !self.should_stop()
                        && let Some((_, diverge)) = &init.diverge
                    {
                        self.visit_expr(diverge, ctx);
                    }
                }
            }
            Stmt::Expr(expr, _) => self.visit_expr(expr, ctx),
            Stmt::Macro(sm) => self.visit_macro(&sm.mac, ctx),
            Stmt::Item(item) => self.visit_item(item, ctx),
        }
    }

    /// التنفيذ القانوني الافتراضي لاجتياز عنصر متداخل [`Item`] مع تقليم عناصر `#[cfg(test)]`/الإنتاج المعطّلة.
    fn walk_item_default(&mut self, item: &'ast Item, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if self.should_stop() || attrs_is_false_in_prod(item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(f) => self.visit_block(&f.block, ctx),
            Item::Const(c) => self.visit_expr(&c.expr, ctx),
            Item::Static(s) => self.visit_expr(&s.expr, ctx),
            Item::Macro(m) => self.visit_macro(&m.mac, ctx),
            Item::Mod(m) => {
                if let Some((_, items)) = &m.content {
                    for child in items {
                        if self.should_stop() {
                            break;
                        }
                        self.visit_item(child, ctx);
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if self.should_stop() {
                        break;
                    }
                    match ii {
                        ImplItem::Fn(m) if !attrs_is_false_in_prod(&m.attrs) => {
                            self.visit_block(&m.block, ctx);
                        }
                        ImplItem::Const(c) if !attrs_is_false_in_prod(&c.attrs) => {
                            self.visit_expr(&c.expr, ctx);
                        }
                        ImplItem::Macro(m) if !attrs_is_false_in_prod(&m.attrs) => {
                            self.visit_macro(&m.mac, ctx);
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if self.should_stop() {
                        break;
                    }
                    match ti {
                        TraitItem::Fn(m) if !attrs_is_false_in_prod(&m.attrs) => {
                            if let Some(blk) = &m.default {
                                self.visit_block(blk, ctx);
                            }
                        }
                        TraitItem::Const(c) if !attrs_is_false_in_prod(&c.attrs) => {
                            if let Some((_, expr)) = &c.default {
                                self.visit_expr(expr, ctx);
                            }
                        }
                        TraitItem::Macro(m) if !attrs_is_false_in_prod(&m.attrs) => {
                            self.visit_macro(&m.mac, ctx);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// التنفيذ القانوني الوحيد لاجتياز جميع الأبناء المباشرين لتعبير [`Expr`].
    fn walk_expr_default(&mut self, expr: &'ast Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if self.should_stop() {
            return;
        }
        match expr {
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Async(syn::ExprAsync { block, .. })
            | Expr::Const(syn::ExprConst { block, .. })
            | Expr::TryBlock(syn::ExprTryBlock { block, .. })
            | Expr::Loop(syn::ExprLoop { body: block, .. }) => self.visit_block(block, ctx),
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, ctx);
                if !self.should_stop() {
                    self.visit_block(&ew.body, ctx);
                }
            }
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, ctx);
                if !self.should_stop() {
                    self.visit_block(&ef.body, ctx);
                }
            }
            Expr::If(ei) => {
                self.visit_expr(&ei.cond, ctx);
                if !self.should_stop() {
                    self.visit_block(&ei.then_branch, ctx);
                }
                if !self.should_stop()
                    && let Some((_, else_e)) = &ei.else_branch
                {
                    self.visit_expr(else_e, ctx);
                }
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr, ctx);
                for arm in &em.arms {
                    if self.should_stop() {
                        break;
                    }
                    if let Some((_, guard)) = &arm.guard {
                        self.visit_expr(guard, ctx);
                    }
                    if !self.should_stop() {
                        self.visit_expr(&arm.body, ctx);
                    }
                }
            }
            Expr::Closure(ec) => self.visit_expr(&ec.body, ctx),
            Expr::Let(el) => self.visit_expr(&el.expr, ctx),
            Expr::Macro(em) => self.visit_macro(&em.mac, ctx),
            Expr::Call(ec) => {
                self.visit_expr(&ec.func, ctx);
                walk_punctuated_exprs(self, &ec.args, ctx);
            }
            Expr::MethodCall(mc) => {
                self.visit_expr(&mc.receiver, ctx);
                walk_punctuated_exprs(self, &mc.args, ctx);
            }
            Expr::Binary(syn::ExprBinary {
                left: a, right: b, ..
            })
            | Expr::Assign(syn::ExprAssign {
                left: a, right: b, ..
            })
            | Expr::Index(syn::ExprIndex {
                expr: a, index: b, ..
            })
            | Expr::Repeat(syn::ExprRepeat {
                expr: a, len: b, ..
            }) => {
                self.visit_expr(a, ctx);
                if !self.should_stop() {
                    self.visit_expr(b, ctx);
                }
            }
            Expr::Paren(syn::ExprParen { expr: e, .. })
            | Expr::Group(syn::ExprGroup { expr: e, .. })
            | Expr::Unary(syn::ExprUnary { expr: e, .. })
            | Expr::Reference(syn::ExprReference { expr: e, .. })
            | Expr::RawAddr(syn::ExprRawAddr { expr: e, .. })
            | Expr::Cast(syn::ExprCast { expr: e, .. })
            | Expr::Try(syn::ExprTry { expr: e, .. })
            | Expr::Await(syn::ExprAwait { base: e, .. })
            | Expr::Field(syn::ExprField { base: e, .. })
            | Expr::Return(syn::ExprReturn { expr: Some(e), .. })
            | Expr::Break(syn::ExprBreak { expr: Some(e), .. })
            | Expr::Yield(syn::ExprYield { expr: Some(e), .. }) => self.visit_expr(e, ctx),
            Expr::Range(er) => {
                if let Some(start) = &er.start {
                    self.visit_expr(start, ctx);
                }
                if !self.should_stop()
                    && let Some(end) = &er.end
                {
                    self.visit_expr(end, ctx);
                }
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => walk_punctuated_exprs(self, elems, ctx),
            Expr::Struct(es) => {
                for pair in es.fields.pairs() {
                    if self.should_stop() {
                        break;
                    }
                    self.visit_expr(&pair.into_value().expr, ctx);
                }
                if !self.should_stop()
                    && let Some(rest) = &es.rest
                {
                    self.visit_expr(rest, ctx);
                }
            }
            Expr::Continue(_)
            | Expr::Infer(_)
            | Expr::Lit(_)
            | Expr::Path(_)
            | Expr::Return(syn::ExprReturn { expr: None, .. })
            | Expr::Break(syn::ExprBreak { expr: None, .. })
            | Expr::Yield(syn::ExprYield { expr: None, .. })
            | Expr::Verbatim(_) => {}
            // `syn::Expr` is `#[non_exhaustive]`; all compound variants are matched above.
            _ => {}
        }
    }

    /// نقطة دخول مريحة لاجتياز كتلة [`Block`].
    #[inline]
    fn walk_block(&mut self, block: &'ast Block, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if !self.should_stop() {
            self.visit_block(block, ctx);
        }
    }

    /// نقطة دخول مريحة لاجتياز تعبير [`Expr`].
    #[inline]
    fn walk_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if !self.should_stop() {
            self.visit_expr(expr, ctx);
        }
    }
}

#[inline]
fn walk_punctuated_exprs<'ast, K, P>(
    kernel: &mut K,
    list: &'ast syn::punctuated::Punctuated<Expr, P>,
    ctx: K::Ctx,
) where
    K: AstTraversalKernel<'ast>,
{
    for pair in list.pairs() {
        if kernel.should_stop() {
            break;
        }
        kernel.visit_expr(pair.into_value(), ctx);
    }
}

macro_rules! impl_kernel_adapter {
    (
        ($($lt:lifetime),+ ; $w:ident) for $ty:ty
        where $($where_clause:tt)*
    ) => {
        impl<$($lt),+, $w> $crate::ast::walker::AstTraversalKernel<'ast> for $ty
        where $($where_clause)*
        {
            type Ctx = $w::Ctx;

            #[inline]
            fn should_stop(&self) -> bool {
                self.0.should_stop()
            }

            #[inline]
            fn visit_block(&mut self, block: &'ast syn::Block, ctx: Self::Ctx) {
                self.0.visit_block(block, ctx);
            }

            #[inline]
            fn visit_stmt(&mut self, stmt: &'ast syn::Stmt, ctx: Self::Ctx, is_tail: bool) {
                self.0.visit_stmt(stmt, ctx, is_tail);
            }

            #[inline]
            fn visit_expr(&mut self, expr: &'ast syn::Expr, ctx: Self::Ctx) {
                self.0.visit_expr(expr, ctx);
            }

            #[inline]
            fn visit_macro(&mut self, mac: &'ast syn::Macro, ctx: Self::Ctx) {
                self.0.visit_macro(mac, ctx);
            }
        }
    };
    (
        with_items;
        ($($lt:lifetime),+ ; $w:ident) for $ty:ty
        where $($where_clause:tt)*
    ) => {
        impl<$($lt),+, $w> $crate::ast::walker::AstTraversalKernel<'ast> for $ty
        where $($where_clause)*
        {
            type Ctx = $w::Ctx;

            #[inline]
            fn should_stop(&self) -> bool {
                self.0.should_stop()
            }

            #[inline]
            fn visit_block(&mut self, block: &'ast syn::Block, ctx: Self::Ctx) {
                self.0.visit_block(block, ctx);
            }

            #[inline]
            fn visit_stmt(&mut self, stmt: &'ast syn::Stmt, ctx: Self::Ctx, is_tail: bool) {
                self.0.visit_stmt(stmt, ctx, is_tail);
            }

            #[inline]
            fn visit_expr(&mut self, expr: &'ast syn::Expr, ctx: Self::Ctx) {
                self.0.visit_expr(expr, ctx);
            }

            #[inline]
            fn visit_item(&mut self, item: &'ast syn::Item, ctx: Self::Ctx) {
                self.0.visit_item(item, ctx);
            }

            #[inline]
            fn visit_macro(&mut self, mac: &'ast syn::Macro, ctx: Self::Ctx) {
                self.0.visit_macro(mac, ctx);
            }
        }
    };
}

pub(super) use impl_kernel_adapter;
