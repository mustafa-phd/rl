//! سمة اجتياز موحّدة بوعي النطاقات المعجمية (`ScopedAstWalker`) لكتل وتعابير `syn` 2.

use syn::{Block, Expr, Stmt};

/// سمة مشتركة لاجتياز الكتل والجمل والتعابير في `syn` 2 مع دعم النطاقات المعجمية والتقليم المبكر.
///
/// يوفّر كل مشّاءٍ فرعي سياقًا خفيفًا `Ctx: Copy` (مثل `bool` أو `()`) ويخصّص فقط
/// `visit_block` / `visit_stmt` / `visit_expr` عند الحاجة، بينما يتولّى التنفيذ الافتراضي
/// (`walk_block_default` / `walk_stmt_default` / `walk_expr_default`) تفكيك جميع عقد `syn::Expr`.
pub trait ScopedAstWalker<'ast> {
    /// نوع السياق الخفيف الممرّر عبر شجرة الاستدعاءات.
    type Ctx: Copy;

    /// يعيد `true` عند الحاجة لإيقاف الاجتياز مبكرًا (مثل اكتشاف مطابقة كافية).
    fn should_stop(&self) -> bool {
        false
    }

    /// يُستدعى عند الدخول إلى كتلة [`Block`].
    fn visit_block(&mut self, block: &'ast Block, ctx: Self::Ctx) {
        self.walk_block_default(block, ctx);
    }

    /// يُستدعى عند كل جملة [`Stmt`] داخل الكتلة مع إشارة `is_tail` للتعبير الذيل دون فاصلة منقوطة.
    fn visit_stmt(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, is_tail: bool) {
        self.walk_stmt_default(stmt, ctx, is_tail);
    }

    /// يُستدعى عند كل تعبير [`Expr`].
    fn visit_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
        self.walk_expr_default(expr, ctx);
    }

    /// يُستدعى عند كل استدعاء ماكرو (`Stmt::Macro` أو `Expr::Macro`).
    fn visit_macro(&mut self, _mac: &'ast syn::Macro, _ctx: Self::Ctx) {}

    /// التنفيذ الافتراضي لاجتياز جمل الكتلة بالترتيب مع تمرير `is_tail` والتحقق من `should_stop`.
    fn walk_block_default(&mut self, block: &'ast Block, ctx: Self::Ctx) {
        let last_idx = block.stmts.len().saturating_sub(1);
        for (idx, stmt) in block.stmts.iter().enumerate() {
            if self.should_stop() {
                break;
            }
            let is_tail = idx == last_idx && matches!(stmt, Stmt::Expr(_, None));
            self.visit_stmt(stmt, ctx, is_tail);
        }
    }

    /// التنفيذ الافتراضي لاجتياز جملة [`Stmt`].
    fn walk_stmt_default(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, _is_tail: bool) {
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
            Stmt::Item(_) => {}
        }
    }

    /// التنفيذ الافتراضي لاجتياز جميع الأبناء المباشرين لتعبير [`Expr`].
    fn walk_expr_default(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
        if self.should_stop() {
            return;
        }
        match expr {
            Expr::Block(eb) => self.visit_block(&eb.block, ctx),
            Expr::Unsafe(eu) => self.visit_block(&eu.block, ctx),
            Expr::Async(ea) => self.visit_block(&ea.block, ctx),
            Expr::Const(ec) => self.visit_block(&ec.block, ctx),
            Expr::TryBlock(et) => self.visit_block(&et.block, ctx),
            Expr::Loop(el) => self.visit_block(&el.body, ctx),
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
                for pair in ec.args.pairs() {
                    if self.should_stop() {
                        break;
                    }
                    self.visit_expr(pair.into_value(), ctx);
                }
            }
            Expr::MethodCall(mc) => {
                self.visit_expr(&mc.receiver, ctx);
                for pair in mc.args.pairs() {
                    if self.should_stop() {
                        break;
                    }
                    self.visit_expr(pair.into_value(), ctx);
                }
            }
            Expr::Binary(eb) => {
                self.visit_expr(&eb.left, ctx);
                if !self.should_stop() {
                    self.visit_expr(&eb.right, ctx);
                }
            }
            Expr::Assign(ea) => {
                self.visit_expr(&ea.left, ctx);
                if !self.should_stop() {
                    self.visit_expr(&ea.right, ctx);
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
            Expr::Index(ei) => {
                self.visit_expr(&ei.expr, ctx);
                if !self.should_stop() {
                    self.visit_expr(&ei.index, ctx);
                }
            }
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
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                for pair in elems.pairs() {
                    if self.should_stop() {
                        break;
                    }
                    self.visit_expr(pair.into_value(), ctx);
                }
            }
            Expr::Repeat(er) => {
                self.visit_expr(&er.expr, ctx);
                if !self.should_stop() {
                    self.visit_expr(&er.len, ctx);
                }
            }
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
            _ => {}
        }
    }

    /// نقطة دخول مريحة لاجتياز كتلة [`Block`].
    fn walk_block(&mut self, block: &'ast Block, ctx: Self::Ctx) {
        if !self.should_stop() {
            self.visit_block(block, ctx);
        }
    }

    /// نقطة دخول مريحة لاجتياز تعبير [`Expr`].
    fn walk_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
        if !self.should_stop() {
            self.visit_expr(expr, ctx);
        }
    }
}
