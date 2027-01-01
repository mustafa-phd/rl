//! مشّاء AST قابل للتخصيص مع توسيع الماكروات (`MacroTokenItem::{Expr, Block, Stmt}`)
//! وحدّ عمق قابل للتهيئة (`MacroExpandConfig`) وخطافات دخول/خروج النطاق المعجمي.

use std::ops::ControlFlow;

use syn::{Block, Expr, Macro, Stmt};

use super::super::{MacroIndex, MacroTokenItem};

/// إعدادات توسيع الماكروات في [`MacroExpandingWalker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroExpandConfig {
    /// الحد الأقصى لعمق التوسيع العودي لاستدعاءات الماكرو.
    pub max_macro_depth: usize,
}

impl MacroExpandConfig {
    /// الحد الافتراضي لعمق توسيع الماكروات (`4`).
    pub const DEFAULT_MAX_DEPTH: usize = 4;

    /// ينشئ إعدادات توسيع ماكرو بحد عمق محدّد.
    #[must_use]
    pub const fn new(max_macro_depth: usize) -> Self {
        Self { max_macro_depth }
    }
}

impl Default for MacroExpandConfig {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_DEPTH)
    }
}

/// سمة مشّاء AST موحّدة تدعم:
/// - توسيع الماكروات عبر [`MacroIndex`] لـ `MacroTokenItem::{Expr, Block, Stmt}` بحد عمق [`MacroExpandConfig`].
/// - خطافات دخول/خروج النطاق المعجمي (`on_scope_enter` / `on_scope_exit` أو `with_lexical_scope`).
/// - التوقّف المبكر (`should_stop`) وتفكيك جميع عقد `syn::Expr` افتراضيًا.
pub trait MacroExpandingWalker<'idx> {
    /// نوع السياق الخفيف الممرّر عبر شجرة الاستدعاءات.
    type Ctx: Copy;

    /// يعيد `true` عند الحاجة لإيقاف الاجتياز مبكرًا.
    fn should_stop(&self) -> bool {
        false
    }

    /// فهرس تعريفات `macro_rules!` المستخدم لتوسيع الماكروات (أو `None` لتعطيل التوسيع).
    fn macro_index(&self) -> Option<&'idx MacroIndex> {
        None
    }

    /// إعدادات حدّ عمق توسيع الماكروات.
    fn macro_expand_config(&self) -> MacroExpandConfig {
        MacroExpandConfig::default()
    }

    /// مرجع قابل للتعديل لعداد عمق التوسيع الحالي للماكروات.
    fn macro_depth_mut(&mut self) -> &mut usize;

    /// خطاف يُستدعى عند دخول نطاق معجمي جديد (مثل كتلة `{ ... }`).
    fn on_scope_enter(&mut self) {}

    /// خطاف يُستدعى عند مغادرة النطاق المعجمي الحالي.
    fn on_scope_exit(&mut self) {}

    /// ينفّذ `f` داخل نطاق معجمي جديد؛ يمكن تجاوزه لاستخدام حارس RAII مثل `with_owner_scope`.
    fn with_lexical_scope(&mut self, f: impl FnOnce(&mut Self))
    where
        Self: Sized,
    {
        self.on_scope_enter();
        f(self);
        self.on_scope_exit();
    }

    /// يُستدعى عند الدخول إلى كتلة [`Block`].
    fn visit_block(&mut self, block: &Block, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        self.with_lexical_scope(|this| this.walk_block_default(block, ctx));
    }

    /// يُستدعى عند كل جملة [`Stmt`] داخل الكتلة مع إشارة `is_tail` للتعبير الذيل دون فاصلة منقوطة.
    fn visit_stmt(&mut self, stmt: &Stmt, ctx: Self::Ctx, is_tail: bool)
    where
        Self: Sized,
    {
        self.walk_stmt_default(stmt, ctx, is_tail);
    }

    /// يُستدعى عند كل تعبير [`Expr`].
    fn visit_expr(&mut self, expr: &Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        self.walk_expr_default(expr, ctx);
    }

    /// يُستدعى عند كل استدعاء ماكرو (`Expr::Macro` أو `Stmt::Macro`).
    fn visit_macro(&mut self, mac: &Macro, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        let _ = self.walk_macro_default(mac, ctx);
    }

    /// التنفيذ الافتراضي لاجتياز جمل الكتلة بالترتيب مع تمرير `is_tail` والتحقق من `should_stop`.
    fn walk_block_default(&mut self, block: &Block, ctx: Self::Ctx)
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

    /// التنفيذ الافتراضي لاجتياز جملة [`Stmt`].
    fn walk_stmt_default(&mut self, stmt: &Stmt, ctx: Self::Ctx, _is_tail: bool)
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
            Stmt::Item(_) => {}
        }
    }

    /// التنفيذ الافتراضي لتوسيع استدعاء ماكرو عبر [`MacroIndex`] وتوزيع `MacroTokenItem::{Expr, Block, Stmt}`
    /// مع احترام حدّ [`MacroExpandConfig::max_macro_depth`]. يعيد `true` إذا أُنتج عنصر موسَّع واحد على الأقل.
    fn walk_macro_default(&mut self, mac: &Macro, ctx: Self::Ctx) -> bool
    where
        Self: Sized,
    {
        let Some(macro_index) = self.macro_index() else {
            return false;
        };
        expand_macro_into_walker(self, macro_index, mac, ctx)
    }

    /// التنفيذ الافتراضي لاجتياز جميع الأبناء المباشرين لتعبير [`Expr`].
    fn walk_expr_default(&mut self, expr: &Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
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
    fn walk_block(&mut self, block: &Block, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if !self.should_stop() {
            self.visit_block(block, ctx);
        }
    }

    /// نقطة دخول مريحة لاجتياز تعبير [`Expr`].
    fn walk_expr(&mut self, expr: &Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        if !self.should_stop() {
            self.visit_expr(expr, ctx);
        }
    }
}

/// يوسّع استدعاء ماكرو عبر `macro_index` ضمن حدّ `config.max_macro_depth` ويوزّع
/// `MacroTokenItem::{Expr, Block, Stmt}` مباشرةً على `walker` مع تحديث `macro_depth`.
/// يعيد `true` إذا أُنتج عنصر موسَّع واحد على الأقل.
pub fn expand_macro_into_walker<'idx, W: MacroExpandingWalker<'idx>>(
    walker: &mut W,
    macro_index: &MacroIndex,
    mac: &Macro,
    ctx: W::Ctx,
) -> bool {
    if walker.should_stop() {
        return false;
    }
    let max_depth = walker.macro_expand_config().max_macro_depth;
    if *walker.macro_depth_mut() >= max_depth {
        return false;
    }
    *walker.macro_depth_mut() += 1;
    let mut expanded_any = false;
    let _ = macro_index.walk_expanded_expr_or_stmt_macro(mac, &mut |tok| {
        expanded_any = true;
        match tok {
            MacroTokenItem::Expr(expr) => walker.visit_expr(expr, ctx),
            MacroTokenItem::Block(block) => walker.visit_block(&block, ctx),
            MacroTokenItem::Stmt(stmt) => walker.visit_stmt(&stmt, ctx, false),
            _ => {}
        }
        if walker.should_stop() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    *walker.macro_depth_mut() -= 1;
    expanded_any
}
