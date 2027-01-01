//! سمة اجتياز موحّدة بوعي النطاقات المعجمية (`ScopedAstWalker`) لكتل وتعابير `syn` 2.
//!
//! تفوّض جميع عمليات التفكيك الافتراضية إلى النواة القانونية [`AstTraversalKernel`].

use syn::{Block, Expr, Macro, Stmt};

use super::AstTraversalKernel;
use super::kernel::impl_kernel_adapter;

struct ScopedKernelAdapter<'w, W: ?Sized>(&'w mut W);

impl_kernel_adapter! {
    ('ast; W) for ScopedKernelAdapter<'_, W>
    where W: ScopedAstWalker<'ast> + ?Sized
}

/// سمة مشتركة لاجتياز الكتل والجمل والتعابير في `syn` 2 مع دعم النطاقات المعجمية والتقليم المبكر.
///
/// يوفّر كل مشّاءٍ فرعي سياقًا خفيفًا `Ctx: Copy` (مثل `bool` أو `()`) ويخصّص فقط
/// `visit_block` / `visit_stmt` / `visit_expr` عند الحاجة، بينما يتولّى [`AstTraversalKernel`]
/// تفكيك جميع عقد `syn::Expr` افتراضيًا.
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
    fn visit_macro(&mut self, _mac: &'ast Macro, _ctx: Self::Ctx) {}

    /// التنفيذ الافتراضي لاجتياز جمل الكتلة عبر [`AstTraversalKernel::walk_block_default`].
    #[inline]
    fn walk_block_default(&mut self, block: &'ast Block, ctx: Self::Ctx) {
        ScopedKernelAdapter(self).walk_block_default(block, ctx);
    }

    /// التنفيذ الافتراضي لاجتياز جملة [`Stmt`] عبر [`AstTraversalKernel::walk_stmt_default`].
    #[inline]
    fn walk_stmt_default(&mut self, stmt: &'ast Stmt, ctx: Self::Ctx, is_tail: bool) {
        ScopedKernelAdapter(self).walk_stmt_default(stmt, ctx, is_tail);
    }

    /// التنفيذ الافتراضي لاجتياز أبناء [`Expr`] عبر [`AstTraversalKernel::walk_expr_default`].
    #[inline]
    fn walk_expr_default(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
        ScopedKernelAdapter(self).walk_expr_default(expr, ctx);
    }

    /// نقطة دخول مريحة لاجتياز كتلة [`Block`].
    #[inline]
    fn walk_block(&mut self, block: &'ast Block, ctx: Self::Ctx) {
        if !self.should_stop() {
            self.visit_block(block, ctx);
        }
    }

    /// نقطة دخول مريحة لاجتياز تعبير [`Expr`].
    #[inline]
    fn walk_expr(&mut self, expr: &'ast Expr, ctx: Self::Ctx) {
        if !self.should_stop() {
            self.visit_expr(expr, ctx);
        }
    }
}
