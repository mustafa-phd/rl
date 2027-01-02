//! مشّاء AST قابل للتخصيص مع توسيع الماكروات (`MacroTokenItem::{Expr, Block, Stmt}`)
//! وحدّ عمق قابل للتهيئة (`MacroExpandConfig`) وخطافات دخول/خروج النطاق المعجمي.

use std::marker::PhantomData;
use std::ops::ControlFlow;

use syn::{Block, Expr, Item, Macro, Stmt};

use super::super::macros::{
    MAX_MACRO_RECURSION_DEPTH, MacroWalkOptions, is_non_executing_builtin_macro, walk_macro_tokens,
};
use super::super::{MacroIndex, MacroTokenItem};
use super::AstTraversalKernel;
use super::kernel::impl_kernel_adapter;

struct MacroKernelAdapter<'w, 'idx, W: MacroExpandingWalker<'idx>>(
    &'w mut W,
    PhantomData<&'idx ()>,
);

impl_kernel_adapter! {
    with_items;
    ('ast, 'idx; W) for MacroKernelAdapter<'_, 'idx, W>
    where W: MacroExpandingWalker<'idx>
}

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

    /// يُستدعى عند كل عنصر متداخل (`Stmt::Item` أو عناصر موسَّعة من ماكرو).
    fn visit_item(&mut self, item: &Item, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        self.walk_item_default(item, ctx);
    }

    /// يُستدعى عند كل استدعاء ماكرو (`Expr::Macro` أو `Stmt::Macro`).
    fn visit_macro(&mut self, mac: &Macro, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        let _ = self.walk_macro_default(mac, ctx);
    }

    /// التنفيذ الافتراضي لاجتياز جمل الكتلة عبر [`AstTraversalKernel::walk_block_default`].
    #[inline]
    fn walk_block_default(&mut self, block: &Block, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        MacroKernelAdapter(self, PhantomData).walk_block_default(block, ctx);
    }

    /// التنفيذ الافتراضي لاجتياز جملة [`Stmt`] عبر [`AstTraversalKernel::walk_stmt_default`].
    #[inline]
    fn walk_stmt_default(&mut self, stmt: &Stmt, ctx: Self::Ctx, is_tail: bool)
    where
        Self: Sized,
    {
        MacroKernelAdapter(self, PhantomData).walk_stmt_default(stmt, ctx, is_tail);
    }

    /// التنفيذ الافتراضي لاجتياز عنصر متداخل [`Item`] عبر [`AstTraversalKernel::walk_item_default`].
    #[inline]
    fn walk_item_default(&mut self, item: &Item, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        MacroKernelAdapter(self, PhantomData).walk_item_default(item, ctx);
    }

    /// التنفيذ الافتراضي لتوسيع استدعاء ماكرو عبر [`MacroIndex`] وتوزيع `MacroTokenItem::{Expr, Block, Stmt, File}`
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

    /// يوسّع استدعاء ماكرو عبر [`MacroIndex`] إن توفّر، وإلا يعبر رموز الماكرو مباشرةً عبر
    /// [`walk_macro_tokens`] مع تخطّي `macro_rules!` والماكروات غير المنفِّذة وحدّ العمق.
    fn walk_macro_tokens_default(&mut self, mac: &Macro, ctx: Self::Ctx) -> bool
    where
        Self: Sized,
    {
        if let Some(macro_index) = self.macro_index() {
            return expand_macro_into_walker(self, macro_index, mac, ctx);
        }
        expand_macro_tokens_into_walker(self, mac, ctx)
    }

    /// التنفيذ الافتراضي لاجتياز أبناء [`Expr`] عبر [`AstTraversalKernel::walk_expr_default`].
    #[inline]
    fn walk_expr_default(&mut self, expr: &Expr, ctx: Self::Ctx)
    where
        Self: Sized,
    {
        MacroKernelAdapter(self, PhantomData).walk_expr_default(expr, ctx);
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

fn dispatch_macro_token_item<'idx, W: MacroExpandingWalker<'idx>>(
    walker: &mut W,
    tok: MacroTokenItem<'_>,
    ctx: W::Ctx,
) -> ControlFlow<()> {
    match tok {
        MacroTokenItem::Expr(expr) => walker.visit_expr(expr, ctx),
        MacroTokenItem::Block(block) => walker.visit_block(&block, ctx),
        MacroTokenItem::Stmt(stmt) => walker.visit_stmt(&stmt, ctx, false),
        MacroTokenItem::File(file) => {
            for item in &file.items {
                if walker.should_stop() {
                    break;
                }
                walker.visit_item(item, ctx);
            }
        }
        MacroTokenItem::TokenTrees(_) => {}
    }
    if walker.should_stop() {
        ControlFlow::Break(())
    } else {
        ControlFlow::Continue(())
    }
}

fn expand_macro_tokens_into_walker<'idx, W: MacroExpandingWalker<'idx>>(
    walker: &mut W,
    mac: &Macro,
    ctx: W::Ctx,
) -> bool {
    if walker.should_stop()
        || mac.path.is_ident("macro_rules")
        || is_non_executing_builtin_macro(&mac.path)
    {
        return false;
    }
    let max_depth = walker
        .macro_expand_config()
        .max_macro_depth
        .min(MAX_MACRO_RECURSION_DEPTH);
    if *walker.macro_depth_mut() >= max_depth {
        return false;
    }
    *walker.macro_depth_mut() += 1;
    let mut expanded_any = false;
    let _ = walk_macro_tokens(mac, MacroWalkOptions::FULL, &mut |tok| {
        expanded_any = true;
        dispatch_macro_token_item(walker, tok, ctx)
    });
    *walker.macro_depth_mut() -= 1;
    expanded_any
}

/// يوسّع استدعاء ماكرو عبر `macro_index` ضمن حدّ `config.max_macro_depth` ويوزّع
/// `MacroTokenItem::{Expr, Block, Stmt, File}` مباشرةً على `walker` مع تحديث `macro_depth`.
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
    let max_depth = walker
        .macro_expand_config()
        .max_macro_depth
        .min(MAX_MACRO_RECURSION_DEPTH);
    if *walker.macro_depth_mut() >= max_depth {
        return false;
    }
    *walker.macro_depth_mut() += 1;
    let mut expanded_any = false;
    let _ = macro_index.walk_expanded_expr_or_stmt_macro(mac, &mut |tok| {
        expanded_any = true;
        dispatch_macro_token_item(walker, tok, ctx)
    });
    *walker.macro_depth_mut() -= 1;
    expanded_any
}
