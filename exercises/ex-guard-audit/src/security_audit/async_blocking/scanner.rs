//! وحدة فرعية مستخرجة من `async_blocking.rs` للحفاظ على حدّ 600 سطر.

use super::entry::{audit_items_blocking_in_async, emit_blocking_findings};
use super::*;
use ex_ast_core::ast::{MacroExpandConfig, MacroExpandingWalker};
use ex_ast_core::shared::unwrap_expr_parens_groups as unwrap_transparent_arg;

fn expr_is_spawn_blocking_callee(expr: &Expr, scope: &AsyncBlockingScope) -> bool {
    match expr {
        Expr::Path(ep) => {
            if ep.qself.is_some() {
                return false;
            }
            let mut segs = ep.path.segments.iter();
            match (segs.next(), segs.next(), segs.next(), segs.next()) {
                (Some(s0), Some(s1), Some(s2), None) => {
                    ex_ast_core::shared::with_raw_ident(&s0.ident, |root| {
                        ex_ast_core::shared::ident_eq_raw(&s1.ident, "task")
                            && ex_ast_core::shared::ident_eq_raw(&s2.ident, "spawn_blocking")
                            && ((root == "tokio"
                                && scope.lookup_tokio_root("tokio") != Some(false))
                                || scope.lookup_tokio_root(root) == Some(true))
                    })
                }
                (Some(s0), Some(s1), None, None) => {
                    ex_ast_core::shared::with_raw_ident(&s0.ident, |first| {
                        ex_ast_core::shared::ident_eq_raw(&s1.ident, "spawn_blocking")
                            && (scope.lookup_tokio_task(first) == Some(true)
                                || (first == "tokio"
                                    && scope.lookup_tokio_root("tokio") != Some(false))
                                || scope.lookup_tokio_root(first) == Some(true))
                    })
                }
                (Some(s0), None, None, None) => {
                    ex_ast_core::shared::with_raw_ident(&s0.ident, |leaf| {
                        match scope.lookup_spawn_blocking(leaf) {
                            Some(true) => true,
                            Some(false) => false,
                            None => leaf == "spawn_blocking" && scope.has_glob(GLOB_TOKIO_TASK),
                        }
                    })
                }
                _ => false,
            }
        }
        Expr::Paren(p) => expr_is_spawn_blocking_callee(&p.expr, scope),
        Expr::Group(g) => expr_is_spawn_blocking_callee(&g.expr, scope),
        _ => false,
    }
}

struct BlockingScanCtx<'a> {
    in_async: bool,
    fn_name: &'a str,
    scope: &'a mut AsyncBlockingScope,
    skip_cfg_test: bool,
    sig: &'a mut BlockingSignals,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl BlockingScanCtx<'_> {
    fn check_expr_path(&mut self, ep: &syn::ExprPath, is_call: bool) {
        if let Some(qself) = &ep.qself
            && let syn::Type::Path(tp) = qself.ty.as_ref()
        {
            check_blocking_path(&tp.path, true, self.scope, self.sig);
        }
        check_blocking_path(&ep.path, is_call, self.scope, self.sig);
    }

    fn handle_async_block(&mut self, a: &syn::ExprAsync) {
        if self.in_async {
            scan_block_blocking(
                &a.block,
                true,
                self.fn_name,
                self.scope,
                self.skip_cfg_test,
                self.sig,
                self.findings,
            );
        } else {
            let mut inner_sig = BlockingSignals::default();
            scan_block_blocking(
                &a.block,
                true,
                self.fn_name,
                self.scope,
                self.skip_cfg_test,
                &mut inner_sig,
                self.findings,
            );
            emit_blocking_findings(
                self.fn_name,
                a.async_token.span.start().line,
                &inner_sig,
                self.findings,
            );
        }
    }

    fn handle_async_closure(&mut self, cl: &syn::ExprClosure) {
        if self.in_async {
            scan_expr_blocking(
                &cl.body,
                true,
                self.fn_name,
                self.scope,
                self.skip_cfg_test,
                self.sig,
                self.findings,
            );
        } else {
            let mut inner_sig = BlockingSignals::default();
            scan_expr_blocking(
                &cl.body,
                true,
                self.fn_name,
                self.scope,
                self.skip_cfg_test,
                &mut inner_sig,
                self.findings,
            );
            let line = cl
                .asyncness
                .as_ref()
                .map_or_else(|| cl.or1_token.span.start().line, |a| a.span.start().line);
            emit_blocking_findings(self.fn_name, line, &inner_sig, self.findings);
        }
    }

    fn handle_call(&mut self, c: &syn::ExprCall) -> WalkAction {
        if !self.in_async {
            return WalkAction::Continue;
        }
        if expr_is_spawn_blocking_callee(&c.func, self.scope) {
            for arg in &c.args {
                self.scan_spawn_blocking_arg(arg);
            }
            return WalkAction::SkipChildren;
        }
        if let Expr::Path(ep) = c.func.as_ref() {
            self.check_expr_path(ep, true);
        }
        WalkAction::Continue
    }

    fn handle_method_call(&mut self, mc: &syn::ExprMethodCall) -> WalkAction {
        if self.in_async && ident_eq_raw(&mc.method, "spawn_blocking") {
            scan_expr_blocking(
                &mc.receiver,
                self.in_async,
                self.fn_name,
                self.scope,
                self.skip_cfg_test,
                self.sig,
                self.findings,
            );
            for arg in &mc.args {
                self.scan_spawn_blocking_arg(arg);
            }
            return WalkAction::SkipChildren;
        }
        WalkAction::Continue
    }

    fn scan_spawn_blocking_eager_stmts(&mut self, eager_stmts: &[Stmt]) {
        struct EagerBlockingWalker<'a, 'b> {
            ctx: &'a mut BlockingScanCtx<'b>,
            macro_depth: usize,
        }

        impl MacroExpandingWalker<'_> for EagerBlockingWalker<'_, '_> {
            type Ctx = ();

            fn macro_expand_config(&self) -> MacroExpandConfig {
                MacroExpandConfig::default()
            }

            fn macro_depth_mut(&mut self) -> &mut usize {
                &mut self.macro_depth
            }

            fn visit_block(&mut self, block: &Block, (): ()) {
                scan_block_blocking(
                    block,
                    self.ctx.in_async,
                    self.ctx.fn_name,
                    self.ctx.scope,
                    self.ctx.skip_cfg_test,
                    self.ctx.sig,
                    self.ctx.findings,
                );
            }

            fn visit_expr(&mut self, expr: &Expr, (): ()) {
                scan_expr_blocking(
                    expr,
                    self.ctx.in_async,
                    self.ctx.fn_name,
                    self.ctx.scope,
                    self.ctx.skip_cfg_test,
                    self.ctx.sig,
                    self.ctx.findings,
                );
            }

            fn visit_item(&mut self, item: &Item, (): ()) {
                audit_items_blocking_in_async(
                    std::slice::from_ref(item),
                    self.ctx.skip_cfg_test,
                    self.ctx.scope,
                    true,
                    self.ctx.findings,
                );
            }

            fn visit_macro(&mut self, mac: &syn::Macro, (): ()) {
                let _ = self.walk_macro_tokens_default(mac, ());
            }
        }

        let mut walker = EagerBlockingWalker {
            ctx: self,
            macro_depth: 0,
        };
        for stmt in eager_stmts {
            walker.visit_stmt(stmt, (), false);
        }
    }

    fn scan_spawn_blocking_arg(&mut self, arg: &Expr) {
        match unwrap_transparent_arg(arg) {
            Expr::Closure(_) => {}
            Expr::Block(eb) => {
                let mut run_block = |active: &mut AsyncBlockingScope| {
                    let stmts = &eb.block.stmts;
                    if let Some((Stmt::Expr(tail, None), init_stmts)) = stmts.split_last()
                        && matches!(unwrap_transparent_arg(tail), Expr::Closure(_))
                    {
                        let mut nested = BlockingScanCtx {
                            in_async: self.in_async,
                            fn_name: self.fn_name,
                            scope: active,
                            skip_cfg_test: self.skip_cfg_test,
                            sig: self.sig,
                            findings: self.findings,
                        };
                        nested.scan_spawn_blocking_eager_stmts(init_stmts);
                    } else {
                        scan_block_stmts_blocking(
                            &eb.block,
                            self.in_async,
                            self.fn_name,
                            active,
                            self.skip_cfg_test,
                            self.sig,
                            self.findings,
                        );
                    }
                };
                if block_has_local_use(&eb.block) {
                    self.scope.in_scope(|local| {
                        populate_scope_for_block(&eb.block, local);
                        run_block(local);
                    });
                } else {
                    run_block(self.scope);
                }
            }
            other => scan_expr_blocking(
                other,
                self.in_async,
                self.fn_name,
                self.scope,
                self.skip_cfg_test,
                self.sig,
                self.findings,
            ),
        }
    }

    fn handle_event(&mut self, ev: AstEvent<'_>, root_block: Option<*const Block>) -> WalkAction {
        match ev {
            AstEvent::Block(b)
                if root_block.is_none_or(|rb| !std::ptr::eq(b, rb)) && block_has_local_use(b) =>
            {
                scan_block_blocking(
                    b,
                    self.in_async,
                    self.fn_name,
                    self.scope,
                    self.skip_cfg_test,
                    self.sig,
                    self.findings,
                );
                WalkAction::SkipChildren
            }
            AstEvent::Stmt(Stmt::Item(it)) => {
                audit_items_blocking_in_async(
                    std::slice::from_ref(it),
                    self.skip_cfg_test,
                    self.scope,
                    true,
                    self.findings,
                );
                WalkAction::SkipChildren
            }
            AstEvent::ExprAsync(a) => {
                self.handle_async_block(a);
                WalkAction::SkipChildren
            }
            AstEvent::ExprClosure(cl) if cl.asyncness.is_some() => {
                self.handle_async_closure(cl);
                WalkAction::SkipChildren
            }
            AstEvent::ExprCall(c) => self.handle_call(c),
            AstEvent::ExprMethodCall(mc) => self.handle_method_call(mc),
            AstEvent::Stmt(Stmt::Local(loc)) if self.in_async => {
                if let syn::Pat::Type(pt) = &loc.pat
                    && let syn::Type::Path(tp) = pt.ty.as_ref()
                {
                    check_blocking_path(&tp.path, true, self.scope, self.sig);
                }
                WalkAction::Continue
            }
            AstEvent::ExprPath(ep) if self.in_async => {
                self.check_expr_path(ep, false);
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    }
}

pub(super) fn scan_block_blocking(
    block: &Block,
    in_async: bool,
    fn_name: &str,
    scope: &mut AsyncBlockingScope,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if block_has_local_use(block) {
        scope.in_scope(|local| {
            populate_scope_for_block(block, local);
            scan_block_stmts_blocking(
                block,
                in_async,
                fn_name,
                local,
                skip_cfg_test,
                sig,
                findings,
            );
        });
    } else {
        scan_block_stmts_blocking(
            block,
            in_async,
            fn_name,
            scope,
            skip_cfg_test,
            sig,
            findings,
        );
    }
}

pub(super) fn scan_block_stmts_blocking(
    block: &Block,
    in_async: bool,
    fn_name: &str,
    active: &mut AsyncBlockingScope,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut ctx = BlockingScanCtx {
        in_async,
        fn_name,
        scope: active,
        skip_cfg_test,
        sig,
        findings,
    };
    let _ = walk_block_prunable(block, true, |ev, _| ctx.handle_event(ev, Some(block)));
}

pub(super) fn scan_expr_blocking(
    expr: &Expr,
    in_async: bool,
    fn_name: &str,
    scope: &mut AsyncBlockingScope,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut ctx = BlockingScanCtx {
        in_async,
        fn_name,
        scope,
        skip_cfg_test,
        sig,
        findings,
    };
    let _ = walk_expr_prunable(expr, true, |ev, _| ctx.handle_event(ev, None));
}
