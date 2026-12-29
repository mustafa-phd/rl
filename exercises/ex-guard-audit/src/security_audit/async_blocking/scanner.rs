//! وحدة فرعية مستخرجة من `async_blocking.rs` للحفاظ على حدّ 600 سطر.

use super::entry::{audit_items_blocking_in_async, emit_blocking_findings};
use super::*;

fn expr_is_spawn_blocking_callee(expr: &Expr, scope: &AsyncBlockingScope) -> bool {
    match expr {
        Expr::Path(ep) => {
            if ep.qself.is_some() {
                return false;
            }
            match ep.path.segments.len() {
                3 => ex_ast_core::shared::with_raw_ident(&ep.path.segments[0].ident, |root| {
                    ex_ast_core::shared::ident_eq_raw(&ep.path.segments[1].ident, "task")
                        && ex_ast_core::shared::ident_eq_raw(
                            &ep.path.segments[2].ident,
                            "spawn_blocking",
                        )
                        && ((root == "tokio" && scope.lookup_tokio_root("tokio") != Some(false))
                            || scope.lookup_tokio_root(root) == Some(true))
                }),
                2 => ex_ast_core::shared::with_raw_ident(&ep.path.segments[0].ident, |first| {
                    ex_ast_core::shared::ident_eq_raw(&ep.path.segments[1].ident, "spawn_blocking")
                        && (scope.lookup_tokio_task(first) == Some(true)
                            || (first == "tokio"
                                && scope.lookup_tokio_root("tokio") != Some(false))
                            || scope.lookup_tokio_root(first) == Some(true))
                }),
                1 => ex_ast_core::shared::with_raw_ident(&ep.path.segments[0].ident, |leaf| {
                    match scope.lookup_spawn_blocking(leaf) {
                        Some(true) => true,
                        Some(false) => false,
                        None => leaf == "spawn_blocking" && scope.has_glob(GLOB_TOKIO_TASK),
                    }
                }),
                _ => false,
            }
        }
        Expr::Paren(p) => expr_is_spawn_blocking_callee(&p.expr, scope),
        Expr::Group(g) => expr_is_spawn_blocking_callee(&g.expr, scope),
        _ => false,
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

use ex_ast_core::shared::unwrap_expr_parens_groups as unwrap_transparent_arg;

fn scan_spawn_blocking_arg(
    arg: &Expr,
    in_async: bool,
    fn_name: &str,
    scope: &mut AsyncBlockingScope,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match unwrap_transparent_arg(arg) {
        Expr::Closure(_) => {}
        Expr::Block(eb) => {
            let mut run_block = |active: &mut AsyncBlockingScope| {
                let stmts = &eb.block.stmts;
                let (eager_stmts, tail_is_closure) = match stmts.last() {
                    Some(Stmt::Expr(tail, None))
                        if matches!(unwrap_transparent_arg(tail), Expr::Closure(_)) =>
                    {
                        (&stmts[..stmts.len() - 1], true)
                    }
                    _ => (stmts.as_slice(), false),
                };
                if tail_is_closure {
                    for stmt in eager_stmts {
                        match stmt {
                            Stmt::Local(loc) => {
                                if let Some(init) = &loc.init {
                                    scan_expr_blocking(
                                        &init.expr,
                                        in_async,
                                        fn_name,
                                        active,
                                        skip_cfg_test,
                                        sig,
                                        findings,
                                    );
                                    if let Some((_, diverge)) = &init.diverge {
                                        scan_expr_blocking(
                                            diverge,
                                            in_async,
                                            fn_name,
                                            active,
                                            skip_cfg_test,
                                            sig,
                                            findings,
                                        );
                                    }
                                }
                            }
                            Stmt::Expr(e, _) => {
                                scan_expr_blocking(
                                    e,
                                    in_async,
                                    fn_name,
                                    active,
                                    skip_cfg_test,
                                    sig,
                                    findings,
                                );
                            }
                            Stmt::Item(it) => {
                                audit_items_blocking_in_async(
                                    std::slice::from_ref(it),
                                    skip_cfg_test,
                                    active,
                                    true,
                                    findings,
                                );
                            }
                            Stmt::Macro(_) => {}
                        }
                    }
                } else {
                    scan_block_stmts_blocking(
                        &eb.block,
                        in_async,
                        fn_name,
                        active,
                        skip_cfg_test,
                        sig,
                        findings,
                    );
                }
            };
            if block_has_local_use(&eb.block) {
                scope.in_scope(|local| {
                    populate_scope_for_block(&eb.block, local);
                    run_block(local);
                });
            } else {
                run_block(scope);
            }
        }
        other => scan_expr_blocking(
            other,
            in_async,
            fn_name,
            scope,
            skip_cfg_test,
            sig,
            findings,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_blocking_event(
    ev: AstEvent<'_>,
    root_block: Option<*const Block>,
    in_async: bool,
    fn_name: &str,
    scope: &mut AsyncBlockingScope,
    skip_cfg_test: bool,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) -> WalkAction {
    match ev {
        AstEvent::Block(b)
            if root_block.is_none_or(|rb| !std::ptr::eq(b, rb)) && block_has_local_use(b) =>
        {
            scan_block_blocking(b, in_async, fn_name, scope, skip_cfg_test, sig, findings);
            WalkAction::SkipChildren
        }
        AstEvent::Stmt(Stmt::Item(it)) => {
            audit_items_blocking_in_async(
                std::slice::from_ref(it),
                skip_cfg_test,
                scope,
                true,
                findings,
            );
            WalkAction::SkipChildren
        }
        AstEvent::ExprAsync(a) => {
            if in_async {
                scan_block_blocking(&a.block, true, fn_name, scope, skip_cfg_test, sig, findings);
            } else {
                let mut inner_sig = BlockingSignals::default();
                scan_block_blocking(
                    &a.block,
                    true,
                    fn_name,
                    scope,
                    skip_cfg_test,
                    &mut inner_sig,
                    findings,
                );
                emit_blocking_findings(
                    fn_name,
                    a.async_token.span.start().line,
                    &inner_sig,
                    findings,
                );
            }
            WalkAction::SkipChildren
        }
        AstEvent::ExprClosure(cl) if cl.asyncness.is_some() => {
            if in_async {
                scan_expr_blocking(&cl.body, true, fn_name, scope, skip_cfg_test, sig, findings);
            } else {
                let mut inner_sig = BlockingSignals::default();
                scan_expr_blocking(
                    &cl.body,
                    true,
                    fn_name,
                    scope,
                    skip_cfg_test,
                    &mut inner_sig,
                    findings,
                );
                emit_blocking_findings(
                    fn_name,
                    cl.asyncness
                        .as_ref()
                        .map_or_else(|| cl.or1_token.span.start().line, |a| a.span.start().line),
                    &inner_sig,
                    findings,
                );
            }
            WalkAction::SkipChildren
        }
        AstEvent::ExprCall(c) => {
            if in_async {
                if expr_is_spawn_blocking_callee(&c.func, scope) {
                    for arg in &c.args {
                        scan_spawn_blocking_arg(
                            arg,
                            in_async,
                            fn_name,
                            scope,
                            skip_cfg_test,
                            sig,
                            findings,
                        );
                    }
                    return WalkAction::SkipChildren;
                }
                if let Expr::Path(ep) = c.func.as_ref() {
                    if let Some(qself) = &ep.qself
                        && let syn::Type::Path(tp) = qself.ty.as_ref()
                    {
                        check_blocking_path(&tp.path, true, scope, sig);
                    }
                    check_blocking_path(&ep.path, true, scope, sig);
                }
            }
            WalkAction::Continue
        }
        AstEvent::ExprMethodCall(mc) => {
            if in_async && mc.method == "spawn_blocking" {
                scan_expr_blocking(
                    &mc.receiver,
                    in_async,
                    fn_name,
                    scope,
                    skip_cfg_test,
                    sig,
                    findings,
                );
                for arg in &mc.args {
                    scan_spawn_blocking_arg(
                        arg,
                        in_async,
                        fn_name,
                        scope,
                        skip_cfg_test,
                        sig,
                        findings,
                    );
                }
                return WalkAction::SkipChildren;
            }
            WalkAction::Continue
        }
        AstEvent::Stmt(Stmt::Local(loc)) if in_async => {
            if let syn::Pat::Type(pt) = &loc.pat
                && let syn::Type::Path(tp) = pt.ty.as_ref()
            {
                check_blocking_path(&tp.path, true, scope, sig);
            }
            WalkAction::Continue
        }
        AstEvent::ExprPath(ep) if in_async => {
            if let Some(qself) = &ep.qself
                && let syn::Type::Path(tp) = qself.ty.as_ref()
            {
                check_blocking_path(&tp.path, true, scope, sig);
            }
            check_blocking_path(&ep.path, false, scope, sig);
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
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
    let _ = walk_block_prunable(block, true, |ev, _| {
        handle_blocking_event(
            ev,
            Some(block),
            in_async,
            fn_name,
            active,
            skip_cfg_test,
            sig,
            findings,
        )
    });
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
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        handle_blocking_event(
            ev,
            None,
            in_async,
            fn_name,
            scope,
            skip_cfg_test,
            sig,
            findings,
        )
    });
}
