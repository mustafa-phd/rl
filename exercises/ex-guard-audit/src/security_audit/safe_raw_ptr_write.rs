//! تدقيق AST لمنع الدوال الآمنة (`fn` غير `unsafe fn`) التي تقبل مؤشرات خام
//! (`*const T` / `*mut T` / `NonNull<T>` أو أسماءها المستعارة المحلية أو عبر
//! `impl Trait` / `dyn Trait` / `fn(...)` / جمل `where`) وتمرّرها إلى عمليات
//! غير آمنة داخل `unsafe { ... }`.

mod taint_scope;
mod type_params;

use crate::security::pointer::TypeResolutionCtx;
use ex_ast_core::ast::{MacroTokenItem, MacroWalkOptions, ParsedSource, walk_macro_tokens};
use ex_ast_core::shared::{
    LocalTypeResolver, ident_eq_raw, ident_in_raw, last_type_ident, unwrap_expr_parens_groups,
    with_stripped_ident,
};
use syn::{Block, Expr, ImplItem, Item, Stmt, UnOp};
use taint_scope::TaintScope;
use type_params::{sig_raw_ptr_params, struct_raw_ptr_fields_are_private};

fn is_drop_impl(imp: &syn::ItemImpl) -> bool {
    imp.trait_.as_ref().is_some_and(|(bang, path, _)| {
        bang.is_none()
            && path
                .segments
                .last()
                .is_some_and(|seg| ident_eq_raw(&seg.ident, "Drop"))
    })
}

const BENIGN_OUTER_MACROS: &[&str] = &[
    "println",
    "eprintln",
    "print",
    "eprint",
    "format",
    "format_args",
    "write",
    "writeln",
    "dbg",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "todo",
    "unimplemented",
    "unreachable",
    "stringify",
    "concat",
    "env",
    "option_env",
    "file",
    "line",
    "column",
    "module_path",
    "cfg",
    "matches",
    "vec",
    "include_str",
    "include_bytes",
    "compile_error",
    "info",
    "debug",
    "trace",
    "warn",
    "error",
];

fn local_stmt_uses_tainted_in_unsafe(
    loc: &syn::Local,
    in_unsafe: bool,
    scope: &mut TaintScope,
    type_ctx: TypeResolutionCtx<'_>,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    let expr_hit = loc.init.as_ref().is_some_and(|init| {
        expr_uses_tainted_in_unsafe(&init.expr, in_unsafe, scope, type_ctx, parsed, resolver)
            || init.diverge.as_ref().is_some_and(|(_, d)| {
                expr_uses_tainted_in_unsafe(d, in_unsafe, scope, type_ctx, parsed, resolver)
            })
    });
    let init_tainted = loc
        .init
        .as_ref()
        .is_some_and(|init| scope.expr_references_tainted(&init.expr));
    scope.bind_pat(&loc.pat, init_tainted);
    expr_hit
}

fn macro_uses_tainted_in_unsafe(
    mac: &syn::Macro,
    in_unsafe: bool,
    scope: &mut TaintScope,
    type_ctx: TypeResolutionCtx<'_>,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    if in_unsafe {
        return scope.macro_has_tainted(mac);
    }
    let Some(last) = mac.path.segments.last() else {
        return false;
    };
    let mut hit = false;
    let _ = walk_macro_tokens(mac, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
        let found = match item {
            MacroTokenItem::Expr(e) => {
                expr_uses_tainted_in_unsafe(e, false, scope, type_ctx, parsed, resolver)
            }
            MacroTokenItem::Block(b) => {
                block_uses_tainted_in_unsafe(&b, false, scope, type_ctx, parsed, resolver)
            }
            MacroTokenItem::Stmt(s) => match s.as_ref() {
                Stmt::Local(loc) => {
                    local_stmt_uses_tainted_in_unsafe(loc, false, scope, type_ctx, parsed, resolver)
                }
                Stmt::Expr(e, _) => {
                    expr_uses_tainted_in_unsafe(e, false, scope, type_ctx, parsed, resolver)
                }
                _ => false,
            },
            _ => false,
        };
        if found {
            hit = true;
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    });
    if hit {
        return true;
    }
    let macro_index = parsed.macro_index();
    if with_stripped_ident(&last.ident, |name| macro_index.contains(name)) {
        let mut expanded_hit = false;
        let _ = macro_index.walk_invoked_macro(mac, &mut |item| {
            let found = match item {
                MacroTokenItem::Expr(e) => {
                    expr_uses_tainted_in_unsafe(e, false, scope, type_ctx, parsed, resolver)
                }
                MacroTokenItem::Block(b) => {
                    block_uses_tainted_in_unsafe(&b, false, scope, type_ctx, parsed, resolver)
                }
                MacroTokenItem::Stmt(s) => match s.as_ref() {
                    Stmt::Local(loc) => local_stmt_uses_tainted_in_unsafe(
                        loc, false, scope, type_ctx, parsed, resolver,
                    ),
                    Stmt::Expr(e, _) => {
                        expr_uses_tainted_in_unsafe(e, false, scope, type_ctx, parsed, resolver)
                    }
                    Stmt::Macro(sm) => macro_uses_tainted_in_unsafe(
                        &sm.mac, false, scope, type_ctx, parsed, resolver,
                    ),
                    _ => false,
                },
                _ => false,
            };
            if found {
                expanded_hit = true;
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        });
        return expanded_hit;
    }
    if ident_in_raw(&last.ident, BENIGN_OUTER_MACROS) {
        return false;
    }
    scope.macro_has_tainted(mac)
}

fn block_uses_tainted_in_unsafe(
    block: &Block,
    in_unsafe: bool,
    scope: &mut TaintScope,
    type_ctx: TypeResolutionCtx<'_>,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    scope.in_scope(|sub| {
        for stmt in &block.stmts {
            let hit = match stmt {
                Stmt::Local(loc) => local_stmt_uses_tainted_in_unsafe(
                    loc, in_unsafe, sub, type_ctx, parsed, resolver,
                ),
                Stmt::Expr(expr, _) => {
                    expr_uses_tainted_in_unsafe(expr, in_unsafe, sub, type_ctx, parsed, resolver)
                }
                Stmt::Macro(sm) => macro_uses_tainted_in_unsafe(
                    &sm.mac, in_unsafe, sub, type_ctx, parsed, resolver,
                ),
                Stmt::Item(Item::Fn(nested)) if nested.sig.unsafety.is_none() => {
                    let fn_ctx = TypeResolutionCtx::with_mod_path(type_ctx.mod_path);
                    let nested_params =
                        sig_raw_ptr_params(&nested.sig, &[], fn_ctx, resolver, false);
                    if nested_params.is_empty() {
                        false
                    } else {
                        let mut nested_scope = TaintScope::from_params(nested_params);
                        block_uses_tainted_in_unsafe(
                            &nested.block,
                            in_unsafe,
                            &mut nested_scope,
                            fn_ctx,
                            parsed,
                            resolver,
                        )
                    }
                }
                Stmt::Item(Item::Impl(imp)) => {
                    let impl_ctx = TypeResolutionCtx::new(type_ctx.mod_path, Some(&imp.self_ty));
                    let drop_impl = is_drop_impl(imp);
                    let exempt_receiver = last_type_ident(&imp.self_ty).is_some_and(|self_id| {
                        with_stripped_ident(self_id, |name| {
                            block.stmts.iter().any(|s| {
                                matches!(
                                    s,
                                    Stmt::Item(Item::Struct(st))
                                        if ident_eq_raw(&st.ident, name)
                                            && struct_raw_ptr_fields_are_private(
                                                st,
                                                type_ctx.mod_path,
                                                resolver,
                                            )
                                )
                            })
                        })
                    });
                    imp.items.iter().any(|ii| {
                        if let ImplItem::Fn(m) = ii
                            && m.sig.unsafety.is_none()
                            && !(drop_impl && ident_eq_raw(&m.sig.ident, "drop"))
                        {
                            let mp = sig_raw_ptr_params(
                                &m.sig,
                                &[&imp.generics],
                                impl_ctx,
                                resolver,
                                exempt_receiver,
                            );
                            if !mp.is_empty() {
                                let mut ms = TaintScope::from_params(mp);
                                return block_uses_tainted_in_unsafe(
                                    &m.block, in_unsafe, &mut ms, impl_ctx, parsed, resolver,
                                );
                            }
                        }
                        false
                    })
                }
                Stmt::Item(_) => false,
            };
            if hit {
                return true;
            }
        }
        false
    })
}

fn unsafe_expr_directly_uses_tainted(expr: &Expr, scope: &TaintScope) -> bool {
    match expr {
        Expr::Unary(eu)
            if matches!(eu.op, UnOp::Deref(_)) && scope.expr_references_tainted(&eu.expr) =>
        {
            true
        }
        Expr::Call(ec)
            if scope.expr_references_tainted(&ec.func)
                || ec.args.iter().any(|a| scope.expr_references_tainted(a)) =>
        {
            true
        }
        Expr::MethodCall(mc)
            if scope.expr_references_tainted(&mc.receiver)
                || mc.args.iter().any(|a| scope.expr_references_tainted(a)) =>
        {
            true
        }
        Expr::Macro(em) if scope.macro_has_tainted(&em.mac) => true,
        _ => false,
    }
}

fn propagate_call_taint(ec: &syn::ExprCall, scope: &mut TaintScope) {
    if ec.args.len() == 2
        && let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
        && let Some(last) = ep.path.segments.last()
    {
        with_stripped_ident(&last.ident, |callee| {
            if callee == "replace" && scope.expr_references_tainted(&ec.args[1]) {
                scope.mark_assign_lhs_tainted(&ec.args[0]);
            } else if callee == "swap" {
                let a_tainted = scope.expr_references_tainted(&ec.args[0]);
                let b_tainted = scope.expr_references_tainted(&ec.args[1]);
                if a_tainted {
                    scope.mark_assign_lhs_tainted(&ec.args[1]);
                }
                if b_tainted {
                    scope.mark_assign_lhs_tainted(&ec.args[0]);
                }
            }
        });
    }
}

fn control_flow_uses_tainted_in_unsafe(
    expr: &Expr,
    in_unsafe: bool,
    scope: &mut TaintScope,
    type_ctx: TypeResolutionCtx<'_>,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
) -> Option<bool> {
    match expr {
        Expr::If(ei) => Some(
            expr_uses_tainted_in_unsafe(&ei.cond, in_unsafe, scope, type_ctx, parsed, resolver)
                || scope.in_scope(|then_scope| {
                    then_scope.bind_cond_lets(&ei.cond);
                    block_uses_tainted_in_unsafe(
                        &ei.then_branch,
                        in_unsafe,
                        then_scope,
                        type_ctx,
                        parsed,
                        resolver,
                    )
                })
                || ei.else_branch.as_ref().is_some_and(|(_, e)| {
                    expr_uses_tainted_in_unsafe(e, in_unsafe, scope, type_ctx, parsed, resolver)
                }),
        ),
        Expr::While(ew) => Some(
            expr_uses_tainted_in_unsafe(&ew.cond, in_unsafe, scope, type_ctx, parsed, resolver)
                || scope.in_scope(|body_scope| {
                    body_scope.bind_cond_lets(&ew.cond);
                    block_uses_tainted_in_unsafe(
                        &ew.body, in_unsafe, body_scope, type_ctx, parsed, resolver,
                    )
                }),
        ),
        Expr::ForLoop(ef) => {
            let iter_tainted = scope.expr_references_tainted(&ef.expr);
            Some(
                expr_uses_tainted_in_unsafe(&ef.expr, in_unsafe, scope, type_ctx, parsed, resolver)
                    || scope.in_scope(|body_scope| {
                        body_scope.bind_pat(&ef.pat, iter_tainted);
                        block_uses_tainted_in_unsafe(
                            &ef.body, in_unsafe, body_scope, type_ctx, parsed, resolver,
                        )
                    }),
            )
        }
        Expr::Match(em) => Some(
            expr_uses_tainted_in_unsafe(&em.expr, in_unsafe, scope, type_ctx, parsed, resolver)
                || em.arms.iter().any(|arm| {
                    let scrut_tainted = scope.expr_references_tainted(&em.expr);
                    scope.in_scope(|arm_scope| {
                        arm_scope.bind_pat(&arm.pat, scrut_tainted);
                        arm.guard.as_ref().is_some_and(|(_, g)| {
                            expr_uses_tainted_in_unsafe(
                                g, in_unsafe, arm_scope, type_ctx, parsed, resolver,
                            )
                        }) || expr_uses_tainted_in_unsafe(
                            &arm.body, in_unsafe, arm_scope, type_ctx, parsed, resolver,
                        )
                    })
                }),
        ),
        _ => None,
    }
}

fn expr_uses_tainted_in_unsafe(
    expr: &Expr,
    in_unsafe: bool,
    scope: &mut TaintScope,
    type_ctx: TypeResolutionCtx<'_>,
    parsed: &ParsedSource,
    resolver: &LocalTypeResolver<'_>,
) -> bool {
    if in_unsafe && unsafe_expr_directly_uses_tainted(expr, scope) {
        return true;
    }
    if let Some(hit) =
        control_flow_uses_tainted_in_unsafe(expr, in_unsafe, scope, type_ctx, parsed, resolver)
    {
        return hit;
    }
    match expr {
        Expr::Unsafe(eu) => {
            block_uses_tainted_in_unsafe(&eu.block, true, scope, type_ctx, parsed, resolver)
        }
        Expr::Block(eb) => {
            block_uses_tainted_in_unsafe(&eb.block, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Macro(em) => {
            macro_uses_tainted_in_unsafe(&em.mac, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Paren(syn::ExprParen { expr, .. })
        | Expr::Group(syn::ExprGroup { expr, .. })
        | Expr::Unary(syn::ExprUnary { expr, .. })
        | Expr::Reference(syn::ExprReference { expr, .. })
        | Expr::RawAddr(syn::ExprRawAddr { expr, .. })
        | Expr::Cast(syn::ExprCast { expr, .. })
        | Expr::Try(syn::ExprTry { expr, .. })
        | Expr::Let(syn::ExprLet { expr, .. }) => {
            expr_uses_tainted_in_unsafe(expr, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Field(ef) => {
            expr_uses_tainted_in_unsafe(&ef.base, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Binary(eb) => {
            expr_uses_tainted_in_unsafe(&eb.left, in_unsafe, scope, type_ctx, parsed, resolver)
                || expr_uses_tainted_in_unsafe(
                    &eb.right, in_unsafe, scope, type_ctx, parsed, resolver,
                )
        }
        Expr::Assign(ea) => {
            let hit =
                expr_uses_tainted_in_unsafe(&ea.left, in_unsafe, scope, type_ctx, parsed, resolver)
                    || expr_uses_tainted_in_unsafe(
                        &ea.right, in_unsafe, scope, type_ctx, parsed, resolver,
                    );
            if scope.expr_references_tainted(&ea.right) {
                scope.mark_assign_lhs_tainted(&ea.left);
            }
            hit
        }
        Expr::Index(ei) => {
            expr_uses_tainted_in_unsafe(&ei.expr, in_unsafe, scope, type_ctx, parsed, resolver)
                || expr_uses_tainted_in_unsafe(
                    &ei.index, in_unsafe, scope, type_ctx, parsed, resolver,
                )
        }
        Expr::Call(ec) => {
            let hit =
                expr_uses_tainted_in_unsafe(&ec.func, in_unsafe, scope, type_ctx, parsed, resolver)
                    || ec.args.iter().any(|a| {
                        expr_uses_tainted_in_unsafe(a, in_unsafe, scope, type_ctx, parsed, resolver)
                    });
            propagate_call_taint(ec, scope);
            hit
        }
        Expr::MethodCall(mc) => {
            let hit = expr_uses_tainted_in_unsafe(
                &mc.receiver,
                in_unsafe,
                scope,
                type_ctx,
                parsed,
                resolver,
            ) || mc.args.iter().any(|a| {
                expr_uses_tainted_in_unsafe(a, in_unsafe, scope, type_ctx, parsed, resolver)
            });
            if mc.args.iter().any(|a| scope.expr_references_tainted(a)) {
                scope.mark_assign_lhs_tainted(&mc.receiver);
            }
            hit
        }
        Expr::Async(ea) => {
            block_uses_tainted_in_unsafe(&ea.block, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Await(ea) => {
            expr_uses_tainted_in_unsafe(&ea.base, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Loop(el) => {
            block_uses_tainted_in_unsafe(&el.body, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Closure(ec) => {
            expr_uses_tainted_in_unsafe(&ec.body, in_unsafe, scope, type_ctx, parsed, resolver)
        }
        Expr::Tuple(syn::ExprTuple { elems, .. }) | Expr::Array(syn::ExprArray { elems, .. }) => {
            elems.iter().any(|e| {
                expr_uses_tainted_in_unsafe(e, in_unsafe, scope, type_ctx, parsed, resolver)
            })
        }
        Expr::Repeat(er) => {
            expr_uses_tainted_in_unsafe(&er.expr, in_unsafe, scope, type_ctx, parsed, resolver)
                || expr_uses_tainted_in_unsafe(
                    &er.len, in_unsafe, scope, type_ctx, parsed, resolver,
                )
        }
        Expr::Struct(es) => {
            es.fields.iter().any(|f| {
                expr_uses_tainted_in_unsafe(&f.expr, in_unsafe, scope, type_ctx, parsed, resolver)
            }) || es.rest.as_deref().is_some_and(|r| {
                expr_uses_tainted_in_unsafe(r, in_unsafe, scope, type_ctx, parsed, resolver)
            })
        }
        Expr::Return(syn::ExprReturn { expr, .. }) | Expr::Break(syn::ExprBreak { expr, .. }) => {
            expr.as_deref().is_some_and(|e| {
                expr_uses_tainted_in_unsafe(e, in_unsafe, scope, type_ctx, parsed, resolver)
            })
        }
        _ => false,
    }
}

mod entry;
pub use entry::audit_safe_raw_ptr_write;
