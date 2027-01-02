//! Expression, statement, and macro visitor methods for `GuardCallCollector`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use ex_ast_core::shared::{
    ident_in_stripped_string_set, ident_to_owned_stripped, last_type_ident,
    unwrap_expr_ref_paren as unwrap_ref_paren, with_stripped_ident,
};
use syn::{BinOp, Block, Expr, Item, Pat, Stmt};

use super::helpers::{
    block_is_fail_closed_abort, collect_direct_callees_in_expr, else_branch_aborts, expr_bool_lit,
    match_expects_err, pat_is_err_variant, unwrap_pat_transparent,
};
use super::{GuardCallCollector, VisitCtx, record_finding_str};
use crate::security_audit::helpers::pat_is_bool_lit;

impl GuardCallCollector {
    pub(super) fn visit_block(&mut self, block: &Block) {
        let mark_locals = self.locals.len();
        let mark_bools = self.pending_bools.len();
        let mark_shadows = self.shadow_vars.len();
        let mut nested_fns: HashMap<String, &Block> = HashMap::new();
        for stmt in &block.stmts {
            if let Stmt::Item(Item::Fn(f)) = stmt {
                nested_fns.insert(ident_to_owned_stripped(&f.sig.ident), &f.block);
            }
        }
        let mut called_nested: HashSet<String> = HashSet::new();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Item(Item::Const(c)) => self.bind_local(&c.ident, &c.expr),
                Stmt::Item(Item::Static(s)) => self.bind_local(&s.ident, &s.expr),
                Stmt::Item(Item::Fn(_)) => {}
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init {
                        let is_wild = matches!(unwrap_pat_transparent(&loc.pat), Pat::Wild(_));
                        let init_ctx = VisitCtx {
                            asserted: false,
                            negated: false,
                            discarded: is_wild,
                        };
                        collect_direct_callees_in_expr(&init.expr, &mut called_nested);
                        self.visit_expr(&init.expr, init_ctx);
                        if let Pat::Ident(pi) = unwrap_pat_transparent(&loc.pat) {
                            let local_id: Rc<str> = with_stripped_ident(&pi.ident, |s| Rc::from(s));
                            self.bind_local(&pi.ident, &init.expr);
                            let pending = self.extract_pending_bool_guards(&init.expr, false);
                            self.pending_bools.push((Rc::clone(&local_id), pending));
                            let is_sh_ty = match &loc.pat {
                                Pat::Type(pt) => last_type_ident(&pt.ty).is_some_and(|id| {
                                    ident_in_stripped_string_set(id, &self.shadow_types)
                                }),
                                _ => false,
                            };
                            let is_sh = is_sh_ty || self.expr_is_shadow_receiver(&init.expr);
                            self.shadow_vars.push((local_id, is_sh));
                        }
                        if let Some((_, div)) = &init.diverge {
                            collect_direct_callees_in_expr(div, &mut called_nested);
                            self.visit_expr(div, VisitCtx::PLAIN);
                        }
                    }
                }
                Stmt::Expr(expr, _) => {
                    collect_direct_callees_in_expr(expr, &mut called_nested);
                    self.visit_expr(expr, VisitCtx::PLAIN);
                }
                Stmt::Macro(sm) => {
                    self.visit_macro(&sm.mac, VisitCtx::PLAIN);
                }
                _ => {}
            }
        }
        for (name, nested_blk) in nested_fns {
            if called_nested.contains(&name) {
                self.visit_block(nested_blk);
            }
        }
        self.locals.truncate(mark_locals);
        self.pending_bools.truncate(mark_bools);
        self.shadow_vars.truncate(mark_shadows);
    }

    fn visit_macro(&mut self, mac: &syn::Macro, ctx: VisitCtx) {
        let Some(last_seg) = mac.path.segments.last() else {
            return;
        };
        with_stripped_ident(&last_seg.ident, |mname| {
            if mname == "matches" {
                let parser = |input: syn::parse::ParseStream<'_>| -> syn::Result<(Expr, Pat)> {
                    let expr: Expr = input.parse()?;
                    let _comma: syn::Token![,] = input.parse()?;
                    let pat = Pat::parse_multi_with_leading_vert(input)?;
                    let _ = input.step(|cursor| {
                        let mut rest = *cursor;
                        while let Some((_, next)) = rest.token_tree() {
                            rest = next;
                        }
                        Ok(((), rest))
                    });
                    Ok((expr, pat))
                };
                if let Ok((expr, pat)) = ex_ast_core::ast::parse_macro_body_with(mac, parser) {
                    let flip = pat_is_err_variant(&pat) || pat_is_bool_lit(&pat) == Some(false);
                    let next_ctx = VisitCtx {
                        asserted: ctx.asserted,
                        negated: if flip { !ctx.negated } else { ctx.negated },
                        discarded: false,
                    };
                    self.visit_expr(&expr, next_ctx);
                }
                return;
            }
            let Ok(args) = ex_ast_core::ast::parse_macro_expr_args(mac) else {
                return;
            };
            let is_assert = matches!(mname, "assert" | "debug_assert");
            if is_assert {
                if let Some(first) = args.first() {
                    self.visit_expr(
                        first,
                        VisitCtx {
                            asserted: true,
                            negated: ctx.negated,
                            discarded: false,
                        },
                    );
                }
                for extra in args.iter().skip(1) {
                    self.visit_expr(extra, VisitCtx::PLAIN);
                }
                return;
            }
            let is_eq = matches!(mname, "assert_eq" | "debug_assert_eq");
            let is_ne = matches!(mname, "assert_ne" | "debug_assert_ne");
            let mut iter = args.iter();
            if (is_eq || is_ne)
                && let (Some(a0), Some(a1)) = (iter.next(), iter.next())
            {
                let b0 = expr_bool_lit(a0);
                let b1 = expr_bool_lit(a1);
                let has_bool_lit = b0.is_some() || b1.is_some();
                let flip = (is_eq && (b0 == Some(false) || b1 == Some(false)))
                    || (is_ne && (b0 == Some(true) || b1 == Some(true)));
                let next_ctx = VisitCtx {
                    asserted: has_bool_lit,
                    negated: if flip { !ctx.negated } else { ctx.negated },
                    discarded: false,
                };
                self.visit_expr(a0, next_ctx);
                self.visit_expr(a1, next_ctx);
                for extra in iter {
                    self.visit_expr(extra, VisitCtx::PLAIN);
                }
                return;
            }
            for arg in args {
                self.visit_expr(&arg, VisitCtx::PLAIN);
            }
        });
    }

    fn visit_expr(&mut self, expr: &Expr, ctx: VisitCtx) {
        match expr {
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
                self.visit_expr(
                    &eu.expr,
                    VisitCtx {
                        asserted: ctx.asserted,
                        negated: !ctx.negated,
                        discarded: ctx.discarded,
                    },
                );
            }
            Expr::Path(ep) if ep.qself.is_none() && ctx.asserted => {
                if let Some(id) = ep.path.get_ident()
                    && let Some(idx) = with_stripped_ident(id, |name| {
                        self.pending_bools
                            .iter()
                            .rposition(|(k, _)| k.as_ref() == name)
                    })
                    && let Some((_, guards)) = self.pending_bools.get(idx)
                {
                    for g in guards {
                        if !(ctx.negated ^ g.inverted) {
                            for target in g.names.iter() {
                                record_finding_str(&mut self.findings, g.kind, target, g.line);
                            }
                        }
                    }
                }
            }
            Expr::MethodCall(mc) => self.visit_method_call(mc, ctx),
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, VisitCtx::PLAIN);
                let mark = self.locals.len();
                self.bind_for_pat(&ef.pat, &ef.expr);
                self.visit_block(&ef.body);
                self.locals.truncate(mark);
            }
            Expr::Block(eb) => self.visit_block(&eb.block),
            Expr::Unsafe(eu) => self.visit_block(&eu.block),
            Expr::If(ei) => self.visit_if_expr(ei),
            Expr::Match(em) => {
                let err_match = match_expects_err(em);
                self.visit_expr(
                    &em.expr,
                    VisitCtx {
                        asserted: false,
                        negated: ctx.negated || err_match,
                        discarded: false,
                    },
                );
                for arm in &em.arms {
                    if let Some((_, g)) = &arm.guard {
                        self.visit_expr(g, VisitCtx::PLAIN);
                    }
                    self.visit_expr(&arm.body, VisitCtx::PLAIN);
                }
            }
            Expr::While(ew) => {
                if expr_bool_lit(&ew.cond) == Some(false) {
                    return;
                }
                self.visit_expr(&ew.cond, VisitCtx::PLAIN);
                self.visit_block(&ew.body);
            }
            Expr::Loop(el) => self.visit_block(&el.body),
            Expr::Call(ec) => self.visit_call_expr(ec),
            // Skip uninvoked closures: defining `let _ = || { ... };` never runs at test time.
            Expr::Closure(_) => {}
            Expr::Paren(ep) => self.visit_expr(&ep.expr, ctx),
            Expr::Group(eg) => self.visit_expr(&eg.expr, ctx),
            Expr::Try(et) => self.visit_expr(
                &et.expr,
                VisitCtx {
                    discarded: false,
                    ..ctx
                },
            ),
            Expr::Reference(er) => self.visit_expr(&er.expr, ctx),
            Expr::Binary(eb) => self.visit_binary_expr(eb, ctx),
            Expr::Macro(em) => self.visit_macro(&em.mac, ctx),
            _ => {}
        }
    }

    fn visit_method_call(&mut self, mc: &syn::ExprMethodCall, ctx: VisitCtx) {
        with_stripped_ident(&mc.method, |mname| {
            let recv_negated = matches!(mname, "is_err" | "unwrap_err" | "expect_err");
            let recv_checked = matches!(mname, "unwrap" | "expect" | "is_ok");
            let recv_ctx = VisitCtx {
                asserted: if recv_negated { false } else { ctx.asserted },
                negated: ctx.negated || recv_negated,
                discarded: if recv_checked { false } else { ctx.discarded },
            };
            self.visit_expr(&mc.receiver, recv_ctx);
            let executes_closure_arg = is_guard_registration_name(mname);
            for arg in &mc.args {
                if executes_closure_arg && let Expr::Closure(clos) = unwrap_ref_paren(arg) {
                    self.visit_expr(&clos.body, VisitCtx::PLAIN);
                } else {
                    self.visit_expr(arg, VisitCtx::PLAIN);
                }
            }
            if !ctx.negated
                && !self.shadow_methods.contains(mname)
                && !self.expr_is_shadow_receiver(&mc.receiver)
            {
                let line = mc.method.span().start().line.max(1);
                if mname == "assert_non_exhaustive"
                    && let Some(arg1) = mc.args.iter().nth(1)
                    && !ctx.discarded
                {
                    for name in self.extract_str_list(arg1) {
                        self.record("non_exhaustive", name, line);
                    }
                } else if mname == "type_has_non_exhaustive"
                    && let Some(arg0) = mc.args.first()
                    && ctx.asserted
                {
                    for name in self.extract_str_list(arg0) {
                        self.record("non_exhaustive", name, line);
                    }
                } else if mname == "assert_newtype_private"
                    && let Some(arg1) = mc.args.iter().nth(1)
                    && !ctx.discarded
                {
                    for name in self.extract_str_list(arg1) {
                        self.record("newtype_private", name, line);
                    }
                } else if mname == "struct_all_fields_private"
                    && let Some(arg0) = mc.args.first()
                    && ctx.asserted
                {
                    for name in self.extract_str_list(arg0) {
                        self.record("newtype_private", name, line);
                    }
                }
            }
        });
    }

    fn visit_call_expr(&mut self, ec: &syn::ExprCall) {
        let mut executes_closure_arg = false;
        if let Expr::Closure(clos) = unwrap_ref_paren(&ec.func) {
            self.visit_expr(&clos.body, VisitCtx::PLAIN);
        } else {
            if let Expr::Path(ep) = unwrap_ref_paren(&ec.func)
                && let Some(last) = ep.path.segments.last()
            {
                executes_closure_arg = with_stripped_ident(&last.ident, is_guard_registration_name);
            }
            self.visit_expr(&ec.func, VisitCtx::PLAIN);
        }
        for arg in &ec.args {
            if executes_closure_arg && let Expr::Closure(clos) = unwrap_ref_paren(arg) {
                self.visit_expr(&clos.body, VisitCtx::PLAIN);
            } else {
                self.visit_expr(arg, VisitCtx::PLAIN);
            }
        }
    }

    fn visit_if_expr(&mut self, ei: &syn::ExprIf) {
        if let Some(const_cond) = expr_bool_lit(&ei.cond) {
            if const_cond {
                self.visit_block(&ei.then_branch);
            } else if let Some((_, eb)) = &ei.else_branch {
                self.visit_expr(eb, VisitCtx::PLAIN);
            }
            return;
        }
        let then_aborts = block_is_fail_closed_abort(&ei.then_branch);
        let else_aborts = else_branch_aborts(&ei.else_branch);
        let cond_ctx = if then_aborts && !else_aborts {
            VisitCtx {
                asserted: true,
                negated: true,
                discarded: false,
            }
        } else if else_aborts && !then_aborts {
            VisitCtx {
                asserted: true,
                negated: false,
                discarded: false,
            }
        } else {
            VisitCtx::PLAIN
        };
        self.visit_expr(&ei.cond, cond_ctx);
        self.visit_block(&ei.then_branch);
        if let Some((_, eb)) = &ei.else_branch {
            self.visit_expr(eb, VisitCtx::PLAIN);
        }
    }

    fn visit_binary_expr(&mut self, eb: &syn::ExprBinary, ctx: VisitCtx) {
        match eb.op {
            BinOp::Eq(_) | BinOp::Ne(_) => {
                let is_eq = matches!(eb.op, BinOp::Eq(_));
                let bl = expr_bool_lit(&eb.left);
                let br = expr_bool_lit(&eb.right);
                let flip = (is_eq && (bl == Some(false) || br == Some(false)))
                    || (!is_eq && (bl == Some(true) || br == Some(true)));
                let next_ctx = VisitCtx {
                    asserted: ctx.asserted && (bl.is_some() || br.is_some()),
                    negated: if flip { !ctx.negated } else { ctx.negated },
                    discarded: false,
                };
                self.visit_expr(&eb.left, next_ctx);
                self.visit_expr(&eb.right, next_ctx);
            }
            BinOp::And(_) if !ctx.negated => {
                self.visit_expr(&eb.left, ctx);
                self.visit_expr(&eb.right, ctx);
            }
            BinOp::Or(_) if ctx.negated => {
                self.visit_expr(&eb.left, ctx);
                self.visit_expr(&eb.right, ctx);
            }
            _ => {
                self.visit_expr(&eb.left, VisitCtx::PLAIN);
                self.visit_expr(&eb.right, VisitCtx::PLAIN);
            }
        }
    }
}

fn is_guard_registration_name(name: &str) -> bool {
    matches!(
        name,
        "custom"
            | "with_parsed_guard"
            | "guard"
            | "with_guard"
            | "add_guard"
            | "contract_backed_source_guard"
    )
}
