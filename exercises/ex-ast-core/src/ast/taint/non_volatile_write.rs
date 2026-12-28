//! محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`).

mod tokens;
use tokens::{expr_is_zero_value, rewrite_macro_metavars, tokens_fallback_has_non_volatile_write};

use std::collections::HashSet;

use proc_macro2::TokenStream;
use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::{
    BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprMethodCall, FnArg, ImplItem, Item,
    Signature, Token, TraitItem,
};

use super::super::macros::parse_macro_rules_arms_from_stream;
use super::super::walker::ScopeStack;
use super::super::{MacroIndex, ParsedSource, collect_pat_idents, ident_eq};
use super::const_eval::{ConstBoolScope, expr_is_statically_empty_range};
use super::expr_taint::{
    MAX_HELPER_DEPTH, NON_VOLATILE_WRITE_CALLS, TaintKind, TaintScope, bind_pat_taint,
    expr_call_last_ident_in, expr_is_len_call, expr_referenced_taint,
    unwrap_expr_and_single_tail_block,
};
use super::reachability_loops::{
    CONSUMING_ITER_METHODS, LAZY_ITER_ADAPTERS, iter_loop_closure_arg,
};
use super::value_taint::expr_referenced_taint_in;
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr, walk_macro_tokens_scoped, walk_stmt};

// ============================================================================
// محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`)
// ============================================================================

struct NonVolatileWritePolicy<'a> {
    iter_consumed: bool,
    zero_only: bool,
    local_seeds: &'a [&'a str],
    ignored_fields: &'a [&'a str],
    file_source: Option<&'a ParsedSource>,
    depth: usize,
}

fn expr_is_array_or_repeat(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_array_or_repeat(&p.expr),
        Expr::Group(g) => expr_is_array_or_repeat(&g.expr),
        Expr::Array(_) | Expr::Repeat(_) => true,
        _ => false,
    }
}

fn expr_is_non_volatile_write_lhs(
    lhs: &Expr,
    buf_locals: &TaintScope,
    ignored_fields: &[&str],
) -> bool {
    let mut cur = lhs;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Unary(syn::ExprUnary {
                op: syn::UnOp::Deref(_),
                expr,
                ..
            }) => {
                return expr_referenced_taint(expr, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            Expr::Index(ix) => {
                return expr_referenced_taint(&ix.expr, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            Expr::Field(ef) => {
                if let syn::Member::Named(ident) = &ef.member
                    && ignored_fields.iter().any(|&f| ident == f)
                {
                    return false;
                }
                return expr_referenced_taint(&ef.base, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            _ => return false,
        }
    }
}

impl NonVolatileWritePolicy<'_> {
    fn walk_iter_closure(
        &mut self,
        env: &mut WalkEnv<'_>,
        closure: &syn::ExprClosure,
        param_kind: Option<TaintKind>,
        has_acc_param: bool,
    ) -> bool {
        env.with_child_scope(env.loop_depth, |closure_env| {
            for (idx, pat) in closure.inputs.iter().enumerate() {
                let kind = if has_acc_param && idx == 0 {
                    None
                } else {
                    param_kind
                };
                bind_pat_taint(closure_env.taint, pat, kind, &[]);
            }
            walk_expr(self, closure_env, &closure.body)
        })
    }
    fn walk_nested_fn(&mut self, env: &mut WalkEnv<'_>, sig: &Signature, block: &Block) -> bool {
        if self.depth >= MAX_HELPER_DEPTH {
            return false;
        }
        self.depth += 1;
        let hit = env.with_child_scope(env.loop_depth, |fn_env| {
            for input in &sig.inputs {
                match input {
                    FnArg::Receiver(_) => {
                        fn_env
                            .taint
                            .bind("self".to_string(), Some(TaintKind::SecretSlice));
                    }
                    FnArg::Typed(pt) => {
                        bind_pat_taint(fn_env.taint, &pt.pat, Some(TaintKind::SecretSlice), &[]);
                    }
                }
            }
            self.walk_block(fn_env, block)
        });
        self.depth -= 1;
        hit
    }

    fn walk_macro_rules_item(&mut self, env: &mut WalkEnv<'_>, im: &syn::ItemMacro) -> bool {
        let Ok(arms) = im.mac.parse_body_with(parse_macro_rules_arms_from_stream) else {
            return false;
        };
        for arm in arms {
            let mut param_names = HashSet::new();
            let rewritten = rewrite_macro_metavars(arm.transcriber, &mut param_names);
            if rewritten.is_empty() {
                continue;
            }
            let hit = env.with_child_scope(env.loop_depth, |mac_env| {
                for name in param_names {
                    mac_env.taint.bind(name, Some(TaintKind::SecretSlice));
                }
                let mut matched = false;
                let _ = Parser::parse2(
                    |input: ParseStream<'_>| {
                        let expr_fork = input.fork();
                        if let Ok(exprs) =
                            Punctuated::<Expr, Token![,]>::parse_terminated(&expr_fork)
                            && expr_fork.is_empty()
                            && !exprs.is_empty()
                        {
                            matched = exprs.iter().any(|expr| walk_expr(self, mac_env, expr));
                            let _ = input.parse::<TokenStream>();
                            return Ok(());
                        }
                        let stmt_fork = input.fork();
                        if let Ok(stmts) = Block::parse_within(&stmt_fork)
                            && stmt_fork.is_empty()
                            && !stmts.is_empty()
                        {
                            matched = stmts.iter().any(|stmt| walk_stmt(self, mac_env, stmt));
                            let _ = input.parse::<TokenStream>();
                            return Ok(());
                        }
                        let remaining: TokenStream = input.parse()?;
                        matched = tokens_fallback_has_non_volatile_write(remaining, self.zero_only);
                        Ok(())
                    },
                    rewritten,
                );
                matched
            });
            if hit {
                return true;
            }
        }
        false
    }
}

impl ScopedExprPolicy for NonVolatileWritePolicy<'_> {
    fn macro_index(&self) -> Option<&MacroIndex> {
        self.file_source.map(ParsedSource::macro_index)
    }

    fn on_item(&mut self, env: &mut WalkEnv<'_>, item: &Item) -> bool {
        if self.depth >= MAX_HELPER_DEPTH {
            return false;
        }
        match item {
            Item::Macro(im) => {
                if im.mac.path.is_ident("macro_rules") {
                    self.walk_macro_rules_item(env, im)
                } else {
                    walk_macro_tokens_scoped(self, env, &im.mac)
                }
            }
            Item::Fn(item_fn) => self.walk_nested_fn(env, &item_fn.sig, item_fn.block.as_ref()),
            Item::Mod(m) => {
                let Some((_, sub)) = &m.content else {
                    return false;
                };
                self.depth += 1;
                let hit = sub.iter().any(|sub_item| self.on_item(env, sub_item));
                self.depth -= 1;
                hit
            }
            Item::Impl(imp) => imp.items.iter().any(|ii| {
                matches!(ii, ImplItem::Fn(m) if self.walk_nested_fn(env, &m.sig, &m.block))
            }),
            Item::Trait(tr) => tr.items.iter().any(|ti| {
                matches!(
                    ti,
                    TraitItem::Fn(m) if m.default.as_ref().is_some_and(|b| self.walk_nested_fn(env, &m.sig, b))
                )
            }),
            _ => false,
        }
    }

    fn on_local_post(&mut self, env: &mut WalkEnv<'_>, local: &syn::Local) {
        if self.local_seeds.is_empty() {
            return;
        }
        let mut idents = Vec::new();
        collect_pat_idents(&local.pat, &mut idents);
        for name in idents {
            if self.local_seeds.contains(&name.as_str()) {
                env.taint.bind(name, Some(TaintKind::SecretSlice));
            }
        }
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        (!expr_is_len_call(expr))
            .then(|| expr_referenced_taint(expr, taint, &[], &[], &[]))
            .flatten()
    }

    fn classify_taint_in(
        &self,
        expr: &Expr,
        taint: &TaintScope,
        const_bools: &ConstBoolScope,
    ) -> Option<TaintKind> {
        (!expr_is_len_call(expr))
            .then(|| expr_referenced_taint_in(expr, taint, &[], &[], &[], const_bools))
            .flatten()
    }

    fn on_assign_pre(&self, assign: &ExprAssign, taint: &TaintScope, _loop_depth: usize) -> bool {
        if self.zero_only && !expr_is_zero_value(&assign.right) {
            return false;
        }
        let ignored = if expr_is_array_or_repeat(&assign.right) {
            &[]
        } else {
            self.ignored_fields
        };
        expr_is_non_volatile_write_lhs(&assign.left, taint, ignored)
    }

    fn on_binary_pre(&self, bin: &ExprBinary, taint: &TaintScope, _loop_depth: usize) -> bool {
        if self.zero_only {
            return matches!(bin.op, BinOp::BitAndAssign(_))
                && expr_is_zero_value(&bin.right)
                && expr_is_non_volatile_write_lhs(&bin.left, taint, self.ignored_fields);
        }
        matches!(
            bin.op,
            BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::MulAssign(_)
                | BinOp::DivAssign(_)
                | BinOp::RemAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::BitOrAssign(_)
                | BinOp::ShlAssign(_)
                | BinOp::ShrAssign(_)
        ) && expr_is_non_volatile_write_lhs(&bin.left, taint, self.ignored_fields)
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        let call_matches = if self.zero_only {
            if expr_call_last_ident_in(ec, &["write_bytes"]) {
                ec.args.get(1).is_some_and(expr_is_zero_value)
            } else if expr_call_last_ident_in(ec, &["fill"]) {
                ec.args.last().is_some_and(expr_is_zero_value)
            } else {
                false
            }
        } else {
            expr_call_last_ident_in(ec, NON_VOLATILE_WRITE_CALLS)
        };
        if call_matches
            && ec.args.iter().any(|arg| {
                !expr_is_len_call(arg)
                    && expr_referenced_taint(arg, env.taint, &[], &[], &[])
                        == Some(TaintKind::SecretSlice)
            })
        {
            return true;
        }
        walk_expr(self, env, &ec.func) || ec.args.iter().any(|arg| walk_expr(self, env, arg))
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        let method_matches = if self.zero_only {
            (ident_eq(&mc.method, "fill") && mc.args.first().is_some_and(expr_is_zero_value))
                || (ident_eq(&mc.method, "write_bytes")
                    && mc.args.first().is_some_and(expr_is_zero_value))
        } else {
            NON_VOLATILE_WRITE_CALLS
                .iter()
                .any(|&c| ident_eq(&mc.method, c))
        };
        if method_matches
            && !expr_is_len_call(&mc.receiver)
            && expr_referenced_taint(&mc.receiver, env.taint, &[], &[], &[])
                == Some(TaintKind::SecretSlice)
        {
            return true;
        }
        let is_consuming = CONSUMING_ITER_METHODS
            .iter()
            .any(|&m| ident_eq(&mc.method, m));
        let receiver_empty = expr_is_statically_empty_range(&mc.receiver);
        let next_consumed = (self.iter_consumed || is_consuming) && !receiver_empty;
        let saved_consumed = self.iter_consumed;

        if let Some((init_arg, closure)) = iter_loop_closure_arg(mc) {
            self.iter_consumed = next_consumed;
            let recv_hit = walk_expr(self, env, &mc.receiver);
            self.iter_consumed = saved_consumed;
            if recv_hit {
                return true;
            }
            if let Some(init) = init_arg
                && walk_expr(self, env, init)
            {
                return true;
            }
            if receiver_empty {
                return false;
            }
            let param_kind = self.classify_taint(&mc.receiver, env.taint);
            return self.walk_iter_closure(env, closure, param_kind, init_arg.is_some());
        }

        if LAZY_ITER_ADAPTERS.iter().any(|&m| ident_eq(&mc.method, m))
            && self.iter_consumed
            && !receiver_empty
            && let Some(arg) = mc.args.last()
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(arg)
        {
            self.iter_consumed = next_consumed;
            let recv_hit = walk_expr(self, env, &mc.receiver);
            self.iter_consumed = saved_consumed;
            if recv_hit {
                return true;
            }
            let param_kind = self.classify_taint(&mc.receiver, env.taint);
            return self.walk_iter_closure(env, closure, param_kind, ident_eq(&mc.method, "scan"));
        }

        self.iter_consumed = next_consumed;
        let recv_hit = walk_expr(self, env, &mc.receiver);
        self.iter_consumed = saved_consumed;
        recv_hit || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

mod entry;
pub(in crate::ast) use entry::{
    block_has_non_volatile_write_to_buf, block_has_non_volatile_write_to_buf_in_source,
};
pub use entry::{
    block_has_non_volatile_write_to_locals, block_has_non_volatile_write_to_locals_in_source,
    block_has_non_volatile_write_to_locals_in_source_ignoring_fields,
    block_has_non_volatile_zero_write_to_locals,
    block_has_non_volatile_zero_write_to_locals_in_source,
    block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields,
};
