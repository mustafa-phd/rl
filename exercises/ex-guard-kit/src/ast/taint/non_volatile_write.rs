//! محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`).

use std::collections::HashSet;

use proc_macro2::{Delimiter, Group, Ident, Span, TokenStream, TokenTree};
use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::{
    BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprMethodCall, FnArg, ImplItem, Item,
    Signature, Token, TraitItem,
};

use super::super::macros::parse_macro_rules_arms_from_stream;
use super::super::walker::ScopeStack;
use super::super::{MacroIndex, ParsedSource, collect_pat_idents};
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

fn rewrite_macro_metavars(tokens: TokenStream, param_names: &mut HashSet<String>) -> TokenStream {
    let mut out = Vec::new();
    let mut iter = tokens.into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '$' => match iter.peek() {
                Some(TokenTree::Ident(_)) => {
                    if let Some(TokenTree::Ident(id)) = iter.next() {
                        let synth = format!("__macro_param_{id}");
                        out.push(TokenTree::Ident(Ident::new(&synth, Span::call_site())));
                        param_names.insert(synth);
                    }
                }
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                    if let Some(TokenTree::Group(g)) = iter.next() {
                        out.extend(rewrite_macro_metavars(g.stream(), param_names));
                        if matches!(
                            iter.peek(),
                            Some(TokenTree::Punct(sep))
                                if !matches!(sep.as_char(), '*' | '+' | '?')
                        ) {
                            let _ = iter.next();
                        }
                        if matches!(
                            iter.peek(),
                            Some(TokenTree::Punct(rep))
                                if matches!(rep.as_char(), '*' | '+' | '?')
                        ) {
                            let _ = iter.next();
                        }
                    }
                }
                _ => out.push(TokenTree::Punct(p)),
            },
            TokenTree::Group(g) => {
                let delim = g.delimiter();
                let inner = rewrite_macro_metavars(g.stream(), param_names);
                out.push(TokenTree::Group(Group::new(delim, inner)));
            }
            other => out.push(other),
        }
    }
    out.into_iter().collect()
}

fn tokens_fallback_has_non_volatile_write(tokens: TokenStream, zero_only: bool) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (idx, tt) in trees.iter().enumerate() {
        match tt {
            TokenTree::Group(g) => {
                if tokens_fallback_has_non_volatile_write(g.stream(), zero_only) {
                    return true;
                }
            }
            TokenTree::Ident(id) => {
                let name = id.to_string();
                let is_write_call = if zero_only {
                    matches!(name.as_str(), "fill" | "write_bytes")
                } else {
                    NON_VOLATILE_WRITE_CALLS.iter().any(|&c| c == name)
                };
                if is_write_call
                    && matches!(
                        trees.get(idx + 1),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    )
                {
                    return true;
                }
            }
            TokenTree::Punct(p) if p.as_char() == '=' => {
                let prev_is_punct = idx > 0
                    && matches!(
                        &trees[idx - 1],
                        TokenTree::Punct(prev) if matches!(prev.as_char(), '=' | '!' | '<' | '>')
                    );
                let next_is_eq_or_gt = matches!(
                    trees.get(idx + 1),
                    Some(TokenTree::Punct(next)) if matches!(next.as_char(), '=' | '>')
                );
                if !prev_is_punct && !next_is_eq_or_gt {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn expr_is_zero_value(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_zero_value(&p.expr),
        Expr::Group(g) => expr_is_zero_value(&g.expr),
        Expr::Cast(c) => expr_is_zero_value(&c.expr),
        Expr::Lit(el) => {
            matches!(
                &el.lit,
                syn::Lit::Int(li) if li.base10_digits() == "0"
            ) || matches!(&el.lit, syn::Lit::Byte(lb) if lb.value() == 0)
        }
        Expr::Repeat(rep) => expr_is_zero_value(&rep.expr),
        Expr::Array(arr) => !arr.elems.is_empty() && arr.elems.iter().all(expr_is_zero_value),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = ec.func.as_ref()
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "default")
                && ec.args.is_empty()
            {
                return true;
            }
            false
        }
        _ => false,
    }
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
            (mc.method == "fill" && mc.args.first().is_some_and(expr_is_zero_value))
                || (mc.method == "write_bytes" && mc.args.first().is_some_and(expr_is_zero_value))
        } else {
            NON_VOLATILE_WRITE_CALLS.iter().any(|&c| mc.method == c)
        };
        if method_matches
            && !expr_is_len_call(&mc.receiver)
            && expr_referenced_taint(&mc.receiver, env.taint, &[], &[], &[])
                == Some(TaintKind::SecretSlice)
        {
            return true;
        }
        let is_consuming = CONSUMING_ITER_METHODS.iter().any(|&m| mc.method == m);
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

        if LAZY_ITER_ADAPTERS.iter().any(|&m| mc.method == m)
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
            return self.walk_iter_closure(env, closure, param_kind, mc.method == "scan");
        }

        self.iter_consumed = next_consumed;
        let recv_hit = walk_expr(self, env, &mc.receiver);
        self.iter_consumed = saved_consumed;
        recv_hit || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

fn run_non_volatile_write_check(
    file_source: Option<&ParsedSource>,
    block: &Block,
    param_seeds: &[&str],
    local_seeds: &[&str],
    ignored_fields: &[&str],
    zero_only: bool,
) -> bool {
    let mut buf_locals: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    let mut const_bools = ConstBoolScope::for_block(block);
    for &ident in param_seeds {
        buf_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut policy = NonVolatileWritePolicy {
        iter_consumed: false,
        zero_only,
        local_seeds,
        ignored_fields,
        file_source,
        depth: 0,
    };
    let mut env = WalkEnv {
        taint: &mut buf_locals,
        aux: &mut aux,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    policy.walk_block(&mut env, block)
}

/// يتحقق من وجود كتابة غير متطايرة (تصفير عادي أو إسناد أو `write_bytes` أو حلقة مكرّر مستهلَكة)
/// على أي من المتغيّرات البذرية في `seed_idents`.
pub fn block_has_non_volatile_write_to_locals(block: &Block, seed_idents: &[&str]) -> bool {
    run_non_volatile_write_check(None, block, seed_idents, seed_idents, &[], false)
}

/// نسخة واعية بفهرس الماكروهات `MacroIndex` من [`block_has_non_volatile_write_to_locals`].
pub fn block_has_non_volatile_write_to_locals_in_source(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
) -> bool {
    run_non_volatile_write_check(Some(parsed), block, seed_idents, seed_idents, &[], false)
}

/// نسخة من [`block_has_non_volatile_write_to_locals_in_source`] تتجاهل الإسناد المباشر إلى
/// حقول قياسية محدّدة (مثل `self.len = 0`) دون تجاهل كتابات المصفوفات أو الشرائح.
pub fn block_has_non_volatile_write_to_locals_in_source_ignoring_fields(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
    ignored_fields: &[&str],
) -> bool {
    run_non_volatile_write_check(
        Some(parsed),
        block,
        seed_idents,
        seed_idents,
        ignored_fields,
        false,
    )
}

/// يتحقق من وجود كتابة تصفير غير متطايرة (`0` / `fill(0)` / `write_bytes(..., 0, ...)` / حلقة `*b = 0`)
/// على أي من المتغيّرات البذرية في `seed_idents`.
pub fn block_has_non_volatile_zero_write_to_locals(block: &Block, seed_idents: &[&str]) -> bool {
    run_non_volatile_write_check(None, block, seed_idents, seed_idents, &[], true)
}

/// نسخة واعية بفهرس الماكروهات `MacroIndex` من [`block_has_non_volatile_zero_write_to_locals`].
pub fn block_has_non_volatile_zero_write_to_locals_in_source(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
) -> bool {
    run_non_volatile_write_check(Some(parsed), block, seed_idents, seed_idents, &[], true)
}

/// نسخة من [`block_has_non_volatile_zero_write_to_locals_in_source`] تتجاهل الإسناد المباشر إلى
/// حقول قياسية محدّدة (مثل `self.len = 0`) دون تجاهل كتابات المصفوفات أو الشرائح.
pub fn block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields(
    parsed: &ParsedSource,
    block: &Block,
    seed_idents: &[&str],
    ignored_fields: &[&str],
) -> bool {
    run_non_volatile_write_check(
        Some(parsed),
        block,
        seed_idents,
        seed_idents,
        ignored_fields,
        true,
    )
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf(block: &Block, buf_param: &str) -> bool {
    block_has_non_volatile_write_to_buf_in_source(None, block, buf_param)
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf_in_source(
    file_source: Option<&ParsedSource>,
    block: &Block,
    buf_param: &str,
) -> bool {
    run_non_volatile_write_check(file_source, block, &[buf_param], &[], &[], false)
}
