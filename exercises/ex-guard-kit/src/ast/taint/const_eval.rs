//! التقييم الساكن للقيم المنطقية والصحيحة مع تتبّع المتغيّرات المنطقية المحلية غير المتغيّرة
//! (`ConstBoolScope`) وفحص الوصول غير المتطاير للمؤشرات داخل `unsafe` بما يشمل الدوال
//! المتداخلة (`Stmt::Item`) والدوال المساعدة الشقيقة (`unsafe fn`) في الملف نفسه.

use std::collections::HashSet;

use syn::{BinOp, Block, Expr, Item, Pat, Stmt};

use super::super::walker::{AstEvent, WalkAction, WalkContext, walk_block_prunable_with_ctx};
use super::super::{
    ParsedSource, collect_alias_candidates, collect_pat_idents, unwrap_transparent_expr,
};
use super::const_eval_mut::{collect_mutated_idents_in_block, collect_mutated_idents_in_expr};
use super::expr_taint::{MAX_HELPER_DEPTH, expr_call_last_ident_in};

/// مكدس خفيف لتتبّع الارتباطات المنطقية المحلية غير المتغيّرة (`let flag = false;`
/// أو `let mut flag = false;` غير المُعدَّلة) بنقاط استعادة `usize` دون أي نسخ للـ `Vec`.
#[derive(Default)]
pub struct ConstBoolScope {
    entries: Vec<(String, Option<bool>)>,
    mutated_idents: Option<HashSet<String>>,
}

impl ConstBoolScope {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn for_block(block: &Block) -> Self {
        Self {
            entries: Vec::new(),
            mutated_idents: Some(collect_mutated_idents_in_block(block)),
        }
    }

    #[must_use]
    pub fn for_expr(expr: &Expr) -> Self {
        Self {
            entries: Vec::new(),
            mutated_idents: Some(collect_mutated_idents_in_expr(expr)),
        }
    }

    #[must_use]
    pub fn enter_scope(&self) -> usize {
        self.entries.len()
    }

    pub fn leave_scope(&mut self, checkpoint: usize) {
        self.entries.truncate(checkpoint);
    }

    pub fn bind(&mut self, name: String, value: Option<bool>) {
        self.entries.push((name, value));
    }

    #[must_use]
    pub fn is_unmutated_binding(&self, name: &str) -> bool {
        self.mutated_idents
            .as_ref()
            .is_some_and(|mutated| !mutated.contains(name))
    }

    pub fn invalidate(&mut self, name: &str) {
        if let Some(mutated) = self.mutated_idents.as_mut() {
            mutated.insert(name.to_string());
        }
        for (entry_name, value) in self.entries.iter_mut().rev() {
            if entry_name == name {
                *value = None;
                break;
            }
        }
    }

    #[must_use]
    pub fn lookup(&self, ident: &proc_macro2::Ident) -> Option<Option<bool>> {
        for (entry_name, value) in self.entries.iter().rev() {
            if ident == entry_name {
                return Some(*value);
            }
        }
        None
    }
}

const NON_VOLATILE_PTR_FREE_CALLS: &[&str] = &[
    "read",
    "write",
    "write_bytes",
    "read_unaligned",
    "write_unaligned",
    "copy",
    "copy_nonoverlapping",
    "replace",
    "swap",
    "swap_nonoverlapping",
    "from_raw_parts",
    "from_raw_parts_mut",
    "slice_from_raw_parts",
    "slice_from_raw_parts_mut",
    "from_ptr",
    "transmute",
    "transmute_copy",
];

const NON_VOLATILE_PTR_METHOD_CALLS: &[&str] = &[
    "read",
    "write",
    "write_bytes",
    "read_unaligned",
    "write_unaligned",
    "copy_to",
    "copy_to_nonoverlapping",
    "copy_from",
    "copy_from_nonoverlapping",
    "replace",
    "swap",
    "as_ref",
    "as_mut",
    "as_ref_unchecked",
    "as_mut_unchecked",
];

pub(super) fn expr_const_int(expr: &Expr) -> Option<i128> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Int(li) => li.base10_parse::<i128>().ok(),
            _ => None,
        },
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Neg(_)) => {
            expr_const_int(&eu.expr).and_then(i128::checked_neg)
        }
        Expr::Binary(eb) => {
            let l = expr_const_int(&eb.left)?;
            let r = expr_const_int(&eb.right)?;
            match eb.op {
                BinOp::Add(_) => l.checked_add(r),
                BinOp::Sub(_) => l.checked_sub(r),
                BinOp::Mul(_) => l.checked_mul(r),
                BinOp::Div(_) => l.checked_div(r),
                BinOp::Rem(_) => l.checked_rem(r),
                BinOp::BitAnd(_) => Some(l & r),
                BinOp::BitOr(_) => Some(l | r),
                BinOp::BitXor(_) => Some(l ^ r),
                BinOp::Shl(_) => u32::try_from(r).ok().and_then(|s| l.checked_shl(s)),
                BinOp::Shr(_) => u32::try_from(r).ok().and_then(|s| l.checked_shr(s)),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn expr_is_statically_empty_range(expr: &Expr) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Range(range) => {
            if let (Some(start), Some(end)) = (
                range.start.as_deref().and_then(expr_const_int),
                range.end.as_deref().and_then(expr_const_int),
            ) {
                match range.limits {
                    syn::RangeLimits::HalfOpen(_) => start >= end,
                    syn::RangeLimits::Closed(_) => start > end,
                }
            } else {
                false
            }
        }
        Expr::Array(arr) => arr.elems.is_empty(),
        Expr::Repeat(rep) => expr_const_int(&rep.len) == Some(0),
        Expr::Call(ec) => ec.args.is_empty() && expr_call_last_ident_in(ec, &["empty"]),
        Expr::Path(ep)
            if ep.qself.is_none()
                && ep.path.segments.last().is_some_and(|s| s.ident == "None")
                && (ep.path.segments.len() == 1
                    || ep
                        .path
                        .segments
                        .iter()
                        .rev()
                        .nth(1)
                        .is_some_and(|s| s.ident == "Option")) =>
        {
            true
        }
        Expr::Reference(er) => expr_is_statically_empty_range(&er.expr),
        Expr::MethodCall(mc) => {
            (mc.method == "take" && mc.args.len() == 1 && expr_const_int(&mc.args[0]) == Some(0))
                || expr_is_statically_empty_range(&mc.receiver)
        }
        _ => false,
    }
}

fn pat_single_ident(mut pat: &Pat) -> Option<(&syn::Ident, bool)> {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                return Some((&pi.ident, pi.mutability.is_some()));
            }
            _ => return None,
        }
    }
}

pub fn bind_local_const_bool(env: &mut ConstBoolScope, pat: &Pat, init_expr: Option<&Expr>) {
    if let Some((ident, is_mut)) = pat_single_ident(pat) {
        let name = ident.to_string();
        let val = if is_mut && !env.is_unmutated_binding(&name) {
            None
        } else {
            init_expr.and_then(|e| expr_const_bool_in(e, env))
        };
        env.bind(name, val);
    } else {
        let mut names = Vec::new();
        collect_pat_idents(pat, &mut names);
        for name in names {
            env.bind(name, None);
        }
    }
}

pub(super) fn expr_const_bool(expr: &Expr) -> Option<bool> {
    let empty = ConstBoolScope::new();
    expr_const_bool_in(expr, &empty)
}

#[must_use]
pub fn expr_const_bool_in(expr: &Expr, env: &ConstBoolScope) -> Option<bool> {
    match unwrap_transparent_expr(expr) {
        Expr::Lit(el) => match &el.lit {
            syn::Lit::Bool(lb) => Some(lb.value),
            _ => None,
        },
        Expr::Path(ep) if ep.qself.is_none() => {
            ep.path.get_ident().and_then(|id| env.lookup(id).flatten())
        }
        Expr::Block(eb) => {
            if eb.block.stmts.len() == 1
                && let Some(Stmt::Expr(tail, None)) = eb.block.stmts.first()
            {
                return expr_const_bool_in(tail, env);
            }
            None
        }
        Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
            expr_const_bool_in(&eu.expr, env).map(|b| !b)
        }
        Expr::Binary(eb) => match eb.op {
            BinOp::And(_) => match (
                expr_const_bool_in(&eb.left, env),
                expr_const_bool_in(&eb.right, env),
            ) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            BinOp::Or(_) => match (
                expr_const_bool_in(&eb.left, env),
                expr_const_bool_in(&eb.right, env),
            ) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
            BinOp::Eq(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l == r)
                } else if let (Some(l), Some(r)) = (
                    expr_const_bool_in(&eb.left, env),
                    expr_const_bool_in(&eb.right, env),
                ) {
                    Some(l == r)
                } else {
                    None
                }
            }
            BinOp::Ne(_) => {
                if let (Some(l), Some(r)) = (expr_const_int(&eb.left), expr_const_int(&eb.right)) {
                    Some(l != r)
                } else if let (Some(l), Some(r)) = (
                    expr_const_bool_in(&eb.left, env),
                    expr_const_bool_in(&eb.right, env),
                ) {
                    Some(l != r)
                } else {
                    None
                }
            }
            BinOp::Lt(_) => Some(expr_const_int(&eb.left)? < expr_const_int(&eb.right)?),
            BinOp::Le(_) => Some(expr_const_int(&eb.left)? <= expr_const_int(&eb.right)?),
            BinOp::Gt(_) => Some(expr_const_int(&eb.left)? > expr_const_int(&eb.right)?),
            BinOp::Ge(_) => Some(expr_const_int(&eb.left)? >= expr_const_int(&eb.right)?),
            _ => None,
        },
        Expr::Let(el) => {
            let val = super::const_pat::expr_const_val_in(&el.expr, env)?;
            super::const_pat::pat_matches_const_val(&el.pat, &val)
        }
        _ => None,
    }
}

fn block_is_unconditional_terminator_in(block: &Block, env: &mut ConstBoolScope) -> bool {
    let cp = env.enter_scope();
    let mut terminated = false;
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                bind_local_const_bool(
                    env,
                    &local.pat,
                    local.init.as_ref().map(|i| i.expr.as_ref()),
                );
            }
            Stmt::Expr(expr, _) => {
                if expr_is_unconditional_terminator_in(expr, env) {
                    terminated = true;
                    break;
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    env.leave_scope(cp);
    terminated
}

pub(super) fn expr_is_unconditional_terminator(expr: &Expr) -> bool {
    let mut scope = ConstBoolScope::for_expr(expr);
    expr_is_unconditional_terminator_in(expr, &mut scope)
}

pub(super) fn expr_is_unconditional_terminator_in(expr: &Expr, env: &mut ConstBoolScope) -> bool {
    match unwrap_transparent_expr(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Block(eb) => block_is_unconditional_terminator_in(&eb.block, env),
        Expr::Unsafe(eu) => block_is_unconditional_terminator_in(&eu.block, env),
        Expr::If(eif) => match expr_const_bool_in(&eif.cond, env) {
            Some(true) => block_is_unconditional_terminator_in(&eif.then_branch, env),
            Some(false) => eif
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| expr_is_unconditional_terminator_in(eb, env)),
            None => {
                block_is_unconditional_terminator_in(&eif.then_branch, env)
                    && eif
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, eb)| expr_is_unconditional_terminator_in(eb, env))
            }
        },
        Expr::Match(em) => {
            if expr_is_unconditional_terminator_in(&em.expr, env) {
                return true;
            }
            let scrutinee_val = super::const_pat::expr_const_val_in(&em.expr, env);
            let mut any_reachable = false;
            for arm in &em.arms {
                if let Some(ref sv) = scrutinee_val
                    && super::const_pat::pat_matches_const_val(&arm.pat, sv) == Some(false)
                {
                    continue;
                }
                let cp = env.enter_scope();
                let mut bound_names = Vec::new();
                collect_pat_idents(&arm.pat, &mut bound_names);
                for name in bound_names {
                    env.bind(name, None);
                }
                if let Some((_, guard)) = &arm.guard {
                    if expr_is_unconditional_terminator_in(guard, env) {
                        any_reachable = true;
                        env.leave_scope(cp);
                        continue;
                    }
                    if expr_const_bool_in(guard, env) == Some(false) {
                        env.leave_scope(cp);
                        continue;
                    }
                }
                any_reachable = true;
                let arm_terminates = expr_is_unconditional_terminator_in(&arm.body, env);
                env.leave_scope(cp);
                if !arm_terminates {
                    return false;
                }
                if let Some(ref sv) = scrutinee_val
                    && arm.guard.is_none()
                    && super::const_pat::pat_matches_const_val(&arm.pat, sv) == Some(true)
                {
                    break;
                }
            }
            any_reachable
        }
        _ => false,
    }
}

fn sibling_fn_has_non_volatile_ptr_access(
    ident_name: &str,
    parsed: &ParsedSource,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> bool {
    if depth >= MAX_HELPER_DEPTH
        || matches!(ident_name, "read_volatile" | "write_volatile" | "spin_loop")
    {
        return false;
    }
    let candidates = collect_alias_candidates(ident_name, parsed.use_aliases());
    for candidate in candidates {
        for body in parsed.fn_bodies(candidate) {
            let block_id = std::ptr::from_ref(body.block) as usize;
            if !visited.insert(block_id) {
                continue;
            }
            let in_unsafe = body.is_unsafe_fn();
            let hit = block_has_non_volatile_ptr_access_inner(
                body.block,
                in_unsafe,
                Some(parsed),
                visited,
                depth + 1,
            );
            visited.remove(&block_id);
            if hit {
                return true;
            }
        }
    }
    false
}

fn block_has_non_volatile_ptr_access_inner(
    block: &Block,
    in_unsafe: bool,
    file_source: Option<&ParsedSource>,
    visited: &mut HashSet<usize>,
    depth: usize,
) -> bool {
    let initial_ctx = WalkContext {
        unsafe_depth: usize::from(in_unsafe),
        ..WalkContext::default()
    };
    walk_block_prunable_with_ctx(block, initial_ctx, true, |ev, ctx| match ev {
        AstEvent::Stmt(Stmt::Item(item)) => {
            if let Item::Fn(item_fn) = item
                && depth < MAX_HELPER_DEPTH
            {
                let fn_block_id = std::ptr::from_ref(item_fn.block.as_ref()) as usize;
                if visited.insert(fn_block_id) {
                    let hit = block_has_non_volatile_ptr_access_inner(
                        item_fn.block.as_ref(),
                        item_fn.sig.unsafety.is_some(),
                        file_source,
                        visited,
                        depth + 1,
                    );
                    visited.remove(&fn_block_id);
                    if hit {
                        return WalkAction::Break;
                    }
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::ExprUnary(eu) if ctx.unsafe_depth > 0 && matches!(eu.op, syn::UnOp::Deref(_)) => {
            WalkAction::Break
        }
        AstEvent::ExprCall(ec) => {
            if ctx.unsafe_depth > 0 {
                if expr_call_last_ident_in(ec, NON_VOLATILE_PTR_FREE_CALLS) {
                    return WalkAction::Break;
                }
                if let Some(parsed) = file_source
                    && let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                    && let Some(seg) = ep.path.segments.last()
                {
                    let name = seg.ident.to_string();
                    if NON_VOLATILE_PTR_FREE_CALLS.iter().any(|&target| {
                        crate::ast::alias_resolves_to(&name, target, parsed.use_aliases())
                    }) {
                        return WalkAction::Break;
                    }
                }
            }
            if let Some(parsed) = file_source
                && let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
                && let Some(seg) = ep.path.segments.last()
                && sibling_fn_has_non_volatile_ptr_access(
                    &seg.ident.to_string(),
                    parsed,
                    visited,
                    depth,
                )
            {
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        AstEvent::ExprMethodCall(mc) => {
            if ctx.unsafe_depth > 0
                && NON_VOLATILE_PTR_METHOD_CALLS
                    .iter()
                    .any(|&name| mc.method == name)
            {
                return WalkAction::Break;
            }
            if let Some(parsed) = file_source
                && sibling_fn_has_non_volatile_ptr_access(
                    &mc.method.to_string(),
                    parsed,
                    visited,
                    depth,
                )
            {
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        AstEvent::ExprPath(ep) => {
            if let Some(parsed) = file_source
                && let Some(seg) = ep.path.segments.last()
                && sibling_fn_has_non_volatile_ptr_access(
                    &seg.ident.to_string(),
                    parsed,
                    visited,
                    depth,
                )
            {
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    })
}

pub(super) fn block_has_non_volatile_ptr_access_in_unsafe(
    block: &Block,
    in_unsafe: bool,
    file_source: Option<&ParsedSource>,
) -> bool {
    let mut visited = HashSet::new();
    visited.insert(std::ptr::from_ref(block) as usize);
    block_has_non_volatile_ptr_access_inner(block, in_unsafe, file_source, &mut visited, 0)
}
