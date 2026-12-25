//! محلّل تدفّق الأسرار إلى وسطاء الاستدعاءات (`SecretArgFlowAnalyzer`) ومحلّل الكتابات
//! غير المتطايرة (`NonVolatileWritePolicy`) فوق المحرّك الموحّد `ScopedExprWalker`.

use std::collections::HashMap;

use syn::{BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprMethodCall};

use super::super::unwrap_transparent_expr;
use super::super::walker::{AstEvent, ScopeStack, any_in_block, any_in_expr};
use super::expr_taint::{
    NON_VOLATILE_WRITE_CALLS, TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint,
    expr_call_last_ident_in, expr_is_len_call, expr_referenced_taint, expr_referenced_taint_must,
    expr_referenced_taint_strict_ptr, unwrap_expr_and_single_tail_block,
};
use super::reachability::block_has_non_volatile_ptr_access_in_unsafe;
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr};

/// يتتبّع تدفّق الأسرار (`source_calls`, `source_fields`) عبر النطاقات المتداخلة للتحقق من
/// تمريرها فعليًا كوسيط أو مُستقبِل لأحد الاستدعاءات المستهدفة (`target_calls`).
struct SecretArgFlowAnalyzer<'a> {
    target_calls: &'a [&'a str],
    source_calls: &'a [&'a str],
    source_fields: &'a [&'a str],
    require_loop: bool,
    require_buf_bound_loop: bool,
    first_arg_or_receiver_only: bool,
    require_unsafe: bool,
    strict_pointer_provenance: bool,
    seed_idents: &'a [&'a str],
    unsafe_depth: usize,
    matched_call_slots: Option<HashMap<usize, Vec<usize>>>,
}

fn expr_int_lit_u128(expr: &Expr) -> Option<u128> {
    let Expr::Lit(el) = unwrap_transparent_expr(expr) else {
        return None;
    };
    let syn::Lit::Int(li) = &el.lit else {
        return None;
    };
    li.base10_parse::<u128>().ok()
}

pub(super) fn expr_is_statically_empty_range(expr: &Expr) -> bool {
    let unwrapped = unwrap_transparent_expr(expr);
    match unwrapped {
        Expr::Range(range) => {
            if let (Some(start), Some(end)) = (
                range.start.as_deref().and_then(expr_int_lit_u128),
                range.end.as_deref().and_then(expr_int_lit_u128),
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
        Expr::Repeat(rep) => expr_int_lit_u128(&rep.len) == Some(0),
        Expr::Call(ec) => ec.args.is_empty() && expr_call_last_ident_in(ec, &["empty"]),
        Expr::Reference(er) => expr_is_statically_empty_range(&er.expr),
        Expr::MethodCall(mc) => expr_is_statically_empty_range(&mc.receiver),
        _ => false,
    }
}

fn expr_references_buf_or_len(
    expr: &Expr,
    secret_locals: &TaintScope,
    len_locals: &ScopeStack<bool>,
) -> bool {
    any_in_expr(expr, |ev| match ev {
        AstEvent::Path(path) => path.get_ident().is_some_and(|id| {
            secret_locals.lookup(id).flatten().is_some() || len_locals.is_ident_active(id)
        }),
        _ => false,
    })
}

fn loop_body_has_buf_bound_exit(
    block: &Block,
    secret_locals: &TaintScope,
    len_locals: &ScopeStack<bool>,
) -> bool {
    any_in_block(block, |ev| match ev {
        AstEvent::ExprIf(node) => expr_references_buf_or_len(&node.cond, secret_locals, len_locals),
        AstEvent::ExprMatch(node) => {
            expr_references_buf_or_len(&node.expr, secret_locals, len_locals)
        }
        AstEvent::Local(node) => node.init.as_ref().is_some_and(|init| {
            init.diverge.is_some()
                && expr_references_buf_or_len(&init.expr, secret_locals, len_locals)
        }),
        _ => false,
    })
}

impl SecretArgFlowAnalyzer<'_> {
    fn expr_is_secret(&self, expr: &Expr, secret_locals: &TaintScope) -> bool {
        if expr_is_len_call(expr) {
            return false;
        }
        if self.strict_pointer_provenance {
            return expr_referenced_taint_strict_ptr(expr, secret_locals, self.seed_idents)
                == Some(TaintKind::SecretSlice);
        }
        expr_referenced_taint_must(
            expr,
            secret_locals,
            self.source_calls,
            self.source_fields,
            &[],
        ) == Some(TaintKind::SecretSlice)
    }

    fn walk_invoked_closure_body(&mut self, env: &mut WalkEnv<'_>, body: &Expr) -> bool {
        let saved_unsafe_depth = self.unsafe_depth;
        self.unsafe_depth = 0;
        let hit = walk_expr(self, env, body);
        self.unsafe_depth = saved_unsafe_depth;
        hit
    }
}

impl ScopedExprPolicy for SecretArgFlowAnalyzer<'_> {
    fn source_fields(&self) -> &[&str] {
        self.source_fields
    }

    fn tracks_aux(&self) -> bool {
        true
    }

    fn tracks_aux_on_let_match(&self) -> bool {
        true
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        self.expr_is_secret(expr, taint)
            .then_some(TaintKind::SecretSlice)
    }

    fn classify_aux(&self, expr: &Expr, taint: &TaintScope, aux: &ScopeStack<bool>) -> bool {
        expr_references_buf_or_len(expr, taint, aux)
    }

    fn next_depth_loop(
        &self,
        body: &Block,
        taint: &TaintScope,
        aux: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> usize {
        if !self.require_buf_bound_loop || loop_body_has_buf_bound_exit(body, taint, aux) {
            loop_depth + 1
        } else {
            loop_depth
        }
    }

    fn next_depth_while(
        &self,
        cond: &Expr,
        taint: &TaintScope,
        aux: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> usize {
        if !self.require_buf_bound_loop || expr_references_buf_or_len(cond, taint, aux) {
            loop_depth + 1
        } else {
            loop_depth
        }
    }

    fn next_depth_for(
        &self,
        iter: &Expr,
        taint: &TaintScope,
        aux: &ScopeStack<bool>,
        loop_depth: usize,
    ) -> usize {
        let loop_bound_ok = !self.require_buf_bound_loop
            || (!expr_is_statically_empty_range(iter)
                && expr_references_buf_or_len(iter, taint, aux));
        if loop_bound_ok {
            loop_depth + 1
        } else {
            loop_depth
        }
    }

    fn on_unsafe_block(&mut self, env: &mut WalkEnv<'_>, block: &Block) -> bool {
        let mut inner_taint = env.taint.push_scope();
        let mut inner_aux = env.aux.push_scope();
        let mut inner_env = WalkEnv {
            taint: &mut inner_taint,
            aux: &mut inner_aux,
            loop_depth: env.loop_depth,
        };
        self.unsafe_depth += 1;
        let hit = self.walk_block(&mut inner_env, block);
        self.unsafe_depth -= 1;
        hit
    }

    fn on_closure_body(&mut self, _env: &mut WalkEnv<'_>, _body: &Expr) -> bool {
        // إغلاق غير مستدعى لا يُنفَّذ فعليًا؛ لا نحتسب الاستدعاءات بداخله لتجنّب التحايل بالإغلاقات الوهمية
        false
    }

    fn on_binary_post(&self, bin: &ExprBinary, taint: &mut TaintScope, _loop_depth: usize) {
        if matches!(
            bin.op,
            BinOp::BitOrAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
        ) && self.expr_is_secret(&bin.right, taint)
        {
            apply_assign_lhs_taint(taint, &bin.left, Some(TaintKind::SecretSlice));
        }
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        let loop_ok = !self.require_loop || env.loop_depth > 0;
        let unsafe_ok = !self.require_unsafe || self.unsafe_depth > 0;
        if loop_ok && unsafe_ok && expr_call_last_ident_in(ec, self.target_calls) {
            if self.matched_call_slots.is_some() {
                let mut slots = Vec::new();
                for (idx, arg) in ec.args.iter().enumerate() {
                    if self.expr_is_secret(arg, env.taint) {
                        slots.push(idx);
                    }
                }
                if !slots.is_empty()
                    && let Some(map) = self.matched_call_slots.as_mut()
                {
                    map.insert(std::ptr::from_ref(ec) as usize, slots);
                }
            } else {
                let arg_hit = if self.first_arg_or_receiver_only {
                    ec.args
                        .first()
                        .is_some_and(|arg| self.expr_is_secret(arg, env.taint))
                } else {
                    ec.args
                        .iter()
                        .any(|arg| self.expr_is_secret(arg, env.taint))
                };
                if arg_hit {
                    return true;
                }
            }
        }
        if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
            if ec.args.iter().any(|arg| walk_expr(self, env, arg)) {
                return true;
            }
            let arg_taints: Vec<_> = closure
                .inputs
                .iter()
                .enumerate()
                .map(|(idx, _)| {
                    ec.args
                        .get(idx)
                        .and_then(|arg| self.classify_taint(arg, env.taint))
                })
                .collect();
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for (pat, arg_taint) in closure.inputs.iter().zip(arg_taints) {
                bind_pat_taint(&mut closure_taint, pat, arg_taint, self.source_fields);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth,
            };
            return self.walk_invoked_closure_body(&mut closure_env, &closure.body);
        }
        walk_expr(self, env, &ec.func) || ec.args.iter().any(|arg| walk_expr(self, env, arg))
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        let loop_ok = !self.require_loop || env.loop_depth > 0;
        let unsafe_ok = !self.require_unsafe || self.unsafe_depth > 0;
        if loop_ok && unsafe_ok && self.target_calls.iter().any(|&c| mc.method == c) {
            if self.matched_call_slots.is_some() {
                let mut slots = Vec::new();
                if self.expr_is_secret(&mc.receiver, env.taint) {
                    slots.push(0);
                }
                for (idx, arg) in mc.args.iter().enumerate() {
                    if self.expr_is_secret(arg, env.taint) {
                        slots.push(idx + 1);
                    }
                }
                if !slots.is_empty()
                    && let Some(map) = self.matched_call_slots.as_mut()
                {
                    map.insert(std::ptr::from_ref(mc) as usize, slots);
                }
            } else {
                let hit = if self.first_arg_or_receiver_only {
                    self.expr_is_secret(&mc.receiver, env.taint)
                } else {
                    self.expr_is_secret(&mc.receiver, env.taint)
                        || mc
                            .args
                            .iter()
                            .any(|arg| self.expr_is_secret(arg, env.taint))
                };
                if hit {
                    return true;
                }
            }
        }
        if mc.method == "for_each"
            && mc.args.len() == 1
            && !expr_is_statically_empty_range(&mc.receiver)
            && (self.expr_is_secret(&mc.receiver, env.taint)
                || (self.require_buf_bound_loop
                    && expr_references_buf_or_len(&mc.receiver, env.taint, env.aux)))
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
        {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let param_taint = self
                .expr_is_secret(&mc.receiver, env.taint)
                .then_some(TaintKind::SecretSlice);
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for pat in &closure.inputs {
                bind_pat_taint(&mut closure_taint, pat, param_taint, self.source_fields);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth + 1,
            };
            return self.walk_invoked_closure_body(&mut closure_env, &closure.body);
        }
        if (mc.method == "and_then"
            || mc.method == "or_else"
            || mc.method == "unwrap_or_else"
            || mc.method == "ok_or_else")
            && mc.args.len() == 1
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
        {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let param_taint = (mc.method == "and_then")
                .then(|| self.classify_taint(&mc.receiver, env.taint))
                .flatten();
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for pat in &closure.inputs {
                bind_pat_taint(&mut closure_taint, pat, param_taint, self.source_fields);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth,
            };
            return self.walk_invoked_closure_body(&mut closure_env, &closure.body);
        }
        walk_expr(self, env, &mc.receiver) || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

pub(in crate::ast) fn block_has_call_with_tainted_arg(
    block: &Block,
    target_calls: &[&str],
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    let mut len_locals: ScopeStack<bool> = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut analyzer = SecretArgFlowAnalyzer {
        target_calls,
        source_calls,
        source_fields,
        require_loop: false,
        require_buf_bound_loop: false,
        first_arg_or_receiver_only: false,
        require_unsafe: false,
        strict_pointer_provenance: false,
        seed_idents: &[],
        unsafe_depth: 0,
        matched_call_slots: None,
    };
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut len_locals,
        loop_depth: 0,
    };
    analyzer.walk_block(&mut env, block)
}

pub(in crate::ast) fn block_has_loop_ptr_call_with_tainted_arg(
    block: &Block,
    target_calls: &[&str],
    seed_idents: &[&str],
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    let mut len_locals: ScopeStack<bool> = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut analyzer = SecretArgFlowAnalyzer {
        target_calls,
        source_calls: &[],
        source_fields: &[],
        require_loop: true,
        require_buf_bound_loop: true,
        first_arg_or_receiver_only: true,
        require_unsafe: false,
        strict_pointer_provenance: false,
        seed_idents: &[],
        unsafe_depth: 0,
        matched_call_slots: None,
    };
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut len_locals,
        loop_depth: 0,
    };
    analyzer.walk_block(&mut env, block)
}

pub(in crate::ast) fn block_has_call_with_secret_arg(
    block: &Block,
    target_calls: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
) -> bool {
    block_has_call_with_tainted_arg(block, target_calls, &[], source_calls, source_fields)
}

fn has_distinct_slot_assignment(
    group_slots: &[Vec<usize>],
    group_idx: usize,
    used_slots: &mut Vec<usize>,
) -> bool {
    if group_idx == group_slots.len() {
        return true;
    }
    for &slot in &group_slots[group_idx] {
        if !used_slots.contains(&slot) {
            used_slots.push(slot);
            if has_distinct_slot_assignment(group_slots, group_idx + 1, used_slots) {
                return true;
            }
            used_slots.pop();
        }
    }
    false
}

/// يتحقق من وجود استدعاء واحد (حرّ أو أسلوب مؤشر) لإحدى الدوال في `target_calls`
/// داخل كتلة `unsafe { ... }` فعلية بحيث يتلقّى وسائط متمايزة (بما فيها المُستقبِل
/// في استدعاءات الأساليب) ملوّثة من كل مجموعة بذور مطلوبة في `required_seed_groups`،
/// مع رفض أي فك مرجعية خام `*ptr` داخل `unsafe` ومنع تسريب تلوّث المؤشّر عبر `&local`/`&mut local`.
pub(in crate::ast) fn block_has_unsafe_call_with_all_tainted_args(
    block: &Block,
    target_calls: &[&str],
    required_seed_groups: &[&[&str]],
) -> bool {
    if required_seed_groups.is_empty() || required_seed_groups.iter().any(|g| g.is_empty()) {
        return false;
    }
    if block_has_non_volatile_ptr_access_in_unsafe(block, false) {
        return false;
    }

    let mut candidates: HashMap<usize, Vec<Vec<usize>>> = HashMap::new();
    for (group_idx, &seeds) in required_seed_groups.iter().enumerate() {
        let mut secret_locals: TaintScope = ScopeStack::new();
        let mut len_locals: ScopeStack<bool> = ScopeStack::new();
        for &ident in seeds {
            secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
        }
        let mut analyzer = SecretArgFlowAnalyzer {
            target_calls,
            source_calls: &[],
            source_fields: &[],
            require_loop: false,
            require_buf_bound_loop: false,
            first_arg_or_receiver_only: false,
            require_unsafe: true,
            strict_pointer_provenance: true,
            seed_idents: seeds,
            unsafe_depth: 0,
            matched_call_slots: Some(HashMap::new()),
        };
        let mut env = WalkEnv {
            taint: &mut secret_locals,
            aux: &mut len_locals,
            loop_depth: 0,
        };
        let _ = analyzer.walk_block(&mut env, block);
        let group_hits = analyzer.matched_call_slots.unwrap_or_default();
        if group_idx == 0 {
            for (call_ptr, slots) in group_hits {
                candidates.insert(call_ptr, vec![slots]);
            }
        } else {
            candidates.retain(|call_ptr, all_slots| {
                if let Some(slots) = group_hits.get(call_ptr) {
                    all_slots.push(slots.clone());
                    true
                } else {
                    false
                }
            });
        }
        if candidates.is_empty() {
            return false;
        }
    }

    let mut used_slots = Vec::with_capacity(required_seed_groups.len());
    candidates.values().any(|group_slots| {
        used_slots.clear();
        has_distinct_slot_assignment(group_slots, 0, &mut used_slots)
    })
}

// ============================================================================
// محلّل الكتابات غير المتطايرة على مخزن سرّي (`NonVolatileWritePolicy`)
// ============================================================================

struct NonVolatileWritePolicy;

fn expr_is_non_volatile_write_lhs(lhs: &Expr, buf_locals: &TaintScope) -> bool {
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
                return expr_referenced_taint(&ef.base, buf_locals, &[], &[], &[])
                    == Some(TaintKind::SecretSlice);
            }
            _ => return false,
        }
    }
}

impl ScopedExprPolicy for NonVolatileWritePolicy {
    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        (!expr_is_len_call(expr))
            .then(|| expr_referenced_taint(expr, taint, &[], &[], &[]))
            .flatten()
    }

    fn on_assign_pre(&self, assign: &ExprAssign, taint: &TaintScope, _loop_depth: usize) -> bool {
        expr_is_non_volatile_write_lhs(&assign.left, taint)
    }

    fn on_binary_pre(&self, bin: &ExprBinary, taint: &TaintScope, _loop_depth: usize) -> bool {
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
        ) && expr_is_non_volatile_write_lhs(&bin.left, taint)
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        if expr_call_last_ident_in(ec, NON_VOLATILE_WRITE_CALLS)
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
        if NON_VOLATILE_WRITE_CALLS.iter().any(|&c| mc.method == c)
            && !expr_is_len_call(&mc.receiver)
            && expr_referenced_taint(&mc.receiver, env.taint, &[], &[], &[])
                == Some(TaintKind::SecretSlice)
        {
            return true;
        }
        if mc.method == "for_each"
            && mc.args.len() == 1
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
        {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let param_kind = self.classify_taint(&mc.receiver, env.taint);
            let mut closure_taint = env.taint.push_scope();
            let mut closure_aux = env.aux.push_scope();
            for pat in &closure.inputs {
                bind_pat_taint(&mut closure_taint, pat, param_kind, &[]);
            }
            let mut closure_env = WalkEnv {
                taint: &mut closure_taint,
                aux: &mut closure_aux,
                loop_depth: env.loop_depth,
            };
            return walk_expr(self, &mut closure_env, &closure.body);
        }
        walk_expr(self, env, &mc.receiver) || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

pub(in crate::ast) fn block_has_non_volatile_write_to_buf(block: &Block, buf_param: &str) -> bool {
    let mut buf_locals: TaintScope = ScopeStack::new();
    let mut aux: ScopeStack<bool> = ScopeStack::new();
    buf_locals.bind(buf_param.to_string(), Some(TaintKind::SecretSlice));
    let mut policy = NonVolatileWritePolicy;
    let mut env = WalkEnv {
        taint: &mut buf_locals,
        aux: &mut aux,
        loop_depth: 0,
    };
    policy.walk_block(&mut env, block)
}
