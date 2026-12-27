//! محلّل تدفّق الأسرار إلى وسطاء الاستدعاءات (`SecretArgFlowAnalyzer`) ومحلّل الكتابات
//! غير المتطايرة (`NonVolatileWritePolicy`) فوق المحرّك الموحّد `ScopedExprWalker`.

use std::collections::HashMap;

use syn::{BinOp, Block, Expr, ExprBinary, ExprCall, ExprMethodCall};

use super::super::walker::{AstEvent, ScopeStack, any_in_block, any_in_expr};
use super::super::{ParsedSource, unwrap_transparent_expr};
use super::const_eval::{ConstBoolScope, block_has_non_volatile_ptr_access_in_unsafe_with_sig};
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, expr_call_last_ident_in,
    expr_is_len_call, expr_referenced_taint_must_with_len, expr_referenced_taint_strict_ptr,
    unwrap_expr_and_single_tail_block,
};
use super::reachability_loops::expr_is_statically_dead_option_or_result_combinator;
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
    preserve_len_taint: bool,
    seed_idents: &'a [&'a str],
    file_source: Option<&'a ParsedSource>,
    use_aliases: Option<&'a HashMap<String, Vec<String>>>,
    unsafe_depth: usize,
    matched_call_slots: Option<HashMap<usize, Vec<usize>>>,
}

pub(super) use super::const_eval::expr_is_statically_empty_range;

pub(super) fn expr_references_buf_or_len(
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

pub(super) fn loop_body_has_buf_bound_exit(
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
    fn expr_is_secret(
        &self,
        expr: &Expr,
        secret_locals: &TaintScope,
        const_bools: &ConstBoolScope,
    ) -> bool {
        if !self.preserve_len_taint && expr_is_len_call(expr) {
            return false;
        }
        if self.strict_pointer_provenance {
            return expr_referenced_taint_strict_ptr(
                expr,
                secret_locals,
                self.seed_idents,
                const_bools,
                self.file_source,
            ) == Some(TaintKind::SecretSlice);
        }
        expr_referenced_taint_must_with_len(
            expr,
            secret_locals,
            self.source_calls,
            self.source_fields,
            &[],
            const_bools,
            self.preserve_len_taint,
        ) == Some(TaintKind::SecretSlice)
    }

    fn expr_call_matches_targets(&self, ec: &ExprCall) -> bool {
        expr_call_last_ident_in(ec, self.target_calls)
            || self.use_aliases.is_some_and(|aliases| {
                matches!(
                    unwrap_transparent_expr(&ec.func),
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|seg| {
                        let name = crate::ast::ident_name(&seg.ident);
                        self.target_calls
                            .iter()
                            .any(|&target| crate::ast::alias_resolves_to(&name, target, aliases))
                    })
                )
            })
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

    fn prune_dead_branches(&self) -> bool {
        true
    }

    fn skip_unpolled_async(&self) -> bool {
        true
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        let empty = ConstBoolScope::default();
        self.expr_is_secret(expr, taint, &empty)
            .then_some(TaintKind::SecretSlice)
    }

    fn classify_taint_in(
        &self,
        expr: &Expr,
        taint: &TaintScope,
        const_bools: &ConstBoolScope,
    ) -> Option<TaintKind> {
        self.expr_is_secret(expr, taint, const_bools)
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
        env.with_child_scope(env.loop_depth, |inner_env| {
            self.unsafe_depth += 1;
            let hit = self.walk_block(inner_env, block);
            self.unsafe_depth -= 1;
            hit
        })
    }

    fn on_closure_body(&mut self, _env: &mut WalkEnv<'_>, _body: &Expr) -> bool {
        // إغلاق غير مستدعى لا يُنفَّذ فعليًا؛ لا نحتسب الاستدعاءات بداخله لتجنّب التحايل بالإغلاقات الوهمية
        false
    }

    fn on_binary_post(&self, bin: &ExprBinary, taint: &mut TaintScope, _loop_depth: usize) {
        let empty = ConstBoolScope::default();
        if matches!(
            bin.op,
            BinOp::BitOrAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
        ) && self.expr_is_secret(&bin.right, taint, &empty)
        {
            apply_assign_lhs_taint(taint, &bin.left, Some(TaintKind::SecretSlice));
        }
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        let loop_ok = !self.require_loop || env.loop_depth > 0;
        let unsafe_ok = !self.require_unsafe || self.unsafe_depth > 0;
        if loop_ok && unsafe_ok && self.expr_call_matches_targets(ec) {
            if self.matched_call_slots.is_some() {
                let mut slots = Vec::new();
                if self.first_arg_or_receiver_only {
                    if ec
                        .args
                        .first()
                        .is_some_and(|arg| self.expr_is_secret(arg, env.taint, env.const_bools))
                    {
                        slots.push(0);
                    }
                } else {
                    for (idx, arg) in ec.args.iter().enumerate() {
                        if self.expr_is_secret(arg, env.taint, env.const_bools) {
                            slots.push(idx);
                        }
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
                        .is_some_and(|arg| self.expr_is_secret(arg, env.taint, env.const_bools))
                } else {
                    ec.args
                        .iter()
                        .any(|arg| self.expr_is_secret(arg, env.taint, env.const_bools))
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
                        .and_then(|arg| self.classify_taint_in(arg, env.taint, env.const_bools))
                })
                .collect();
            return env.with_child_scope(env.loop_depth, |closure_env| {
                for (pat, arg_taint) in closure.inputs.iter().zip(arg_taints) {
                    bind_pat_taint(closure_env.taint, pat, arg_taint, self.source_fields);
                }
                self.walk_invoked_closure_body(closure_env, &closure.body)
            });
        }
        walk_expr(self, env, &ec.func) || ec.args.iter().any(|arg| walk_expr(self, env, arg))
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        let loop_ok = !self.require_loop || env.loop_depth > 0;
        let unsafe_ok = !self.require_unsafe || self.unsafe_depth > 0;
        if loop_ok
            && unsafe_ok
            && self
                .target_calls
                .iter()
                .any(|&c| crate::ast::ident_eq(&mc.method, c))
        {
            if self.matched_call_slots.is_some() {
                let mut slots = Vec::new();
                if self.expr_is_secret(&mc.receiver, env.taint, env.const_bools) {
                    slots.push(0);
                }
                if !self.first_arg_or_receiver_only {
                    for (idx, arg) in mc.args.iter().enumerate() {
                        if self.expr_is_secret(arg, env.taint, env.const_bools) {
                            slots.push(idx + 1);
                        }
                    }
                }
                if !slots.is_empty()
                    && let Some(map) = self.matched_call_slots.as_mut()
                {
                    map.insert(std::ptr::from_ref(mc) as usize, slots);
                }
            } else {
                let hit = if self.first_arg_or_receiver_only {
                    self.expr_is_secret(&mc.receiver, env.taint, env.const_bools)
                } else {
                    self.expr_is_secret(&mc.receiver, env.taint, env.const_bools)
                        || mc
                            .args
                            .iter()
                            .any(|arg| self.expr_is_secret(arg, env.taint, env.const_bools))
                };
                if hit {
                    return true;
                }
            }
        }
        if mc.method == "for_each"
            && mc.args.len() == 1
            && !expr_is_statically_empty_range(&mc.receiver)
            && (self.expr_is_secret(&mc.receiver, env.taint, env.const_bools)
                || (self.require_buf_bound_loop
                    && expr_references_buf_or_len(&mc.receiver, env.taint, env.aux)))
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
        {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let param_taint = self
                .expr_is_secret(&mc.receiver, env.taint, env.const_bools)
                .then_some(TaintKind::SecretSlice);
            return env.with_child_scope(env.loop_depth + 1, |closure_env| {
                for pat in &closure.inputs {
                    bind_pat_taint(closure_env.taint, pat, param_taint, self.source_fields);
                }
                self.walk_invoked_closure_body(closure_env, &closure.body)
            });
        }
        if mc.method == "try_fold"
            && mc.args.len() == 2
            && !expr_is_statically_empty_range(&mc.receiver)
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[1])
        {
            if walk_expr(self, env, &mc.receiver) || walk_expr(self, env, &mc.args[0]) {
                return true;
            }
            let init_taint = self.classify_taint_in(&mc.args[0], env.taint, env.const_bools);
            let item_taint = self.classify_taint_in(&mc.receiver, env.taint, env.const_bools);
            return env.with_child_scope(env.loop_depth + 1, |closure_env| {
                for (pat, taint) in closure.inputs.iter().zip([init_taint, item_taint]) {
                    bind_pat_taint(closure_env.taint, pat, taint, self.source_fields);
                }
                self.walk_invoked_closure_body(closure_env, &closure.body)
            });
        }
        if (mc.method == "and_then"
            || mc.method == "or_else"
            || mc.method == "unwrap_or_else"
            || mc.method == "ok_or_else")
            && mc.args.len() == 1
            && !expr_is_statically_dead_option_or_result_combinator(
                &mc.receiver,
                &mc.method.to_string(),
                0,
            )
            && let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&mc.args[0])
        {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let param_taint = (mc.method == "and_then")
                .then(|| self.classify_taint_in(&mc.receiver, env.taint, env.const_bools))
                .flatten();
            return env.with_child_scope(env.loop_depth, |closure_env| {
                for pat in &closure.inputs {
                    bind_pat_taint(closure_env.taint, pat, param_taint, self.source_fields);
                }
                self.walk_invoked_closure_body(closure_env, &closure.body)
            });
        }
        walk_expr(self, env, &mc.receiver) || mc.args.iter().any(|arg| walk_expr(self, env, arg))
    }
}

pub(in crate::ast) fn block_has_call_with_tainted_arg_with_len(
    block: &Block,
    target_calls: &[&str],
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    preserve_len_taint: bool,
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
        preserve_len_taint,
        seed_idents: &[],
        file_source: None,
        use_aliases: None,
        unsafe_depth: 0,
        matched_call_slots: None,
    };
    let mut const_bools = ConstBoolScope::for_block(block);
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut len_locals,
        const_bools: &mut const_bools,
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
    block_has_call_with_tainted_arg_with_len(
        block,
        target_calls,
        &[],
        source_calls,
        source_fields,
        false,
    )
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
    block_has_unsafe_call_with_all_tainted_args_in_source(
        block,
        None,
        target_calls,
        required_seed_groups,
    )
}

pub(in crate::ast) fn block_has_unsafe_call_with_all_tainted_args_in_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    target_calls: &[&str],
    required_seed_groups: &[&[&str]],
) -> bool {
    block_has_unsafe_call_with_all_tainted_args_in_source_with_sig(
        block,
        None,
        file_source,
        target_calls,
        required_seed_groups,
    )
}

pub(in crate::ast) fn block_has_unsafe_call_with_all_tainted_args_in_source_with_sig(
    block: &Block,
    sig: Option<&syn::Signature>,
    file_source: Option<&ParsedSource>,
    target_calls: &[&str],
    required_seed_groups: &[&[&str]],
) -> bool {
    if required_seed_groups.is_empty() || required_seed_groups.iter().any(|g| g.is_empty()) {
        return false;
    }
    if block_has_non_volatile_ptr_access_in_unsafe_with_sig(block, false, sig, file_source) {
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
            first_arg_or_receiver_only: group_idx == 0,
            require_unsafe: true,
            strict_pointer_provenance: group_idx == 0,
            preserve_len_taint: false,
            seed_idents: seeds,
            file_source,
            use_aliases: file_source.map(ParsedSource::use_aliases),
            unsafe_depth: 0,
            matched_call_slots: Some(HashMap::new()),
        };
        let mut const_bools = ConstBoolScope::for_block(block);
        let mut env = WalkEnv {
            taint: &mut secret_locals,
            aux: &mut len_locals,
            const_bools: &mut const_bools,
            loop_depth: 0,
        };
        let _ = analyzer.walk_block(&mut env, block);
        let mut group_hits = analyzer.matched_call_slots.unwrap_or_default();
        if group_idx == 0 {
            for (call_ptr, slots) in group_hits {
                candidates.insert(call_ptr, vec![slots]);
            }
        } else {
            candidates.retain(|call_ptr, all_slots| {
                if let Some(slots) = group_hits.remove(call_ptr) {
                    all_slots.push(slots);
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
