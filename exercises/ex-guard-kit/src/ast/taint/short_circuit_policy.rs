//! تنفيذ `ScopedExprPolicy` ونقاط الدخول لتحليل المقارنات قصيرة الدائرة.

use std::collections::HashMap;

use syn::{
    AngleBracketedGenericArguments, BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall,
    ExprIndex, ExprMethodCall, ExprPath, ExprTry, GenericArgument, Item, LocalInit, PathArguments,
    Type,
};

use super::super::ParsedSource;
use super::super::ident_matches_with_aliases;
use super::super::macro_index::MacroIndex;
use super::super::walker::{ScopeStack, expr_contains_ident};
use super::const_eval::ConstBoolScope;
use super::expr_taint::{
    TaintKind, TaintScope, apply_assign_lhs_taint, bind_pat_taint, expr_call_last_ident_in,
    expr_contains_bitwise_accum_op, expr_is_black_box_bitwise_zero_cmp, expr_target_plain_ident,
    is_short_circuit_method_ident, unwrap_expr_and_single_tail_block,
};
use super::expr_taint_tables::{MAP_COLLECTION_TYPES, MAP_SINK_METHODS};
use super::short_circuit::TaintAnalyzer;
use super::short_circuit_helpers::{
    item_has_short_circuit, same_file_helper_has_short_circuit, walk_block_with_closures,
};
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr};

fn ident_is_map_collection(
    ident: &proc_macro2::Ident,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    MAP_COLLECTION_TYPES.iter().any(|&ty| match aliases {
        Some(map) => ident_matches_with_aliases(ident, ty, map),
        None => ident == ty,
    })
}

fn type_mentions_map_collection(ty: &Type, aliases: Option<&HashMap<String, Vec<String>>>) -> bool {
    match ty {
        Type::Path(tp) => {
            tp.qself
                .as_ref()
                .is_some_and(|q| type_mentions_map_collection(&q.ty, aliases))
                || tp.path.segments.iter().any(|seg| {
                    ident_is_map_collection(&seg.ident, aliases)
                        || match &seg.arguments {
                            PathArguments::AngleBracketed(ab) => {
                                turbofish_mentions_map_collection(ab, aliases)
                            }
                            _ => false,
                        }
                })
        }
        Type::Reference(r) => type_mentions_map_collection(&r.elem, aliases),
        Type::Paren(p) => type_mentions_map_collection(&p.elem, aliases),
        Type::Group(g) => type_mentions_map_collection(&g.elem, aliases),
        Type::Array(a) => type_mentions_map_collection(&a.elem, aliases),
        Type::Slice(s) => type_mentions_map_collection(&s.elem, aliases),
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|elem| type_mentions_map_collection(elem, aliases)),
        _ => false,
    }
}

fn turbofish_mentions_map_collection(
    ab: &AngleBracketedGenericArguments,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    ab.args.iter().any(|arg| match arg {
        GenericArgument::Type(ty) => type_mentions_map_collection(ty, aliases),
        _ => false,
    })
}

fn path_targets_map_collection(
    ep: &ExprPath,
    aliases: Option<&HashMap<String, Vec<String>>>,
) -> bool {
    ep.qself
        .as_ref()
        .is_some_and(|q| type_mentions_map_collection(&q.ty, aliases))
        || ep.path.segments.iter().any(|seg| {
            ident_is_map_collection(&seg.ident, aliases)
                || match &seg.arguments {
                    PathArguments::AngleBracketed(ab) => {
                        turbofish_mentions_map_collection(ab, aliases)
                    }
                    _ => false,
                }
        })
}

impl ScopedExprPolicy for TaintAnalyzer<'_> {
    fn source_fields(&self) -> &[&str] {
        self.source_fields
    }

    fn closure_param_source_fields(&self) -> &[&str] {
        self.source_fields
    }

    fn tracks_aux(&self) -> bool {
        true
    }

    fn prune_dead_branches(&self) -> bool {
        self.prune_dead_branches
    }

    fn macro_index(&self) -> Option<&MacroIndex> {
        self.file_source.map(ParsedSource::macro_index)
    }

    fn classify_taint(&self, expr: &Expr, taint: &TaintScope) -> Option<TaintKind> {
        self.classify_expr(expr, taint)
    }

    fn classify_taint_in(
        &self,
        expr: &Expr,
        taint: &TaintScope,
        const_bools: &ConstBoolScope,
    ) -> Option<TaintKind> {
        self.classify_expr_in(expr, taint, const_bools)
    }

    fn classify_aux(&self, expr: &Expr, _taint: &TaintScope, aux: &ScopeStack<bool>) -> bool {
        self.expr_contains_short_circuit_fn_target(expr, aux)
    }

    fn classify_assign_rhs(
        &self,
        assign: &ExprAssign,
        taint: &TaintScope,
        loop_depth: usize,
    ) -> Option<TaintKind> {
        if loop_depth > 0
            && let Some(lhs_id) = expr_target_plain_ident(&assign.left)
            && expr_contains_bitwise_accum_op(&assign.right)
            && expr_contains_ident(&assign.right, &lhs_id.to_string())
            && self.expr_references_taint(&assign.right, taint)
        {
            Some(TaintKind::BitwiseAccumulator)
        } else {
            self.classify_expr(&assign.right, taint)
        }
    }

    fn walk_block(&mut self, env: &mut WalkEnv<'_>, block: &Block) -> bool {
        walk_block_with_closures(self, env, block)
    }

    fn on_local_diverge(&self, init: &LocalInit, taint: &TaintScope) -> bool {
        self.expr_references_taint(&init.expr, taint)
    }

    fn on_item(&mut self, env: &mut WalkEnv<'_>, item: &Item) -> bool {
        item_has_short_circuit(self, env, item)
    }

    fn on_if_cond(&self, cond: &Expr, taint: &TaintScope, loop_depth: usize) -> bool {
        Self::is_disallowed_taint(self.expr_referenced_taint_kind(cond, taint), loop_depth)
    }

    fn on_match_scrutinee(&self, expr: &Expr, taint: &TaintScope, loop_depth: usize) -> bool {
        Self::is_disallowed_taint(self.expr_referenced_taint_kind(expr, taint), loop_depth)
    }

    fn on_match_guard(&self, guard: &Expr, taint: &TaintScope, loop_depth: usize) -> bool {
        Self::is_disallowed_taint(self.expr_referenced_taint_kind(guard, taint), loop_depth)
    }

    fn on_while_cond(&self, cond: &Expr, taint: &TaintScope, _loop_depth: usize) -> bool {
        self.expr_references_taint(cond, taint)
    }

    fn on_for_iter(&self, iter: &Expr, taint: &TaintScope, _loop_depth: usize) -> bool {
        self.expr_has_tainted_range(iter, taint)
    }

    fn on_binary_pre(&self, bin: &ExprBinary, taint: &TaintScope, loop_depth: usize) -> bool {
        if !matches!(
            bin.op,
            BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
        ) {
            return false;
        }
        if let Some(inner) = expr_is_black_box_bitwise_zero_cmp(bin) {
            let kind = self
                .classify_expr(inner, taint)
                .map(|_| TaintKind::BitwiseAccumulator);
            return Self::is_disallowed_taint(kind, loop_depth);
        }
        Self::is_disallowed_taint(self.classify_expr(&bin.left, taint), loop_depth)
            || Self::is_disallowed_taint(self.classify_expr(&bin.right, taint), loop_depth)
    }

    fn on_binary_post(&self, bin: &ExprBinary, taint: &mut TaintScope, loop_depth: usize) {
        if matches!(bin.op, BinOp::BitOrAssign(_) | BinOp::BitXorAssign(_))
            && self.classify_expr(&bin.right, taint).is_some()
        {
            let kind = if loop_depth > 0 {
                TaintKind::BitwiseAccumulator
            } else {
                TaintKind::SecretSlice
            };
            apply_assign_lhs_taint(taint, &bin.left, Some(kind));
        } else if matches!(bin.op, BinOp::BitAndAssign(_))
            && self.classify_expr(&bin.right, taint).is_some()
        {
            apply_assign_lhs_taint(taint, &bin.left, Some(TaintKind::SecretSlice));
        }
    }

    fn on_call(&mut self, env: &mut WalkEnv<'_>, ec: &ExprCall) -> bool {
        if self.expr_is_short_circuit_fn_target(&ec.func, env.aux)
            && ec.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, env.taint), env.loop_depth)
            })
        {
            return true;
        }
        if expr_call_last_ident_in(ec, MAP_SINK_METHODS) {
            let is_collection_ctor_or_collect =
                expr_call_last_ident_in(ec, &["from", "from_iter", "collect"]);
            if is_collection_ctor_or_collect {
                if let Expr::Path(ep) = unwrap_expr_and_single_tail_block(&ec.func)
                    && path_targets_map_collection(ep, self.use_aliases())
                    && ec.args.iter().any(|arg| {
                        Self::is_disallowed_taint(
                            self.classify_expr(arg, env.taint),
                            env.loop_depth,
                        )
                    })
                {
                    return true;
                }
            } else if (ec.args.len() >= 2
                && Self::is_disallowed_taint(
                    self.classify_expr(&ec.args[1], env.taint),
                    env.loop_depth,
                ))
                || (matches!(
                    unwrap_expr_and_single_tail_block(&ec.func),
                    Expr::Path(ep) if path_targets_map_collection(ep, self.use_aliases())
                ) && ec.args.iter().any(|arg| {
                    Self::is_disallowed_taint(self.classify_expr(arg, env.taint), env.loop_depth)
                }))
            {
                return true;
            }
        }
        if expr_call_last_ident_in(ec, &["fold", "rfold"]) && ec.args.len() == 3 {
            if walk_expr(self, env, &ec.args[0]) || walk_expr(self, env, &ec.args[1]) {
                return true;
            }
            let iter_kind = self.classify_expr(&ec.args[0], env.taint);
            return self.check_iter_closure_body(env, &ec.args[2], iter_kind, true);
        }
        if expr_call_last_ident_in(ec, &["reduce"]) && ec.args.len() == 2 {
            if walk_expr(self, env, &ec.args[0]) {
                return true;
            }
            let iter_kind = self.classify_expr(&ec.args[0], env.taint);
            return self.check_iter_closure_body(env, &ec.args[1], iter_kind, true);
        }
        if expr_call_last_ident_in(ec, &["for_each"]) && ec.args.len() == 2 {
            if walk_expr(self, env, &ec.args[0]) {
                return true;
            }
            let iter_kind = self.classify_expr(&ec.args[0], env.taint);
            return self.check_iter_closure_body(env, &ec.args[1], iter_kind, false);
        }
        if let Expr::Closure(closure) = unwrap_expr_and_single_tail_block(&ec.func) {
            for arg in &ec.args {
                if walk_expr(self, env, arg) {
                    return true;
                }
            }
            let arg_kinds: Vec<Option<TaintKind>> = ec
                .args
                .iter()
                .map(|arg| self.classify_expr(arg, env.taint))
                .collect();
            return env.with_child_scope(env.loop_depth, |closure_env| {
                for (idx, pat) in closure.inputs.iter().enumerate() {
                    let kind = arg_kinds.get(idx).copied().flatten();
                    bind_pat_taint(closure_env.taint, pat, kind, self.source_fields);
                }
                walk_expr(self, closure_env, &closure.body)
            });
        }
        if walk_expr(self, env, &ec.func) {
            return true;
        }
        let any_tainted_arg_kind = ec
            .args
            .iter()
            .filter(|arg| !matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_)))
            .find_map(|arg| self.classify_expr(arg, env.taint));
        for arg in &ec.args {
            let hit = if matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_)) {
                self.check_iter_closure_body(env, arg, any_tainted_arg_kind, false)
            } else {
                walk_expr(self, env, arg)
            };
            if hit {
                return true;
            }
        }
        if let Expr::Path(ep) = unwrap_expr_and_single_tail_block(&ec.func)
            && let Some(callee_seg) = ep.path.segments.last()
        {
            let arg_taints: Vec<bool> = ec
                .args
                .iter()
                .map(|arg| self.expr_references_taint(arg, env.taint))
                .collect();
            if same_file_helper_has_short_circuit(
                self,
                &callee_seg.ident.to_string(),
                false,
                &arg_taints,
            ) {
                return true;
            }
        }
        false
    }

    fn on_method_call(&mut self, env: &mut WalkEnv<'_>, mc: &ExprMethodCall) -> bool {
        let is_public_str_prefix_strip = mc.method == "strip_prefix"
            && mc.args.len() == 1
            && matches!(
                unwrap_expr_and_single_tail_block(&mc.args[0]),
                Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(_),
                    ..
                })
            );
        if is_short_circuit_method_ident(&mc.method)
            && !is_public_str_prefix_strip
            && (Self::is_disallowed_taint(
                self.classify_expr(&mc.receiver, env.taint),
                env.loop_depth,
            ) || mc.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, env.taint), env.loop_depth)
            }))
        {
            return true;
        }
        if mc.method == "collect" {
            if mc
                .turbofish
                .as_ref()
                .is_some_and(|tf| turbofish_mentions_map_collection(tf, self.use_aliases()))
                && Self::is_disallowed_taint(
                    self.classify_expr(&mc.receiver, env.taint),
                    env.loop_depth,
                )
            {
                return true;
            }
        } else if MAP_SINK_METHODS.iter().any(|&m| mc.method == m)
            && mc.method != "from"
            && mc.method != "from_iter"
            && mc.args.iter().any(|arg| {
                Self::is_disallowed_taint(self.classify_expr(arg, env.taint), env.loop_depth)
            })
        {
            return true;
        }
        if (mc.method == "fold" || mc.method == "rfold") && mc.args.len() == 2 {
            if walk_expr(self, env, &mc.receiver) || walk_expr(self, env, &mc.args[0]) {
                return true;
            }
            let iter_kind = self.classify_expr(&mc.receiver, env.taint);
            return self.check_iter_closure_body(env, &mc.args[1], iter_kind, true);
        }
        if mc.method == "reduce" && mc.args.len() == 1 {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let iter_kind = self.classify_expr(&mc.receiver, env.taint);
            return self.check_iter_closure_body(env, &mc.args[0], iter_kind, true);
        }
        if mc.method == "for_each" && mc.args.len() == 1 {
            if walk_expr(self, env, &mc.receiver) {
                return true;
            }
            let iter_kind = self.classify_expr(&mc.receiver, env.taint);
            return self.check_iter_closure_body(env, &mc.args[0], iter_kind, false);
        }
        if walk_expr(self, env, &mc.receiver) {
            return true;
        }
        let receiver_kind = self.classify_expr(&mc.receiver, env.taint);
        for arg in &mc.args {
            let hit = if matches!(unwrap_expr_and_single_tail_block(arg), Expr::Closure(_)) {
                self.check_iter_closure_body(env, arg, receiver_kind, false)
            } else {
                walk_expr(self, env, arg)
            };
            if hit {
                return true;
            }
        }
        let receiver_tainted = self.expr_references_taint(&mc.receiver, env.taint);
        let arg_taints: Vec<bool> = mc
            .args
            .iter()
            .map(|arg| self.expr_references_taint(arg, env.taint))
            .collect();
        same_file_helper_has_short_circuit(
            self,
            &mc.method.to_string(),
            receiver_tainted,
            &arg_taints,
        )
    }

    fn on_try_pre(&self, et: &ExprTry, taint: &TaintScope, loop_depth: usize) -> bool {
        loop_depth > 0 && self.expr_references_taint(&et.expr, taint)
    }

    fn on_index_pre(&self, ei: &ExprIndex, taint: &TaintScope, _loop_depth: usize) -> bool {
        self.expr_references_taint(&ei.index, taint)
    }
}

fn run_short_circuit_taint_analysis(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
    prune_dead_branches: bool,
) -> bool {
    let mut secret_locals: TaintScope = ScopeStack::new();
    for &ident in seed_idents {
        secret_locals.bind(ident.to_string(), Some(TaintKind::SecretSlice));
    }
    let mut short_circuit_fns: ScopeStack<bool> = ScopeStack::new();
    let mut analyzer = TaintAnalyzer::new(
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
        file_source,
        block,
    );
    analyzer.prune_dead_branches = prune_dead_branches;
    let mut const_bools = ConstBoolScope::for_block(block);
    let mut env = WalkEnv {
        taint: &mut secret_locals,
        aux: &mut short_circuit_fns,
        const_bools: &mut const_bools,
        loop_depth: 0,
    };
    analyzer.walk_block(&mut env, block)
}

pub fn has_short_circuit_on_tainted_bindings_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    run_short_circuit_taint_analysis(
        block,
        file_source,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
        false,
    )
}

pub fn has_reachable_short_circuit_on_tainted_bindings_with_source(
    block: &Block,
    file_source: Option<&ParsedSource>,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    run_short_circuit_taint_analysis(
        block,
        file_source,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
        true,
    )
}

pub(in crate::ast) fn has_short_circuit_on_tainted_bindings(
    block: &Block,
    seed_idents: &[&str],
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings_with_source(
        block,
        None,
        seed_idents,
        source_calls,
        source_fields,
        safe_ct_calls,
    )
}

pub(in crate::ast) fn has_short_circuit_on_secret_bindings(
    block: &Block,
    source_calls: &[&str],
    source_fields: &[&str],
    safe_ct_calls: &[&str],
) -> bool {
    has_short_circuit_on_tainted_bindings(block, &[], source_calls, source_fields, safe_ct_calls)
}
