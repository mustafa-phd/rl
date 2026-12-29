//! اجتياز استدعاءات الدوال والأساليب والدوال المساعدة داخل نفس الملف في محلّل التراكم البتّي الموضعي.

use syn::{Expr, FnArg};

use super::positional_ct::{walk_block_for_accum, walk_expr_for_accum};
use super::positional_ct_helpers::{
    AccumContext, BITWISE_ASSIGN_METHODS, BITWISE_VALUE_METHODS, ELEM_ITER_METHODS,
    FOLD_ITER_METHODS, MAX_HELPER_DEPTH, TaintScopes, expr_is_live_target,
    expr_is_statically_empty_iterable, expr_is_tainted, path_resolves_to_ct_cmp,
};
use super::unwrap_transparent_expr;
use crate::ast::{ConstBoolScope, ParsedSource, collect_alias_candidates, ident_name};

pub(super) fn walk_method_call_for_accum(
    mc: &syn::ExprMethodCall,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    let method = ident_name(&mc.method);
    let touches_taint =
        expr_is_tainted(&mc.receiver, scopes) || mc.args.iter().any(|a| expr_is_tainted(a, scopes));
    if ctx.loop_depth > 0 && touches_taint {
        if BITWISE_ASSIGN_METHODS.contains(&method.as_str()) && expr_is_live_target(&mc.receiver) {
            return true;
        }
        if BITWISE_VALUE_METHODS.contains(&method.as_str()) && ctx.live_binding {
            return true;
        }
    }
    if walk_expr_for_accum(&mc.receiver, scopes, const_bools, ctx) {
        return true;
    }
    let recv_tainted = expr_is_tainted(&mc.receiver, scopes);
    let is_fold = FOLD_ITER_METHODS.contains(&method.as_str());
    let is_elem = ELEM_ITER_METHODS.contains(&method.as_str());

    if (is_fold || is_elem) && expr_is_statically_empty_iterable(&mc.receiver, const_bools) {
        return false;
    }

    for (idx, arg) in mc.args.iter().enumerate() {
        if let Expr::Closure(cl) = unwrap_transparent_expr(arg)
            && (is_fold || is_elem)
        {
            let hit = scopes.in_scope(|scopes| {
                if is_fold && idx == 1 {
                    let init_tainted = mc
                        .args
                        .first()
                        .is_some_and(|init| expr_is_tainted(init, scopes));
                    for (p_idx, p) in cl.inputs.iter().enumerate() {
                        scopes.bind_pat(
                            p,
                            if p_idx == 0 {
                                init_tainted
                            } else {
                                recv_tainted
                            },
                        );
                    }
                } else {
                    for p in &cl.inputs {
                        scopes.bind_pat(p, recv_tainted);
                    }
                }
                let prev_live = ctx.live_binding;
                ctx.loop_depth += 1;
                if method == "for_each" || method == "try_for_each" {
                    ctx.live_binding = false;
                }
                let hit = walk_expr_for_accum(&cl.body, scopes, const_bools, ctx);
                ctx.loop_depth -= 1;
                ctx.live_binding = prev_live;
                hit
            });
            if hit {
                return true;
            }
        } else if walk_expr_for_accum(arg, scopes, const_bools, ctx) {
            return true;
        }
    }

    if method == "constant_time_eq"
        && ctx.live_binding
        && touches_taint
        && ctx.source.is_none_or(|s| s.fn_bodies(&method).is_empty())
    {
        return true;
    }
    let arg_taints: Vec<bool> = mc.args.iter().map(|a| expr_is_tainted(a, scopes)).collect();
    walk_helper_for_accum(&method, recv_tainted, &arg_taints, ctx)
}

pub(super) fn walk_call_for_accum(
    ec: &syn::ExprCall,
    scopes: &mut TaintScopes,
    const_bools: &mut ConstBoolScope,
    ctx: &mut AccumContext<'_>,
) -> bool {
    if let Expr::Path(ep) = unwrap_transparent_expr(&ec.func)
        && let Some(seg) = ep.path.segments.last()
    {
        let callee_name = ident_name(&seg.ident);
        let any_arg_tainted = ec.args.iter().any(|a| expr_is_tainted(a, scopes));
        if ctx.loop_depth > 0 && any_arg_tainted {
            if BITWISE_ASSIGN_METHODS.contains(&callee_name.as_str())
                && ec.args.first().is_some_and(expr_is_live_target)
            {
                return true;
            }
            if BITWISE_VALUE_METHODS.contains(&callee_name.as_str()) && ctx.live_binding {
                return true;
            }
        }
        if any_arg_tainted {
            let arg_taints: Vec<bool> =
                ec.args.iter().map(|a| expr_is_tainted(a, scopes)).collect();
            if walk_helper_for_accum(&callee_name, false, &arg_taints, ctx) {
                return true;
            }
            if path_resolves_to_ct_cmp(ep, ctx.source)
                && ctx.live_binding
                && !same_file_defines_helper(&callee_name, ctx.source)
            {
                return true;
            }
        }
    }
    if let Expr::Closure(cl) = unwrap_transparent_expr(&ec.func) {
        let arg_taints: Vec<bool> = ec.args.iter().map(|a| expr_is_tainted(a, scopes)).collect();
        if ec
            .args
            .iter()
            .any(|a| walk_expr_for_accum(a, scopes, const_bools, ctx))
        {
            return true;
        }
        return scopes.in_scope(|scopes| {
            for (p, &t) in cl.inputs.iter().zip(arg_taints.iter()) {
                scopes.bind_pat(p, t);
            }
            walk_expr_for_accum(&cl.body, scopes, const_bools, ctx)
        });
    }
    walk_expr_for_accum(&ec.func, scopes, const_bools, ctx)
        || ec
            .args
            .iter()
            .any(|a| walk_expr_for_accum(a, scopes, const_bools, ctx))
}

fn same_file_defines_helper(callee_name: &str, source: Option<&ParsedSource>) -> bool {
    let Some(parsed) = source else {
        return false;
    };
    collect_alias_candidates(callee_name, parsed.use_aliases())
        .into_iter()
        .any(|cand| !parsed.fn_bodies(cand).is_empty())
}

fn walk_helper_for_accum(
    callee_name: &str,
    receiver_tainted: bool,
    arg_taints: &[bool],
    ctx: &mut AccumContext<'_>,
) -> bool {
    let Some(parsed) = ctx.source else {
        return false;
    };
    if ctx.helper_depth >= MAX_HELPER_DEPTH {
        return false;
    }
    if !receiver_tainted && !arg_taints.iter().any(|&t| t) {
        return false;
    }

    let candidate_names = collect_alias_candidates(callee_name, parsed.use_aliases());
    for candidate in candidate_names {
        for helper_body in parsed.fn_bodies(candidate) {
            let block_id = std::ptr::from_ref(helper_body.block) as usize;
            if !ctx.visited.insert(block_id) {
                continue;
            }
            let mut helper_scopes = TaintScopes::new_many(&[]);
            if let Some(sig) = helper_body.sig {
                let mut arg_idx = 0usize;
                for input in &sig.inputs {
                    match input {
                        FnArg::Receiver(_) => {
                            let tainted = if receiver_tainted {
                                true
                            } else {
                                let t = arg_taints.get(arg_idx).copied().unwrap_or(false);
                                arg_idx += 1;
                                t
                            };
                            if tainted {
                                helper_scopes.set("self".to_string(), true);
                            }
                        }
                        FnArg::Typed(pat_ty) => {
                            let tainted = arg_taints.get(arg_idx).copied().unwrap_or(false);
                            arg_idx += 1;
                            helper_scopes.bind_pat(&pat_ty.pat, tainted);
                        }
                    }
                }
            }
            let prev_loop_depth = ctx.loop_depth;
            let prev_live = ctx.live_binding;
            ctx.helper_depth += 1;
            ctx.loop_depth = 0;
            let mut helper_bools = ConstBoolScope::for_block(helper_body.block);
            let hit = walk_block_for_accum(
                helper_body.block,
                &mut helper_scopes,
                &mut helper_bools,
                ctx,
            );
            ctx.helper_depth -= 1;
            ctx.loop_depth = prev_loop_depth;
            ctx.live_binding = prev_live;
            ctx.visited.remove(&block_id);
            if hit {
                return true;
            }
        }
    }
    false
}
