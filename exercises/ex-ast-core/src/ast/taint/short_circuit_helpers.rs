//! مساعدات محلّل المقارنات قصيرة الدائرة: تتبّع الإغلاقات المحلية (`ClosureCallScanner`)،
//! وفحص العناصر الداخلية (`item_has_short_circuit`) والدوال المساعدة في نفس الملف.

use std::collections::HashSet;

use syn::{Block, Expr, Item, Stmt};

use super::super::walker::{AstEvent, ScopeStack, WalkAction, walk_expr_prunable};
use super::super::{collect_pat_idents, unwrap_transparent_expr};
use super::const_eval::ConstBoolScope;
use super::expr_taint::{
    MAX_HELPER_DEPTH, TaintKind, TaintScope, bind_pat_taint, collect_assign_lhs_idents,
    collect_expr_closures,
};
use super::short_circuit::TaintAnalyzer;
use super::walker::{ScopedExprPolicy, WalkEnv, walk_expr, walk_macro_tokens_scoped, walk_stmt};

pub(super) fn walk_block_with_closures(
    analyzer: &mut TaintAnalyzer<'_>,
    env: &mut WalkEnv<'_>,
    block: &Block,
) -> bool {
    let mut local_closures: Vec<(Vec<String>, Vec<&syn::ExprClosure>)> = Vec::new();
    for stmt in &block.stmts {
        if walk_stmt(analyzer, env, stmt) {
            return true;
        }
        if !local_closures.is_empty()
            && stmt_invokes_local_closure_with_taint(analyzer, env, stmt, &mut local_closures)
        {
            return true;
        }
        match stmt {
            Stmt::Local(local) => {
                let mut extracted = Vec::new();
                if let Some(init) = &local.init {
                    collect_expr_closures(&init.expr, &local_closures, &mut extracted);
                }
                let mut bound_names = Vec::new();
                collect_pat_idents(&local.pat, &mut bound_names);
                if !bound_names.is_empty() {
                    local_closures.push((bound_names, extracted));
                }
            }
            Stmt::Expr(expr, _) => {
                if let Expr::Assign(assign) = unwrap_transparent_expr(expr) {
                    let mut extracted = Vec::new();
                    collect_expr_closures(&assign.right, &local_closures, &mut extracted);
                    let mut lhs_names = Vec::new();
                    collect_assign_lhs_idents(&assign.left, &mut lhs_names);
                    if !lhs_names.is_empty() {
                        local_closures.push((lhs_names, extracted));
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn stmt_invokes_local_closure_with_taint<'ast>(
    analyzer: &mut TaintAnalyzer<'_>,
    env: &mut WalkEnv<'_>,
    stmt: &'ast Stmt,
    local_closures: &mut Vec<(Vec<String>, Vec<&'ast syn::ExprClosure>)>,
) -> bool {
    fn scan_expr<'a>(
        analyzer: &mut TaintAnalyzer<'_>,
        env: &mut WalkEnv<'_>,
        expr: &'a Expr,
        closures: &[(Vec<String>, Vec<&'a syn::ExprClosure>)],
    ) -> bool {
        let mut hit = false;
        let _ = walk_expr_prunable(expr, false, |ev, _| {
            if hit {
                return WalkAction::Break;
            }
            match ev {
                AstEvent::Block(block) => {
                    let mut scoped: Vec<(Vec<String>, Vec<&syn::ExprClosure>)> = closures.to_vec();
                    for stmt in &block.stmts {
                        match stmt {
                            Stmt::Local(local) => {
                                if let Some(init) = &local.init {
                                    if scan_expr(analyzer, env, &init.expr, &scoped) {
                                        hit = true;
                                        break;
                                    }
                                    if let Some((_, diverge)) = &init.diverge
                                        && scan_expr(analyzer, env, diverge, &scoped)
                                    {
                                        hit = true;
                                        break;
                                    }
                                }
                                let mut extracted = Vec::new();
                                if let Some(init) = &local.init {
                                    collect_expr_closures(&init.expr, &scoped, &mut extracted);
                                }
                                let mut bound_names = Vec::new();
                                collect_pat_idents(&local.pat, &mut bound_names);
                                if !bound_names.is_empty() {
                                    scoped.push((bound_names, extracted));
                                }
                            }
                            Stmt::Expr(e, _) => {
                                if scan_expr(analyzer, env, e, &scoped) {
                                    hit = true;
                                    break;
                                }
                                if let Expr::Assign(assign) = unwrap_transparent_expr(e) {
                                    let mut extracted = Vec::new();
                                    collect_expr_closures(&assign.right, &scoped, &mut extracted);
                                    let mut lhs_names = Vec::new();
                                    collect_assign_lhs_idents(&assign.left, &mut lhs_names);
                                    if !lhs_names.is_empty() {
                                        scoped.push((lhs_names, extracted));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    return if hit {
                        WalkAction::Break
                    } else {
                        WalkAction::SkipChildren
                    };
                }
                AstEvent::ExprCall(ec) => {
                    let mut candidate_closures = Vec::new();
                    collect_expr_closures(&ec.func, closures, &mut candidate_closures);
                    if !candidate_closures.is_empty() {
                        let arg_kinds: Vec<Option<TaintKind>> = ec
                            .args
                            .iter()
                            .map(|arg| analyzer.classify_expr(arg, env.taint))
                            .collect();
                        if arg_kinds.iter().any(Option::is_some) {
                            let mut seen_ptrs = HashSet::new();
                            for closure in candidate_closures {
                                let ptr = std::ptr::from_ref(closure) as usize;
                                if !seen_ptrs.insert(ptr) {
                                    continue;
                                }
                                let hit_closure = env.with_child_scope(env.loop_depth, |c_env| {
                                    for (idx, pat) in closure.inputs.iter().enumerate() {
                                        let kind = arg_kinds.get(idx).copied().flatten();
                                        bind_pat_taint(
                                            c_env.taint,
                                            pat,
                                            kind,
                                            analyzer.source_fields,
                                        );
                                    }
                                    walk_expr(analyzer, c_env, &closure.body)
                                });
                                if hit_closure {
                                    hit = true;
                                    return WalkAction::Break;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            WalkAction::Continue
        });
        hit
    }

    match stmt {
        Stmt::Local(local) => local.init.as_ref().is_some_and(|init| {
            scan_expr(analyzer, env, &init.expr, local_closures)
                || init
                    .diverge
                    .as_ref()
                    .is_some_and(|(_, diverge)| scan_expr(analyzer, env, diverge, local_closures))
        }),
        Stmt::Expr(expr, _) => scan_expr(analyzer, env, expr, local_closures),
        _ => false,
    }
}

fn check_nested_fn_block(
    analyzer: &mut TaintAnalyzer<'_>,
    env: &mut WalkEnv<'_>,
    sig: &syn::Signature,
    block: &Block,
) -> bool {
    env.with_child_scope(env.loop_depth, |fn_env| {
        for input in &sig.inputs {
            match input {
                syn::FnArg::Receiver(_) => {
                    fn_env
                        .taint
                        .bind("self".to_string(), Some(TaintKind::SecretSlice));
                }
                syn::FnArg::Typed(pat_ty) => {
                    bind_pat_taint(
                        fn_env.taint,
                        &pat_ty.pat,
                        Some(TaintKind::SecretSlice),
                        analyzer.source_fields,
                    );
                }
            }
        }
        analyzer.walk_block(fn_env, block)
    })
}

pub(super) fn item_has_short_circuit(
    analyzer: &mut TaintAnalyzer<'_>,
    env: &mut WalkEnv<'_>,
    item: &Item,
) -> bool {
    match item {
        Item::Fn(item_fn) => check_nested_fn_block(analyzer, env, &item_fn.sig, &item_fn.block),
        Item::Impl(item_impl) => {
            for impl_item in &item_impl.items {
                match impl_item {
                    syn::ImplItem::Fn(method) => {
                        if check_nested_fn_block(analyzer, env, &method.sig, &method.block) {
                            return true;
                        }
                    }
                    syn::ImplItem::Macro(m) if walk_macro_tokens_scoped(analyzer, env, &m.mac) => {
                        return true;
                    }
                    _ => {}
                }
            }
            false
        }
        Item::Mod(item_mod) => {
            if let Some((_, sub_items)) = &item_mod.content {
                for sub_item in sub_items {
                    if item_has_short_circuit(analyzer, env, sub_item) {
                        return true;
                    }
                }
            }
            false
        }
        Item::Trait(item_trait) => {
            for trait_item in &item_trait.items {
                match trait_item {
                    syn::TraitItem::Fn(method) => {
                        if let Some(default_block) = &method.default
                            && check_nested_fn_block(analyzer, env, &method.sig, default_block)
                        {
                            return true;
                        }
                    }
                    syn::TraitItem::Macro(m) if walk_macro_tokens_scoped(analyzer, env, &m.mac) => {
                        return true;
                    }
                    _ => {}
                }
            }
            false
        }
        Item::Macro(item_macro) => walk_macro_tokens_scoped(analyzer, env, &item_macro.mac),
        _ => false,
    }
}

pub(super) fn same_file_helper_has_short_circuit(
    analyzer: &mut TaintAnalyzer<'_>,
    callee_name: &str,
    receiver_tainted: bool,
    arg_taints: &[bool],
) -> bool {
    let Some(parsed) = analyzer.file_source else {
        return false;
    };
    if analyzer.helper_depth >= MAX_HELPER_DEPTH {
        return false;
    }
    if !receiver_tainted && !arg_taints.iter().any(|&t| t) {
        return false;
    }

    let candidate_names = crate::ast::collect_alias_candidates(callee_name, parsed.use_aliases());

    for candidate in candidate_names {
        for helper_body in parsed.fn_bodies(candidate) {
            let block_id = std::ptr::from_ref(helper_body.block) as usize;
            if !analyzer.visited.insert(block_id) {
                continue;
            }
            let mut helper_scope: TaintScope = ScopeStack::new();
            let mut helper_fns: ScopeStack<bool> = ScopeStack::new();
            let mut helper_direct_idents: Vec<String> = Vec::new();
            if let Some(sig) = helper_body.sig {
                let mut arg_idx = 0usize;
                for input in &sig.inputs {
                    match input {
                        syn::FnArg::Receiver(_) => {
                            helper_direct_idents.push("self".to_string());
                            let tainted = if receiver_tainted {
                                true
                            } else {
                                let t = arg_taints.get(arg_idx).copied().unwrap_or(false);
                                arg_idx += 1;
                                t
                            };
                            if tainted {
                                helper_scope.bind("self".to_string(), Some(TaintKind::SecretSlice));
                            }
                        }
                        syn::FnArg::Typed(pat_ty) => {
                            collect_pat_idents(&pat_ty.pat, &mut helper_direct_idents);
                            let tainted = arg_taints.get(arg_idx).copied().unwrap_or(false);
                            arg_idx += 1;
                            bind_pat_taint(
                                &mut helper_scope,
                                &pat_ty.pat,
                                tainted.then_some(TaintKind::SecretSlice),
                                analyzer.source_fields,
                            );
                        }
                    }
                }
            }
            let prev_direct_idents =
                std::mem::replace(&mut analyzer.direct_len_idents, helper_direct_idents);
            analyzer.helper_depth += 1;
            let mut helper_bools = ConstBoolScope::for_block(helper_body.block);
            let mut helper_env = WalkEnv {
                taint: &mut helper_scope,
                aux: &mut helper_fns,
                const_bools: &mut helper_bools,
                loop_depth: 0,
            };
            let hit = analyzer.walk_block(&mut helper_env, helper_body.block);
            analyzer.helper_depth -= 1;
            analyzer.direct_len_idents = prev_direct_idents;
            analyzer.visited.remove(&block_id);
            if hit {
                return true;
            }
        }
    }
    false
}
