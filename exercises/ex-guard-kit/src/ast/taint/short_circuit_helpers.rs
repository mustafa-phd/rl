//! مساعدات محلّل المقارنات قصيرة الدائرة: تتبّع الإغلاقات المحلية (`ClosureCallScanner`)،
//! وفحص العناصر الداخلية (`item_has_short_circuit`) والدوال المساعدة في نفس الملف.

use std::collections::HashSet;

use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, Item, Stmt};

use super::super::walker::ScopeStack;
use super::super::{collect_pat_idents, unwrap_transparent_expr};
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
    let mut local_closures: Vec<(String, Vec<&syn::ExprClosure>)> = Vec::new();
    for stmt in &block.stmts {
        if walk_stmt(analyzer, env, stmt) {
            return true;
        }
        if !local_closures.is_empty()
            && stmt_invokes_local_closure_with_taint(analyzer, env, stmt, &local_closures)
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
                for name in bound_names {
                    local_closures.push((name, extracted.clone()));
                }
            }
            Stmt::Expr(expr, _) => {
                if let Expr::Assign(assign) = unwrap_transparent_expr(expr) {
                    let mut extracted = Vec::new();
                    collect_expr_closures(&assign.right, &local_closures, &mut extracted);
                    let mut lhs_names = Vec::new();
                    collect_assign_lhs_idents(&assign.left, &mut lhs_names);
                    for name in lhs_names {
                        local_closures.push((name, extracted.clone()));
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn stmt_invokes_local_closure_with_taint(
    analyzer: &mut TaintAnalyzer<'_>,
    env: &mut WalkEnv<'_>,
    stmt: &Stmt,
    local_closures: &[(String, Vec<&syn::ExprClosure>)],
) -> bool {
    struct ClosureCallScanner<'a, 'b, 'c, 'ast> {
        analyzer: &'a mut TaintAnalyzer<'b>,
        env: &'a mut WalkEnv<'c>,
        closures: Vec<(String, Vec<&'ast syn::ExprClosure>)>,
        hit: bool,
    }

    impl<'ast> Visit<'ast> for ClosureCallScanner<'_, '_, '_, 'ast> {
        fn visit_block(&mut self, node: &'ast Block) {
            if self.hit {
                return;
            }
            let checkpoint = self.closures.len();
            visit::visit_block(self, node);
            self.closures.truncate(checkpoint);
        }

        fn visit_local(&mut self, node: &'ast syn::Local) {
            if self.hit {
                return;
            }
            visit::visit_local(self, node);
            if self.hit {
                return;
            }
            let mut extracted = Vec::new();
            if let Some(init) = &node.init {
                collect_expr_closures(&init.expr, &self.closures, &mut extracted);
            }
            let mut bound_names = Vec::new();
            collect_pat_idents(&node.pat, &mut bound_names);
            for name in bound_names {
                self.closures.push((name, extracted.clone()));
            }
        }

        fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
            if self.hit {
                return;
            }
            visit::visit_expr_assign(self, node);
            if self.hit {
                return;
            }
            let mut extracted = Vec::new();
            collect_expr_closures(&node.right, &self.closures, &mut extracted);
            let mut lhs_names = Vec::new();
            collect_assign_lhs_idents(&node.left, &mut lhs_names);
            for name in lhs_names {
                self.closures.push((name, extracted.clone()));
            }
        }

        fn visit_expr_call(&mut self, ec: &'ast ExprCall) {
            if self.hit {
                return;
            }
            let mut candidate_closures = Vec::new();
            collect_expr_closures(&ec.func, &self.closures, &mut candidate_closures);
            if !candidate_closures.is_empty() {
                let arg_kinds: Vec<Option<TaintKind>> = ec
                    .args
                    .iter()
                    .map(|arg| self.analyzer.classify_expr(arg, self.env.taint))
                    .collect();
                if arg_kinds.iter().any(Option::is_some) {
                    let mut seen_ptrs = HashSet::new();
                    for closure in candidate_closures {
                        let ptr = std::ptr::from_ref(closure) as usize;
                        if !seen_ptrs.insert(ptr) {
                            continue;
                        }
                        let mut closure_taint = self.env.taint.push_scope();
                        let mut closure_aux = self.env.aux.push_scope();
                        for (idx, pat) in closure.inputs.iter().enumerate() {
                            let kind = arg_kinds.get(idx).copied().flatten();
                            bind_pat_taint(
                                &mut closure_taint,
                                pat,
                                kind,
                                self.analyzer.source_fields,
                            );
                        }
                        let mut closure_env = WalkEnv {
                            taint: &mut closure_taint,
                            aux: &mut closure_aux,
                            loop_depth: self.env.loop_depth,
                        };
                        if walk_expr(self.analyzer, &mut closure_env, &closure.body) {
                            self.hit = true;
                            return;
                        }
                    }
                }
            }
            visit::visit_expr_call(self, ec);
        }
    }

    let mut scanner = ClosureCallScanner {
        analyzer,
        env,
        closures: local_closures.to_vec(),
        hit: false,
    };
    match stmt {
        Stmt::Local(local) => {
            if let Some(init) = &local.init {
                scanner.visit_expr(&init.expr);
                if !scanner.hit
                    && let Some((_, diverge)) = &init.diverge
                {
                    scanner.visit_expr(diverge);
                }
            }
        }
        Stmt::Expr(expr, _) => scanner.visit_expr(expr),
        _ => {}
    }
    scanner.hit
}

fn check_nested_fn_block(
    analyzer: &mut TaintAnalyzer<'_>,
    env: &mut WalkEnv<'_>,
    sig: &syn::Signature,
    block: &Block,
) -> bool {
    let mut fn_taint = env.taint.push_scope();
    let mut fn_aux = env.aux.push_scope();
    for input in &sig.inputs {
        match input {
            syn::FnArg::Receiver(_) => {
                fn_taint.bind("self".to_string(), Some(TaintKind::SecretSlice));
            }
            syn::FnArg::Typed(pat_ty) => {
                bind_pat_taint(
                    &mut fn_taint,
                    &pat_ty.pat,
                    Some(TaintKind::SecretSlice),
                    analyzer.source_fields,
                );
            }
        }
    }
    let mut fn_env = WalkEnv {
        taint: &mut fn_taint,
        aux: &mut fn_aux,
        loop_depth: env.loop_depth,
    };
    analyzer.walk_block(&mut fn_env, block)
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
                    syn::ImplItem::Macro(m)
                        if walk_macro_tokens_scoped(analyzer, env, &m.mac.tokens) =>
                    {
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
                    syn::TraitItem::Macro(m)
                        if walk_macro_tokens_scoped(analyzer, env, &m.mac.tokens) =>
                    {
                        return true;
                    }
                    _ => {}
                }
            }
            false
        }
        Item::Macro(item_macro) => walk_macro_tokens_scoped(analyzer, env, &item_macro.mac.tokens),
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

    let mut candidate_names = vec![callee_name.to_owned()];
    let mut alias_stack = vec![callee_name.to_owned()];
    let mut seen_aliases = HashSet::new();
    while let Some(cur) = alias_stack.pop() {
        if !seen_aliases.insert(cur.clone()) || seen_aliases.len() > 32 {
            continue;
        }
        if let Some(targets) = parsed.use_aliases().get(&cur) {
            for next in targets {
                if !candidate_names.contains(next) {
                    candidate_names.push(next.clone());
                }
                alias_stack.push(next.clone());
            }
        }
    }

    for candidate in &candidate_names {
        for helper_body in parsed.fn_bodies(candidate) {
            let block_id = std::ptr::from_ref(helper_body.block) as usize;
            if !analyzer.visited.insert(block_id) {
                continue;
            }
            let mut helper_scope: TaintScope = ScopeStack::new();
            let mut helper_fns: ScopeStack<bool> = ScopeStack::new();
            if let Some(sig) = helper_body.sig {
                let mut arg_idx = 0usize;
                for input in &sig.inputs {
                    match input {
                        syn::FnArg::Receiver(_) => {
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
            analyzer.helper_depth += 1;
            let mut helper_env = WalkEnv {
                taint: &mut helper_scope,
                aux: &mut helper_fns,
                loop_depth: 0,
            };
            let hit = analyzer.walk_block(&mut helper_env, helper_body.block);
            analyzer.helper_depth -= 1;
            analyzer.visited.remove(&block_id);
            if hit {
                return true;
            }
        }
    }
    false
}
