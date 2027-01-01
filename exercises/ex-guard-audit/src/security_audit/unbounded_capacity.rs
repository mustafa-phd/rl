//! قاعدة تدقيق AST لمنع التخصيص المسبق غير المقيّد (`with_capacity(<ident>.len())`)
//! واكتشاف الهياكل الإنتاجية ذات الحالة التي تحتوي على خرائط أو طوابير غير محدودة السعة.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{ident_to_owned_stripped, unwrap_expr_parens_groups};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, ExprAsync, ExprBlock, ExprCall, ExprClosure, ExprForLoop, ExprIf, ExprLoop,
    ExprMacro, ExprMatch, ExprWhile, ImplItem, Item, Stmt, TraitItem, Type,
};

use super::SecurityAuditFinding;

mod bounds;
mod struct_fields;

use bounds::{
    ScopedBoundedSet, block_always_exits, cond_is_upper_bound_acceptance,
    cond_is_upper_bound_rejection, expr_is_exit, expr_looks_like_bound_const_or_param,
    extract_len_receiver_ident, extract_unclamped_len_ident, record_assert_upper_bound,
    record_try_validated_len_args,
};

fn match_collection_type(name: &str) -> Option<&'static str> {
    const ALL: &[&str] = &[
        "HashMap",
        "BTreeMap",
        "HashSet",
        "BTreeSet",
        "Vec",
        "VecDeque",
        "BinaryHeap",
        "String",
        "IndexMap",
        "IndexSet",
        "FxHashMap",
        "FxHashSet",
        "AHashMap",
        "AHashSet",
    ];
    ALL.iter().copied().find(|&c| c == name)
}

fn is_collection_with_capacity_call(ec: &ExprCall) -> Option<(&'static str, String, usize)> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return None;
    };
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| ident_to_owned_stripped(&s.ident))
        .collect();
    if segs.len() < 2
        || segs.last().map(String::as_str) != Some("with_capacity")
        || ec.args.len() != 1
    {
        return None;
    }
    let matched_ty = match_collection_type(&segs[segs.len() - 2])?;
    let ident = extract_unclamped_len_ident(&ec.args[0])?;
    Some((matched_ty, ident, ec.func.span().start().line.max(1)))
}

fn fn_returns_fallible(sig: &syn::Signature) -> bool {
    matches!(
        &sig.output,
        syn::ReturnType::Type(_, ret)
            if matches!(ret.as_ref(), Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "Result" || s.ident == "Option"))
    )
}

fn classify_param(sig: &syn::Signature, ident: &str) -> Option<bool> {
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let syn::Pat::Ident(pi) = pt.pat.as_ref()
            && ident_to_owned_stripped(&pi.ident) == ident
        {
            let is_owned_vec_str = matches!(
                pt.ty.as_ref(),
                Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "Vec" || s.ident == "String")
            );
            return Some(!is_owned_vec_str);
        }
    }
    None
}

fn sig_has_max_bound_param(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| {
        matches!(arg, syn::FnArg::Typed(pt) if matches!(pt.pat.as_ref(), syn::Pat::Ident(pi) if {
            let s = ident_to_owned_stripped(&pi.ident).to_ascii_lowercase();
            s.starts_with("max_") || s.ends_with("_max") || s.ends_with("_limit") || matches!(s.as_str(), "max" | "limit")
        }))
    })
}

struct ScanCtx<'a> {
    fn_name: &'a str,
    sig: &'a syn::Signature,
    returns_fallible: bool,
    len_cmp_idents: HashSet<String>,
    is_private_helper: bool,
}

struct UnboundedCapacityVisitor<'a> {
    sctx: &'a ScanCtx<'a>,
    bounded: ScopedBoundedSet,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl<'ast> Visit<'ast> for UnboundedCapacityVisitor<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        self.visit_expr(&init.expr);
                        record_try_validated_len_args(&init.expr, &mut self.bounded);
                        if let Some((_, diverge)) = &init.diverge {
                            let cp = self.bounded.checkpoint();
                            self.visit_expr(diverge);
                            self.bounded.restore(cp);
                        }
                    }
                }
                Stmt::Expr(expr, _) => {
                    self.visit_expr(expr);
                    record_try_validated_len_args(expr, &mut self.bounded);
                }
                Stmt::Macro(sm) => record_assert_upper_bound(&sm.mac, &mut self.bounded),
                Stmt::Item(_) => {}
            }
        }
    }

    fn visit_expr_call(&mut self, ec: &'ast ExprCall) {
        if let Some((coll_ty, ident, line)) = is_collection_with_capacity_call(ec)
            && !self.bounded.contains(&ident)
            && let Some(is_non_vec_str_param) = classify_param(self.sctx.sig, &ident)
        {
            let is_assoc = !matches!(coll_ty, "Vec" | "VecDeque" | "BinaryHeap" | "String");
            let should_flag = self.sctx.len_cmp_idents.contains(&ident)
                || (!self.sctx.is_private_helper
                    && (sig_has_max_bound_param(self.sctx.sig)
                        || (is_assoc && self.sctx.returns_fallible && is_non_vec_str_param)));
            if should_flag {
                self.findings.push(SecurityAuditFinding {
                    audit: "unbounded_capacity",
                    kind: "unbounded_with_capacity",
                    line,
                    item_name: self.sctx.fn_name.to_owned(),
                    detail: format!(
                        "bounded-security-maps lint: untrusted `{coll_ty}::with_capacity({ident}.len())` in `{}` must be preceded by an upper-bound ceiling check (e.g. `if {ident}.len() > max {{ return Err(...); }}`) or `.min(MAX)` clamp",
                        self.sctx.fn_name
                    ),
                });
            }
        }
        visit::visit_expr_call(self, ec);
    }

    fn visit_expr_if(&mut self, eif: &'ast ExprIf) {
        self.visit_expr(&eif.cond);
        let then_cp = self.bounded.checkpoint();
        cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
        self.visit_block(&eif.then_branch);
        self.bounded.restore(then_cp);

        if let Some((_, else_expr)) = &eif.else_branch {
            let else_cp = self.bounded.checkpoint();
            cond_is_upper_bound_rejection(&eif.cond, &mut self.bounded);
            self.visit_expr(else_expr);
            self.bounded.restore(else_cp);
            if expr_is_exit(else_expr) {
                cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
            }
        }
        if block_always_exits(&eif.then_branch) {
            cond_is_upper_bound_rejection(&eif.cond, &mut self.bounded);
        }
    }

    fn visit_expr_block(&mut self, eb: &'ast ExprBlock) {
        let cp = self.bounded.checkpoint();
        self.visit_block(&eb.block);
        self.bounded.restore(cp);
    }

    fn visit_expr_match(&mut self, em: &'ast ExprMatch) {
        self.visit_expr(&em.expr);
        for arm in &em.arms {
            let cp = self.bounded.checkpoint();
            if let Some((_, guard)) = &arm.guard {
                self.visit_expr(guard);
            }
            self.visit_expr(&arm.body);
            self.bounded.restore(cp);
        }
    }

    fn visit_expr_closure(&mut self, ec: &'ast ExprClosure) {
        let cp = self.bounded.checkpoint();
        self.visit_expr(&ec.body);
        self.bounded.restore(cp);
    }

    fn visit_expr_async(&mut self, ea: &'ast ExprAsync) {
        let cp = self.bounded.checkpoint();
        self.visit_block(&ea.block);
        self.bounded.restore(cp);
    }

    fn visit_expr_for_loop(&mut self, ef: &'ast ExprForLoop) {
        self.visit_expr(&ef.expr);
        let cp = self.bounded.checkpoint();
        self.visit_block(&ef.body);
        self.bounded.restore(cp);
    }

    fn visit_expr_while(&mut self, ew: &'ast ExprWhile) {
        self.visit_expr(&ew.cond);
        let cp = self.bounded.checkpoint();
        cond_is_upper_bound_acceptance(&ew.cond, &mut self.bounded);
        self.visit_block(&ew.body);
        self.bounded.restore(cp);
    }

    fn visit_expr_loop(&mut self, el: &'ast ExprLoop) {
        let cp = self.bounded.checkpoint();
        self.visit_block(&el.body);
        self.bounded.restore(cp);
    }

    fn visit_expr_macro(&mut self, em: &'ast ExprMacro) {
        record_assert_upper_bound(&em.mac, &mut self.bounded);
        visit::visit_expr_macro(self, em);
    }
}

fn collect_len_cmp_idents(block: &Block) -> HashSet<String> {
    struct LenCmpFinder(HashSet<String>);
    impl<'ast> syn::visit::Visit<'ast> for LenCmpFinder {
        fn visit_expr_binary(&mut self, n: &'ast syn::ExprBinary) {
            if matches!(
                n.op,
                BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Lt(_) | BinOp::Le(_)
            ) {
                for (a, b) in [(&n.left, &n.right), (&n.right, &n.left)] {
                    if let Some(id) = extract_len_receiver_ident(a)
                        && expr_looks_like_bound_const_or_param(b)
                    {
                        self.0.insert(id);
                    }
                }
            }
            syn::visit::visit_expr_binary(self, n);
        }
    }
    let mut finder = LenCmpFinder(HashSet::new());
    syn::visit::visit_block(&mut finder, block);
    finder.0
}

fn audit_fn_block(
    sig: &syn::Signature,
    block: &Block,
    is_private_helper: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = ident_to_owned_stripped(&sig.ident);
    let sctx = ScanCtx {
        fn_name: &fn_name,
        sig,
        returns_fallible: fn_returns_fallible(sig),
        len_cmp_idents: collect_len_cmp_idents(block),
        is_private_helper,
    };
    let mut visitor = UnboundedCapacityVisitor {
        sctx: &sctx,
        bounded: ScopedBoundedSet::default(),
        findings,
    };
    visitor.visit_block(block);
}

/// يدقّق الدوال والهياكل الإنتاجية بحثًا عن `with_capacity(<ident>.len())` غير المقيّد
/// وعن الهياكل ذات الحالة التي تحتوي على خرائط أو طوابير بلا سقف سعة.
#[must_use]
pub fn audit_unbounded_capacity(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
    let has_pub_fn = ctx
        .parsed
        .file()
        .items
        .iter()
        .any(|it| matches!(it, Item::Fn(of) if !matches!(of.vis, syn::Visibility::Inherited)));
    let mut findings = Vec::new();
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => {
            audit_fn_block(
                &f.sig,
                &f.block,
                matches!(f.vis, syn::Visibility::Inherited) && has_pub_fn,
                &mut findings,
            );
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(ctx.skip_cfg_test() && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    audit_fn_block(
                        &m.sig,
                        &m.block,
                        matches!(m.vis, syn::Visibility::Inherited) && imp.trait_.is_none(),
                        &mut findings,
                    );
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(default_block) = &m.default
                    && !(ctx.skip_cfg_test() && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    audit_fn_block(&m.sig, default_block, false, &mut findings);
                }
            }
        }
        _ => {}
    });
    struct_fields::audit_unbounded_struct_fields(ctx, opts, &mut findings);
    findings
}
