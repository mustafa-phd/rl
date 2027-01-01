//! قاعدة تدقيق AST لمنع التخصيص المسبق غير المقيّد (`with_capacity(<ident>.len())`)
//! واكتشاف الهياكل الإنتاجية ذات الحالة التي تحتوي على خرائط أو طوابير غير محدودة السعة.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{ident_in_raw, ident_to_owned_stripped, unwrap_expr_parens_groups};
use syn::spanned::Spanned;
use syn::{
    BinOp, Block, Expr, ExprCall, ExprIf, ExprMacro, ImplItem, Item, Stmt, TraitItem, Type, UnOp,
};

use super::SecurityAuditFinding;

mod struct_fields;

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

fn expr_last_ident_lower(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .map(|seg| ident_to_owned_stripped(&seg.ident).to_ascii_lowercase()),
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(id) => Some(ident_to_owned_stripped(id).to_ascii_lowercase()),
            syn::Member::Unnamed(_) => None,
        },
        _ => None,
    }
}

fn expr_looks_like_bound_const_or_param(expr: &Expr) -> bool {
    expr_last_ident_lower(expr).is_some_and(|s| {
        !s.contains("stack")
            && (s.starts_with("min_")
                || s.starts_with("max_")
                || s.ends_with("_min")
                || s.ends_with("_max")
                || s.ends_with("_limit")
                || s.ends_with("_cap")
                || s.ends_with("_bound")
                || matches!(s.as_str(), "min" | "max" | "limit"))
    })
}

fn extract_len_receiver_ident(expr: &Expr) -> Option<String> {
    let Expr::MethodCall(mc) = unwrap_expr_parens_groups(expr) else {
        return None;
    };
    if mc.method != "len" || !mc.args.is_empty() {
        return None;
    }
    let Expr::Path(ep) = unwrap_expr_parens_groups(&mc.receiver) else {
        return None;
    };
    (ep.qself.is_none())
        .then(|| ep.path.get_ident().map(ident_to_owned_stripped))
        .flatten()
}

fn expr_contains_clamp_min(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => mc.method == "min",
        Expr::Call(ec) => matches!(
            unwrap_expr_parens_groups(&ec.func),
            Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "min" || s.ident == "clamp")
        ),
        _ => false,
    }
}

fn extract_unclamped_len_ident(expr: &Expr) -> Option<String> {
    let e = unwrap_expr_parens_groups(expr);
    if expr_contains_clamp_min(e) {
        return None;
    }
    if let Some(id) = extract_len_receiver_ident(e) {
        return Some(id);
    }
    if let Expr::Binary(eb) = e
        && matches!(
            eb.op,
            BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_)
        )
    {
        return extract_unclamped_len_ident(&eb.left)
            .or_else(|| extract_unclamped_len_ident(&eb.right));
    }
    None
}

fn expr_looks_like_lower_bound(expr: &Expr) -> bool {
    if let Some(s) = expr_last_ident_lower(expr) {
        return s == "min" || s.starts_with("min_") || s.ends_with("_min");
    }
    matches!(
        unwrap_expr_parens_groups(expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(li), .. }) if li.base10_parse::<usize>().is_ok_and(|v| v <= 1)
    )
}

#[derive(Default)]
struct ScopedBoundedSet {
    names: Vec<String>,
}

struct BoundedScopeGuard<'a> {
    set: &'a mut ScopedBoundedSet,
    checkpoint: usize,
}

impl Drop for BoundedScopeGuard<'_> {
    fn drop(&mut self) {
        self.set.names.truncate(self.checkpoint);
    }
}

impl ScopedBoundedSet {
    fn insert(&mut self, name: String) {
        if !self.contains(&name) {
            self.names.push(name);
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.names.iter().any(|existing| existing == name)
    }

    fn with_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let guard = BoundedScopeGuard {
            checkpoint: self.names.len(),
            set: self,
        };
        f(guard.set)
    }
}

fn cond_is_upper_bound_rejection(cond: &Expr, out: &mut ScopedBoundedSet) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::Or(_)) => {
            cond_is_upper_bound_rejection(&eb.left, out);
            cond_is_upper_bound_rejection(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_len_receiver_ident(&eb.left)
                && (matches!(eb.op, BinOp::Gt(_))
                    || (matches!(eb.op, BinOp::Ge(_)) && !expr_looks_like_lower_bound(&eb.right)))
            {
                out.insert(id);
            } else if let Some(id) = extract_len_receiver_ident(&eb.right)
                && (matches!(eb.op, BinOp::Lt(_))
                    || (matches!(eb.op, BinOp::Le(_)) && !expr_looks_like_lower_bound(&eb.left)))
            {
                out.insert(id);
            }
        }
        Expr::Unary(eu) if matches!(eu.op, UnOp::Not(_)) => {
            cond_is_upper_bound_acceptance(&eu.expr, out);
        }
        _ => {}
    }
}

fn cond_is_upper_bound_acceptance(cond: &Expr, out: &mut ScopedBoundedSet) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            cond_is_upper_bound_acceptance(&eb.left, out);
            cond_is_upper_bound_acceptance(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_len_receiver_ident(&eb.left)
                && matches!(eb.op, BinOp::Le(_) | BinOp::Lt(_))
            {
                out.insert(id);
            } else if let Some(id) = extract_len_receiver_ident(&eb.right)
                && matches!(eb.op, BinOp::Ge(_) | BinOp::Gt(_))
            {
                out.insert(id);
            }
        }
        _ => {}
    }
}

fn macro_is_exit(mac: &syn::Macro) -> bool {
    mac.path
        .segments
        .last()
        .is_some_and(|s| ident_in_raw(&s.ident, &["panic", "unreachable", "bail"]))
}

fn block_always_exits(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_is_exit(e),
        Stmt::Macro(sm) => macro_is_exit(&sm.mac),
        _ => false,
    })
}

fn expr_is_exit(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => macro_is_exit(&em.mac),
        Expr::Block(eb) => block_always_exits(&eb.block),
        _ => false,
    }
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

fn record_try_validated_len_args(expr: &Expr, bounded: &mut ScopedBoundedSet) {
    let Expr::Try(et) = unwrap_expr_parens_groups(expr) else {
        return;
    };
    let args = match unwrap_expr_parens_groups(&et.expr) {
        Expr::Call(ec) => Some(&ec.args),
        Expr::MethodCall(mc) => Some(&mc.args),
        _ => None,
    };
    for arg in args.into_iter().flatten() {
        if let Some(id) = extract_len_receiver_ident(arg) {
            bounded.insert(id);
        }
    }
}

struct ScanCtx<'a> {
    fn_name: &'a str,
    sig: &'a syn::Signature,
    returns_fallible: bool,
    len_cmp_idents: HashSet<String>,
    is_private_helper: bool,
}

fn scan_block_for_unbounded_capacity(
    block: &Block,
    sctx: &ScanCtx<'_>,
    bounded: &mut ScopedBoundedSet,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    scan_expr_for_unbounded_capacity(&init.expr, sctx, bounded, findings);
                    record_try_validated_len_args(&init.expr, bounded);
                }
            }
            Stmt::Expr(expr, _) => {
                if let Expr::If(eif) = unwrap_expr_parens_groups(expr) {
                    handle_if_expr(eif, sctx, bounded, findings);
                } else {
                    scan_expr_for_unbounded_capacity(expr, sctx, bounded, findings);
                    record_try_validated_len_args(expr, bounded);
                }
            }
            Stmt::Macro(sm) => record_assert_upper_bound(&sm.mac, bounded),
            Stmt::Item(_) => {}
        }
    }
}

fn record_assert_upper_bound(mac: &syn::Macro, bounded: &mut ScopedBoundedSet) {
    if mac
        .path
        .segments
        .last()
        .is_some_and(|s| s.ident == "assert" || s.ident == "debug_assert")
        && let Ok(expr) = mac.parse_body::<Expr>()
    {
        cond_is_upper_bound_acceptance(&expr, bounded);
    }
}

fn handle_if_expr(
    eif: &ExprIf,
    sctx: &ScanCtx<'_>,
    bounded: &mut ScopedBoundedSet,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if block_always_exits(&eif.then_branch) {
        cond_is_upper_bound_rejection(&eif.cond, bounded);
    }
    bounded.with_scope(|then_bounded| {
        cond_is_upper_bound_acceptance(&eif.cond, then_bounded);
        scan_block_for_unbounded_capacity(&eif.then_branch, sctx, then_bounded, findings);
    });
    if let Some((_, else_expr)) = &eif.else_branch {
        bounded.with_scope(|else_bounded| {
            cond_is_upper_bound_rejection(&eif.cond, else_bounded);
            scan_expr_for_unbounded_capacity(else_expr, sctx, else_bounded, findings);
        });
        if expr_is_exit(else_expr) {
            cond_is_upper_bound_acceptance(&eif.cond, bounded);
        }
    }
}

fn scan_expr_for_unbounded_capacity(
    expr: &Expr,
    sctx: &ScanCtx<'_>,
    bounded: &mut ScopedBoundedSet,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match unwrap_expr_parens_groups(expr) {
        Expr::Call(ec) => {
            if let Some((coll_ty, ident, line)) = is_collection_with_capacity_call(ec)
                && !bounded.contains(&ident)
                && let Some(is_non_vec_str_param) = classify_param(sctx.sig, &ident)
            {
                let is_assoc = !matches!(coll_ty, "Vec" | "VecDeque" | "BinaryHeap" | "String");
                let should_flag = sctx.len_cmp_idents.contains(&ident)
                    || (!sctx.is_private_helper
                        && (sig_has_max_bound_param(sctx.sig)
                            || (is_assoc && sctx.returns_fallible && is_non_vec_str_param)));
                if should_flag {
                    findings.push(SecurityAuditFinding {
                        audit: "unbounded_capacity",
                        kind: "unbounded_with_capacity",
                        line,
                        item_name: sctx.fn_name.to_owned(),
                        detail: format!(
                            "bounded-security-maps lint: untrusted `{coll_ty}::with_capacity({ident}.len())` in `{}` must be preceded by an upper-bound ceiling check (e.g. `if {ident}.len() > max {{ return Err(...); }}`) or `.min(MAX)` clamp",
                            sctx.fn_name
                        ),
                    });
                }
            }
            for arg in &ec.args {
                scan_expr_for_unbounded_capacity(arg, sctx, bounded, findings);
            }
        }
        Expr::MethodCall(mc) => {
            scan_expr_for_unbounded_capacity(&mc.receiver, sctx, bounded, findings);
            for arg in &mc.args {
                scan_expr_for_unbounded_capacity(arg, sctx, bounded, findings);
            }
        }
        Expr::If(eif) => handle_if_expr(eif, sctx, bounded, findings),
        Expr::Block(eb) => {
            bounded.with_scope(|inner| {
                scan_block_for_unbounded_capacity(&eb.block, sctx, inner, findings);
            });
        }
        Expr::Macro(ExprMacro { mac, .. }) => record_assert_upper_bound(mac, bounded),
        Expr::Match(em) => {
            for arm in &em.arms {
                bounded.with_scope(|arm_bounded| {
                    scan_expr_for_unbounded_capacity(&arm.body, sctx, arm_bounded, findings);
                });
            }
        }
        _ => {}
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
    scan_block_for_unbounded_capacity(block, &sctx, &mut ScopedBoundedSet::default(), findings);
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
