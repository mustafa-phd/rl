//! قاعدة تدقيق AST لمنع التخصيص المسبق غير المقيّد (`with_capacity(<ident>.len())`)
//! واكتشاف الهياكل الإنتاجية ذات الحالة التي تحتوي على خرائط أو طوابير غير محدودة السعة.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, unwrap_expr_parens_groups,
    unwrap_type_parens_groups, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, ExprAsync, ExprBlock, ExprCall, ExprClosure, ExprForLoop, ExprIf, ExprLoop,
    ExprMacro, ExprMatch, ExprMethodCall, ExprWhile, ImplItem, Item, Stmt, TraitItem, Type,
};

use super::SecurityAuditFinding;

pub(crate) mod bounds;
mod struct_fields;

use bounds::{
    CapacityArg, ScopedBoundedSet, block_always_exits, cond_is_upper_bound_acceptance,
    cond_is_upper_bound_rejection, expr_is_exit, expr_looks_like_bound_const_or_param,
    extract_bare_ident, extract_capacity_subject_ident, extract_local_alias_source,
    extract_unclamped_capacity_arg, record_assert_upper_bound, record_try_validated_len_args,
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

fn is_collection_with_capacity_call(ec: &ExprCall) -> Option<(&'static str, CapacityArg, usize)> {
    if ec.args.len() != 1 {
        return None;
    }
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return None;
    };
    let mut rev = ep.path.segments.iter().rev();
    let (Some(last), Some(prev)) = (rev.next(), rev.next()) else {
        return None;
    };
    if !ident_eq_raw(&last.ident, "with_capacity") {
        return None;
    }
    let matched_ty = with_stripped_ident(&prev.ident, match_collection_type)?;
    let cap_arg = extract_unclamped_capacity_arg(&ec.args[0])?;
    Some((matched_ty, cap_arg, ec.func.span().start().line.max(1)))
}

fn is_collection_reserve_call(mc: &ExprMethodCall) -> Option<(&'static str, CapacityArg, usize)> {
    if mc.args.len() != 1 {
        return None;
    }
    let sink = with_stripped_ident(&mc.method, |method| match method {
        "reserve" => Some("reserve"),
        "reserve_exact" => Some("reserve_exact"),
        _ => None,
    })?;
    let cap_arg = extract_unclamped_capacity_arg(&mc.args[0])?;
    Some((sink, cap_arg, mc.method.span().start().line.max(1)))
}

fn fn_returns_fallible(sig: &syn::Signature) -> bool {
    matches!(
        &sig.output,
        syn::ReturnType::Type(_, ret)
            if matches!(ret.as_ref(), Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "Result" || s.ident == "Option"))
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParamKind {
    OwnedVecOrString,
    GenericSlice,
    BorrowedOrOther,
    UnsignedInt,
}

fn type_is_generic_slice(sig: &syn::Signature, ty: &Type) -> bool {
    let mut inner = unwrap_type_parens_groups(ty);
    while let Type::Reference(tr) = inner {
        inner = unwrap_type_parens_groups(&tr.elem);
    }
    let Type::Slice(ts) = inner else {
        return false;
    };
    let Type::Path(tp) = unwrap_type_parens_groups(&ts.elem) else {
        return false;
    };
    if tp.qself.is_some() {
        return false;
    }
    let Some(elem_ident) = tp.path.get_ident() else {
        return false;
    };
    let elem_name = ident_to_owned_stripped(elem_ident);
    sig.generics
        .type_params()
        .any(|p| ident_to_owned_stripped(&p.ident) == elem_name)
}

fn classify_param(sig: &syn::Signature, ident: &str) -> Option<ParamKind> {
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let syn::Pat::Ident(pi) = pt.pat.as_ref()
            && ident_to_owned_stripped(&pi.ident) == ident
        {
            let ty = unwrap_type_parens_groups(pt.ty.as_ref());
            if let Type::Path(tp) = ty
                && let Some(last) = tp.path.segments.last()
            {
                let name = ident_to_owned_stripped(&last.ident);
                if matches!(name.as_str(), "Vec" | "String") {
                    return Some(ParamKind::OwnedVecOrString);
                }
                if tp.qself.is_none()
                    && matches!(name.as_str(), "usize" | "u16" | "u32" | "u64" | "u128")
                {
                    return Some(ParamKind::UnsignedInt);
                }
            }
            if type_is_generic_slice(sig, ty) {
                return Some(ParamKind::GenericSlice);
            }
            return Some(ParamKind::BorrowedOrOther);
        }
    }
    None
}

fn receiver_is_non_collection_param(sig: &syn::Signature, receiver: &Expr) -> bool {
    let mut recv = unwrap_expr_parens_groups(receiver);
    loop {
        match recv {
            Expr::Reference(er) => recv = unwrap_expr_parens_groups(&er.expr),
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Deref(_)) => {
                recv = unwrap_expr_parens_groups(&eu.expr);
            }
            _ => break,
        }
    }
    let Some(ident) = extract_bare_ident(recv) else {
        return false;
    };
    if ident == "self" {
        return true;
    }
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let syn::Pat::Ident(pi) = pt.pat.as_ref()
            && ident_to_owned_stripped(&pi.ident) == ident
        {
            let mut ty = unwrap_type_parens_groups(pt.ty.as_ref());
            while let Type::Reference(tr) = ty {
                ty = unwrap_type_parens_groups(&tr.elem);
            }
            if let Type::Path(tp) = ty
                && let Some(last) = tp.path.segments.last()
            {
                let name = ident_to_owned_stripped(&last.ident);
                return match_collection_type(&name).is_none();
            }
        }
    }
    false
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
    is_restricted_vis: bool,
}

struct UnboundedCapacityVisitor<'a> {
    sctx: &'a ScanCtx<'a>,
    bounded: ScopedBoundedSet,
    aliases: Vec<(String, String, bool)>,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl UnboundedCapacityVisitor<'_> {
    fn checkpoint(&self) -> (usize, usize) {
        (self.bounded.checkpoint(), self.aliases.len())
    }

    fn restore(&mut self, cp: (usize, usize)) {
        self.bounded.restore(cp.0);
        self.aliases.truncate(cp.1);
    }

    fn resolve_alias<'a>(&'a self, mut name: &'a str) -> (&'a str, bool) {
        let mut is_len_derived = false;
        for _ in 0..4 {
            if let Some((_, target, via_len)) =
                self.aliases.iter().rev().find(|(k, _, _)| k == name)
            {
                is_len_derived |= *via_len;
                name = target.as_str();
            } else {
                break;
            }
        }
        (name, is_len_derived)
    }

    fn record_local_alias(&mut self, local: &syn::Local) {
        let Some(init) = &local.init else {
            return;
        };
        let syn::Pat::Ident(pi) = &local.pat else {
            return;
        };
        if let Some((src, is_len)) = extract_local_alias_source(&init.expr) {
            let binding = ident_to_owned_stripped(&pi.ident);
            if binding != src {
                self.aliases.push((binding, src, is_len));
            }
        }
    }

    fn check_capacity_sink(
        &mut self,
        sink_desc: &str,
        cap_arg: &CapacityArg,
        is_assoc_with_capacity: bool,
        is_reserve_method: bool,
        line: usize,
    ) {
        let raw_ident = cap_arg.ident();
        let (resolved, is_len_derived) = self.resolve_alias(raw_ident);
        if self.bounded.contains(raw_ident) || self.bounded.contains(resolved) {
            return;
        }
        let Some(param_kind) = classify_param(self.sctx.sig, resolved) else {
            return;
        };
        let has_cmp = self.sctx.len_cmp_idents.contains(raw_ident)
            || self.sctx.len_cmp_idents.contains(resolved);
        let is_delegating_cap_fn = matches!(
            self.sctx.fn_name,
            "with_capacity" | "reserve" | "reserve_exact"
        );
        let is_sample_fixture =
            self.sctx.fn_name.starts_with("sample_") && !self.sctx.returns_fallible;
        let allow_infallible_exposed = !self.sctx.is_private_helper
            && (!self.sctx.is_restricted_vis
                || self.sctx.returns_fallible
                || sig_has_max_bound_param(self.sctx.sig));
        let (should_flag, arg_display) = match cap_arg {
            CapacityArg::DirectIdent(_) if param_kind == ParamKind::UnsignedInt => (
                has_cmp
                    || (allow_infallible_exposed && !is_delegating_cap_fn && !is_sample_fixture),
                raw_ident.to_owned(),
            ),
            CapacityArg::LenReceiver(_) | CapacityArg::DirectIdent(_)
                if matches!(cap_arg, CapacityArg::LenReceiver(_)) || is_len_derived =>
            {
                let is_non_vec_str_param = param_kind != ParamKind::OwnedVecOrString;
                let flag = if is_reserve_method {
                    param_kind != ParamKind::GenericSlice
                        && (has_cmp
                            || (allow_infallible_exposed
                                && !is_delegating_cap_fn
                                && is_non_vec_str_param))
                } else {
                    has_cmp
                        || (!self.sctx.is_private_helper
                            && (sig_has_max_bound_param(self.sctx.sig)
                                || (is_assoc_with_capacity
                                    && self.sctx.returns_fallible
                                    && is_non_vec_str_param)))
                };
                let display = if matches!(cap_arg, CapacityArg::LenReceiver(_)) {
                    format!("{raw_ident}.len()")
                } else {
                    raw_ident.to_owned()
                };
                (flag, display)
            }
            _ => return,
        };
        if should_flag {
            self.findings.push(SecurityAuditFinding {
                audit: "unbounded_capacity",
                kind: "unbounded_with_capacity",
                line,
                item_name: self.sctx.fn_name.to_owned(),
                detail: format!(
                    "bounded-security-maps lint: untrusted `{sink_desc}({arg_display})` in `{}` must be preceded by an upper-bound ceiling check (e.g. `if {arg_display} > max {{ return Err(...); }}`) or `.min(MAX)` clamp",
                    self.sctx.fn_name
                ),
            });
        }
    }
}

impl<'ast> Visit<'ast> for UnboundedCapacityVisitor<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        self.visit_expr(&init.expr);
                        record_try_validated_len_args(&init.expr, &mut self.bounded);
                        self.record_local_alias(local);
                        if let Some((_, diverge)) = &init.diverge {
                            let cp = self.checkpoint();
                            self.visit_expr(diverge);
                            self.restore(cp);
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
        if let Some((coll_ty, cap_arg, line)) = is_collection_with_capacity_call(ec) {
            let is_assoc = !matches!(coll_ty, "Vec" | "VecDeque" | "BinaryHeap" | "String");
            let sink_desc = format!("{coll_ty}::with_capacity");
            self.check_capacity_sink(&sink_desc, &cap_arg, is_assoc, false, line);
        }
        visit::visit_expr_call(self, ec);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast ExprMethodCall) {
        if let Some((sink, cap_arg, line)) = is_collection_reserve_call(mc)
            && !receiver_is_non_collection_param(self.sctx.sig, &mc.receiver)
        {
            let sink_desc = format!(".{sink}");
            self.check_capacity_sink(&sink_desc, &cap_arg, false, true, line);
        }
        visit::visit_expr_method_call(self, mc);
    }

    fn visit_expr_if(&mut self, eif: &'ast ExprIf) {
        self.visit_expr(&eif.cond);
        let then_cp = self.checkpoint();
        cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
        self.visit_block(&eif.then_branch);
        self.restore(then_cp);

        if let Some((_, else_expr)) = &eif.else_branch {
            let else_cp = self.checkpoint();
            cond_is_upper_bound_rejection(&eif.cond, &mut self.bounded);
            self.visit_expr(else_expr);
            self.restore(else_cp);
            if expr_is_exit(else_expr) {
                cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
            }
        }
        if block_always_exits(&eif.then_branch) {
            cond_is_upper_bound_rejection(&eif.cond, &mut self.bounded);
        }
    }

    fn visit_expr_block(&mut self, eb: &'ast ExprBlock) {
        let cp = self.checkpoint();
        self.visit_block(&eb.block);
        self.restore(cp);
    }

    fn visit_expr_match(&mut self, em: &'ast ExprMatch) {
        self.visit_expr(&em.expr);
        for arm in &em.arms {
            let cp = self.checkpoint();
            if let Some((_, guard)) = &arm.guard {
                self.visit_expr(guard);
            }
            self.visit_expr(&arm.body);
            self.restore(cp);
        }
    }

    fn visit_expr_closure(&mut self, ec: &'ast ExprClosure) {
        let cp = self.checkpoint();
        self.visit_expr(&ec.body);
        self.restore(cp);
    }

    fn visit_expr_async(&mut self, ea: &'ast ExprAsync) {
        let cp = self.checkpoint();
        self.visit_block(&ea.block);
        self.restore(cp);
    }

    fn visit_expr_for_loop(&mut self, ef: &'ast ExprForLoop) {
        self.visit_expr(&ef.expr);
        let cp = self.checkpoint();
        self.visit_block(&ef.body);
        self.restore(cp);
    }

    fn visit_expr_while(&mut self, ew: &'ast ExprWhile) {
        self.visit_expr(&ew.cond);
        let cp = self.checkpoint();
        cond_is_upper_bound_acceptance(&ew.cond, &mut self.bounded);
        self.visit_block(&ew.body);
        self.restore(cp);
    }

    fn visit_expr_loop(&mut self, el: &'ast ExprLoop) {
        let cp = self.checkpoint();
        self.visit_block(&el.body);
        self.restore(cp);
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
                    if let Some(id) = extract_capacity_subject_ident(a)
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
    is_restricted_vis: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = ident_to_owned_stripped(&sig.ident);
    let sctx = ScanCtx {
        fn_name: &fn_name,
        sig,
        returns_fallible: fn_returns_fallible(sig),
        len_cmp_idents: collect_len_cmp_idents(block),
        is_private_helper,
        is_restricted_vis,
    };
    let mut visitor = UnboundedCapacityVisitor {
        sctx: &sctx,
        bounded: ScopedBoundedSet::default(),
        aliases: Vec::new(),
        findings,
    };
    visitor.visit_block(block);
}

fn audit_durable_queue_enqueue_admission(
    imp: &syn::ItemImpl,
    m: &syn::ImplItemFn,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let Type::Path(tp) = unwrap_type_parens_groups(&imp.self_ty) else {
        return;
    };
    let Some(last) = tp.path.segments.last() else {
        return;
    };
    if imp.trait_.is_some()
        || !ident_eq_raw(&m.sig.ident, "enqueue")
        || !ident_in_raw(&last.ident, &["DurableJobStore", "DurableQueueStore"])
    {
        return;
    }
    const GUARDS: &[&str] = &[
        "check_admission_limits",
        "check_admission",
        "admission_limits",
        "AdmissionLimits",
        "max_active_jobs",
        "max_total_live_bytes",
        "QueueFull",
    ];
    struct GuardFinder(bool);
    impl<'ast> Visit<'ast> for GuardFinder {
        fn visit_ident(&mut self, id: &'ast syn::Ident) {
            self.0 |= ident_in_raw(id, GUARDS);
        }
    }
    let mut finder = GuardFinder(false);
    finder.visit_block(&m.block);
    if !finder.0 {
        let ty = ident_to_owned_stripped(&last.ident);
        findings.push(SecurityAuditFinding {
            audit: "unbounded_capacity",
            kind: "unbounded_struct_collection",
            line: m.sig.ident.span().start().line.max(1),
            item_name: format!("{ty}::enqueue"),
            detail: format!("{ty}::enqueue must enforce write-time admission limits"),
        });
    }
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
                matches!(f.vis, syn::Visibility::Restricted(_)),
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
                        matches!(m.vis, syn::Visibility::Restricted(_)),
                        &mut findings,
                    );
                    audit_durable_queue_enqueue_admission(imp, m, &mut findings);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(default_block) = &m.default
                    && !(ctx.skip_cfg_test() && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    audit_fn_block(&m.sig, default_block, false, false, &mut findings);
                }
            }
        }
        _ => {}
    });
    struct_fields::audit_unbounded_struct_fields(ctx, opts, &mut findings);
    findings
}
