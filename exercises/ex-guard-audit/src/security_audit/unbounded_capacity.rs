//! قاعدة تدقيق AST لمنع التخصيص المسبق غير المقيّد (`with_capacity(<ident>.len())`)
//! واكتشاف الهياكل الإنتاجية ذات الحالة التي تحتوي على خرائط أو طوابير غير محدودة السعة.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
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
    "HashMap BTreeMap HashSet BTreeSet Vec VecDeque BinaryHeap String IndexMap IndexSet FxHashMap FxHashSet AHashMap AHashSet"
        .split(' ')
        .find(|&c| c == name)
}

fn resolve_collection_ident(
    id: &syn::Ident,
    aliases: &HashMap<String, &'static str>,
) -> Option<&'static str> {
    with_stripped_ident(id, |n| {
        match_collection_type(n).or_else(|| aliases.get(n).copied())
    })
}

fn collect_collection_type_aliases(file: &syn::File) -> HashMap<String, &'static str> {
    fn walk<'a>(items: &'a [Item], out: &mut Vec<(String, &'a Type)>) {
        for item in items {
            if let Item::Type(it) = item {
                out.push((ident_to_owned_stripped(&it.ident), &it.ty));
            } else if let Item::Mod(im) = item
                && let Some((_, inner)) = &im.content
            {
                walk(inner, out);
            }
        }
    }
    let mut raw = Vec::new();
    walk(&file.items, &mut raw);
    let mut map: HashMap<String, &'static str> = HashMap::new();
    for _ in 0..8 {
        let before = map.len();
        for &(ref name, ty) in &raw {
            if !map.contains_key(name.as_str())
                && let Type::Path(tp) = unwrap_type_parens_groups(ty)
                && let Some(last) = tp.path.segments.last()
                && let Some(coll) = resolve_collection_ident(&last.ident, &map)
            {
                map.insert(name.as_str().to_owned(), coll);
            }
        }
        if map.len() == before {
            break;
        }
    }
    map
}

fn classify_capacity_call(
    ec: &ExprCall,
    aliases: &HashMap<String, &'static str>,
) -> Option<(&'static str, &'static str, CapacityArg, bool, usize)> {
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return None;
    };
    let mut rev = ep.path.segments.iter().rev();
    let (Some(last), prev) = (rev.next(), rev.next()) else {
        return None;
    };
    let (method, is_reserve, arg_idx) = with_stripped_ident(&last.ident, |m| match m {
        "with_capacity" if ec.args.len() == 1 => Some(("with_capacity", false, 0)),
        "with_capacity_and_hasher" if ec.args.len() == 2 => {
            Some(("with_capacity_and_hasher", false, 0))
        }
        "reserve" if ec.args.len() == 2 => Some(("reserve", true, 1)),
        "reserve_exact" if ec.args.len() == 2 => Some(("reserve_exact", true, 1)),
        _ => None,
    })?;
    let coll_ty = prev
        .and_then(|p| resolve_collection_ident(&p.ident, aliases))
        .or_else(|| {
            let Type::Path(tp) = unwrap_type_parens_groups(&ep.qself.as_ref()?.ty) else {
                return None;
            };
            resolve_collection_ident(&tp.path.segments.last()?.ident, aliases)
        })?;
    let cap_arg = extract_unclamped_capacity_arg(ec.args.iter().nth(arg_idx)?)?;
    let line = ec.func.span().start().line.max(1);
    Some((coll_ty, method, cap_arg, is_reserve, line))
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

fn find_param_ty<'a>(sig: &'a syn::Signature, ident: &str) -> Option<&'a Type> {
    sig.inputs.iter().find_map(|arg| match arg {
        syn::FnArg::Typed(pt)
            if matches!(pt.pat.as_ref(), syn::Pat::Ident(pi) if ident_eq_raw(&pi.ident, ident)) =>
        {
            Some(unwrap_type_parens_groups(&pt.ty))
        }
        _ => None,
    })
}

fn type_is_generic_slice(sig: &syn::Signature, mut inner: &Type) -> bool {
    while let Type::Reference(tr) = inner {
        inner = unwrap_type_parens_groups(&tr.elem);
    }
    let Type::Slice(ts) = inner else {
        return false;
    };
    let Type::Path(tp) = unwrap_type_parens_groups(&ts.elem) else {
        return false;
    };
    tp.qself.is_none()
        && tp.path.get_ident().is_some_and(|id| {
            let elem_name = ident_to_owned_stripped(id);
            sig.generics
                .type_params()
                .any(|p| ident_to_owned_stripped(&p.ident) == elem_name)
        })
}

fn classify_param(sig: &syn::Signature, ident: &str) -> Option<ParamKind> {
    let ty = find_param_ty(sig, ident)?;
    if let Type::Path(tp) = ty
        && let Some(last) = tp.path.segments.last()
    {
        let name = ident_to_owned_stripped(&last.ident);
        if matches!(name.as_str(), "Vec" | "String") {
            return Some(ParamKind::OwnedVecOrString);
        }
        if tp.qself.is_none() && matches!(name.as_str(), "usize" | "u16" | "u32" | "u64" | "u128") {
            return Some(ParamKind::UnsignedInt);
        }
    }
    Some(if type_is_generic_slice(sig, ty) {
        ParamKind::GenericSlice
    } else {
        ParamKind::BorrowedOrOther
    })
}

fn receiver_is_non_collection_param(
    sig: &syn::Signature,
    receiver: &Expr,
    aliases: &HashMap<String, &'static str>,
) -> bool {
    let mut recv = unwrap_expr_parens_groups(receiver);
    while let Expr::Reference(er) = recv {
        recv = unwrap_expr_parens_groups(&er.expr);
    }
    while let Expr::Unary(eu) = recv
        && matches!(eu.op, syn::UnOp::Deref(_))
    {
        recv = unwrap_expr_parens_groups(&eu.expr);
    }
    let Some(ident) = extract_bare_ident(recv) else {
        return false;
    };
    if ident == "self" {
        return true;
    }
    let Some(mut ty) = find_param_ty(sig, &ident) else {
        return false;
    };
    while let Type::Reference(tr) = ty {
        ty = unwrap_type_parens_groups(&tr.elem);
    }
    matches!(ty, Type::Path(tp) if tp.path.segments.last().is_some_and(|l| resolve_collection_ident(&l.ident, aliases).is_none()))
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
    type_aliases: &'a HashMap<String, &'static str>,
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
    fn scoped(&mut self, f: impl FnOnce(&mut Self)) {
        self.bounded.push_frame();
        let a_cp = self.aliases.len();
        f(self);
        self.bounded.pop_frame();
        self.aliases.truncate(a_cp);
    }

    fn resolve_alias<'a>(&'a self, mut name: &'a str) -> (&'a str, bool) {
        let mut is_len_derived = false;
        for _ in 0..4 {
            let Some((_, target, via_len)) = self.aliases.iter().rev().find(|(k, _, _)| k == name)
            else {
                break;
            };
            is_len_derived |= *via_len;
            name = target.as_str();
        }
        (name, is_len_derived)
    }

    fn record_local_alias(&mut self, local: &syn::Local) {
        if let Some(init) = &local.init
            && let syn::Pat::Ident(pi) = &local.pat
            && let Some((src, is_len)) = extract_local_alias_source(&init.expr)
        {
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
        if self.bounded.contains_str(raw_ident) || self.bounded.contains_str(resolved) {
            return;
        }
        let Some(param_kind) = classify_param(self.sctx.sig, resolved) else {
            return;
        };
        let has_cmp = self.sctx.len_cmp_idents.contains(raw_ident)
            || self.sctx.len_cmp_idents.contains(resolved);
        let is_delegating = matches!(
            self.sctx.fn_name,
            "with_capacity" | "reserve" | "reserve_exact"
        );
        let is_sample = self.sctx.fn_name.starts_with("sample_") && !self.sctx.returns_fallible;
        let allow_exposed = !self.sctx.is_private_helper
            && (!self.sctx.is_restricted_vis
                || self.sctx.returns_fallible
                || sig_has_max_bound_param(self.sctx.sig));
        let (should_flag, arg_display) = match cap_arg {
            CapacityArg::DirectIdent(_) if param_kind == ParamKind::UnsignedInt => (
                has_cmp || (allow_exposed && !is_delegating && !is_sample),
                raw_ident.to_owned(),
            ),
            CapacityArg::LenReceiver(_) | CapacityArg::DirectIdent(_)
                if matches!(cap_arg, CapacityArg::LenReceiver(_)) || is_len_derived =>
            {
                let non_vec = param_kind != ParamKind::OwnedVecOrString;
                let flag = if is_reserve_method {
                    param_kind != ParamKind::GenericSlice
                        && (has_cmp || (allow_exposed && !is_delegating && non_vec))
                } else {
                    has_cmp
                        || (!self.sctx.is_private_helper
                            && (sig_has_max_bound_param(self.sctx.sig)
                                || (is_assoc_with_capacity
                                    && self.sctx.returns_fallible
                                    && non_vec)))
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
                            self.scoped(|v| v.visit_expr(diverge));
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
        if let Some((ty, method, arg, is_res, line)) =
            classify_capacity_call(ec, self.sctx.type_aliases)
        {
            let is_assoc = !is_res && !matches!(ty, "Vec" | "VecDeque" | "BinaryHeap" | "String");
            self.check_capacity_sink(&format!("{ty}::{method}"), &arg, is_assoc, is_res, line);
        }
        visit::visit_expr_call(self, ec);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast ExprMethodCall) {
        if mc.args.len() == 1
            && let Some(sink) = with_stripped_ident(&mc.method, |m| match m {
                "reserve" => Some("reserve"),
                "reserve_exact" => Some("reserve_exact"),
                _ => None,
            })
            && let Some(cap_arg) = mc.args.first().and_then(extract_unclamped_capacity_arg)
            && !receiver_is_non_collection_param(
                self.sctx.sig,
                &mc.receiver,
                self.sctx.type_aliases,
            )
        {
            let line = mc.method.span().start().line.max(1);
            self.check_capacity_sink(&format!(".{sink}"), &cap_arg, false, true, line);
        }
        visit::visit_expr_method_call(self, mc);
    }

    fn visit_expr_if(&mut self, eif: &'ast ExprIf) {
        self.visit_expr(&eif.cond);
        self.scoped(|v| {
            cond_is_upper_bound_acceptance(&eif.cond, &mut v.bounded);
            v.visit_block(&eif.then_branch);
        });
        if let Some((_, else_expr)) = &eif.else_branch {
            self.scoped(|v| {
                cond_is_upper_bound_rejection(&eif.cond, &mut v.bounded);
                v.visit_expr(else_expr);
            });
            if expr_is_exit(else_expr) {
                cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
            }
        }
        if block_always_exits(&eif.then_branch) {
            cond_is_upper_bound_rejection(&eif.cond, &mut self.bounded);
        }
    }

    fn visit_expr_block(&mut self, eb: &'ast ExprBlock) {
        self.scoped(|v| v.visit_block(&eb.block));
    }

    fn visit_expr_match(&mut self, em: &'ast ExprMatch) {
        self.visit_expr(&em.expr);
        for arm in &em.arms {
            self.scoped(|v| {
                if let Some((_, guard)) = &arm.guard {
                    v.visit_expr(guard);
                }
                v.visit_expr(&arm.body);
            });
        }
    }

    fn visit_expr_closure(&mut self, ec: &'ast ExprClosure) {
        self.scoped(|v| v.visit_expr(&ec.body));
    }

    fn visit_expr_async(&mut self, ea: &'ast ExprAsync) {
        self.scoped(|v| v.visit_block(&ea.block));
    }

    fn visit_expr_for_loop(&mut self, ef: &'ast ExprForLoop) {
        self.visit_expr(&ef.expr);
        self.scoped(|v| v.visit_block(&ef.body));
    }

    fn visit_expr_while(&mut self, ew: &'ast ExprWhile) {
        self.visit_expr(&ew.cond);
        self.scoped(|v| {
            cond_is_upper_bound_acceptance(&ew.cond, &mut v.bounded);
            v.visit_block(&ew.body);
        });
    }

    fn visit_expr_loop(&mut self, el: &'ast ExprLoop) {
        self.scoped(|v| v.visit_block(&el.body));
    }

    fn visit_expr_macro(&mut self, em: &'ast ExprMacro) {
        record_assert_upper_bound(&em.mac, &mut self.bounded);
        visit::visit_expr_macro(self, em);
    }
}

fn collect_len_cmp_idents(block: &Block) -> HashSet<String> {
    let mut out = HashSet::new();
    let _ = walk_block_prod_prunable(block, false, |ev, _| {
        if let AstEvent::Expr(Expr::Binary(n)) = ev
            && matches!(
                n.op,
                BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Lt(_) | BinOp::Le(_)
            )
        {
            for (a, b) in [(&n.left, &n.right), (&n.right, &n.left)] {
                if let Some(id) = extract_capacity_subject_ident(a)
                    && expr_looks_like_bound_const_or_param(b)
                {
                    out.insert(id);
                }
            }
        }
        WalkAction::Continue
    });
    out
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
    let mut found = false;
    let _ = walk_block_prod_prunable(&m.block, false, |ev, _| {
        found |= match ev {
            AstEvent::Expr(Expr::Path(ep)) => ep
                .path
                .segments
                .iter()
                .any(|s| ident_in_raw(&s.ident, GUARDS)),
            AstEvent::Expr(Expr::MethodCall(mc)) => ident_in_raw(&mc.method, GUARDS),
            AstEvent::Expr(Expr::Field(ef)) => {
                matches!(&ef.member, syn::Member::Named(id) if ident_in_raw(id, GUARDS))
            }
            _ => false,
        };
        WalkAction::Continue
    });
    if !found {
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
    let file = ctx.parsed.file();
    let has_pub_fn = file
        .items
        .iter()
        .any(|it| matches!(it, Item::Fn(f) if !matches!(f.vis, syn::Visibility::Inherited)));
    let type_aliases = collect_collection_type_aliases(file);
    let mut findings = Vec::new();
    let skip_test = ctx.skip_cfg_test();
    let scan =
        |sig: &syn::Signature, block: &Block, priv_h: bool, restr: bool, out: &mut Vec<_>| {
            let fn_name = ident_to_owned_stripped(&sig.ident);
            let sctx = ScanCtx {
                fn_name: &fn_name,
                sig,
                type_aliases: &type_aliases,
                returns_fallible: fn_returns_fallible(sig),
                len_cmp_idents: collect_len_cmp_idents(block),
                is_private_helper: priv_h,
                is_restricted_vis: restr,
            };
            UnboundedCapacityVisitor {
                sctx: &sctx,
                bounded: ScopedBoundedSet::default(),
                aliases: Vec::new(),
                findings: out,
            }
            .visit_block(block);
        };
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => {
            let priv_h = matches!(f.vis, syn::Visibility::Inherited) && has_pub_fn;
            let restr = matches!(f.vis, syn::Visibility::Restricted(_));
            scan(&f.sig, &f.block, priv_h, restr, &mut findings);
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    let priv_h =
                        matches!(m.vis, syn::Visibility::Inherited) && imp.trait_.is_none();
                    let restr = matches!(m.vis, syn::Visibility::Restricted(_));
                    scan(&m.sig, &m.block, priv_h, restr, &mut findings);
                    audit_durable_queue_enqueue_admission(imp, m, &mut findings);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(blk) = &m.default
                    && !(skip_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    scan(&m.sig, blk, false, false, &mut findings);
                }
            }
        }
        _ => {}
    });
    struct_fields::audit_unbounded_struct_fields(ctx, opts, &mut findings);
    findings
}
