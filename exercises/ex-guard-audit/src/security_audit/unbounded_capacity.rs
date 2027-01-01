//! قاعدة تدقيق AST لمنع التخصيص المسبق (`with_capacity(<ident>.len())`) قبل التحقق من
//! سقف أعلى (upper bound) على طول المدخلات غير الموثوقة عبر جميع أنواع المجموعات والحزم.

use std::collections::HashSet;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{ident_in_raw, ident_to_owned_stripped, unwrap_expr_parens_groups};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ExprCall, ExprIf, ExprMacro, ImplItem, Item, Stmt, TraitItem, UnOp};

use super::SecurityAuditFinding;

const COLLECTION_TYPES: &[&str] = &[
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

const ASSOCIATIVE_TYPES: &[&str] = &[
    "HashMap",
    "BTreeMap",
    "HashSet",
    "BTreeSet",
    "IndexMap",
    "IndexSet",
    "FxHashMap",
    "FxHashSet",
    "AHashMap",
    "AHashSet",
];

fn is_associative_collection(ty_name: &str) -> bool {
    ASSOCIATIVE_TYPES.contains(&ty_name)
}

fn expr_looks_like_bound_const_or_param(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) => ep.path.segments.last().is_some_and(|seg| {
            let lower = ident_to_owned_stripped(&seg.ident).to_ascii_lowercase();
            !lower.contains("stack")
                && (lower.starts_with("min_")
                    || lower.starts_with("max_")
                    || lower.ends_with("_min")
                    || lower.ends_with("_max")
                    || lower == "min"
                    || lower == "max"
                    || lower == "limit"
                    || lower.ends_with("_limit")
                    || lower.ends_with("_cap")
                    || lower.ends_with("_bound"))
        }),
        Expr::Field(ef) => {
            if let syn::Member::Named(id) = &ef.member {
                let lower = ident_to_owned_stripped(id).to_ascii_lowercase();
                lower.starts_with("min_")
                    || lower.starts_with("max_")
                    || lower.ends_with("_min")
                    || lower.ends_with("_max")
                    || lower == "limit"
            } else {
                false
            }
        }
        _ => false,
    }
}

fn extract_len_receiver_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty() => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&mc.receiver)
                && ep.qself.is_none()
                && let Some(id) = ep.path.get_ident()
            {
                return Some(ident_to_owned_stripped(id));
            }
            None
        }
        _ => None,
    }
}

fn expr_contains_clamp_min(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) if mc.method == "min" => true,
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                && ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "min" || s.ident == "clamp")
            {
                return true;
            }
            false
        }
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
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) => ep.path.segments.last().is_some_and(|seg| {
            let s = ident_to_owned_stripped(&seg.ident).to_ascii_lowercase();
            s == "min" || s.starts_with("min_") || s.ends_with("_min")
        }),
        Expr::Field(ef) => {
            if let syn::Member::Named(id) = &ef.member {
                let s = ident_to_owned_stripped(id).to_ascii_lowercase();
                s == "min" || s.starts_with("min_") || s.ends_with("_min")
            } else {
                false
            }
        }
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(li),
            ..
        }) => li.base10_parse::<usize>().is_ok_and(|v| v <= 1),
        _ => false,
    }
}

fn cond_is_upper_bound_rejection(cond: &Expr, out: &mut HashSet<String>) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::Or(_)) => {
            cond_is_upper_bound_rejection(&eb.left, out);
            cond_is_upper_bound_rejection(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_len_receiver_ident(&eb.left) {
                match eb.op {
                    BinOp::Gt(_) => {
                        out.insert(id);
                    }
                    BinOp::Ge(_) if !expr_looks_like_lower_bound(&eb.right) => {
                        out.insert(id);
                    }
                    _ => {}
                }
            } else if let Some(id) = extract_len_receiver_ident(&eb.right) {
                match eb.op {
                    BinOp::Lt(_) => {
                        out.insert(id);
                    }
                    BinOp::Le(_) if !expr_looks_like_lower_bound(&eb.left) => {
                        out.insert(id);
                    }
                    _ => {}
                }
            }
        }
        Expr::Unary(eu) if matches!(eu.op, UnOp::Not(_)) => {
            cond_is_upper_bound_acceptance(&eu.expr, out);
        }
        _ => {}
    }
}

fn cond_is_upper_bound_acceptance(cond: &Expr, out: &mut HashSet<String>) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            cond_is_upper_bound_acceptance(&eb.left, out);
            cond_is_upper_bound_acceptance(&eb.right, out);
        }
        Expr::Binary(eb) => {
            if let Some(id) = extract_len_receiver_ident(&eb.left) {
                if matches!(eb.op, BinOp::Le(_) | BinOp::Lt(_)) {
                    out.insert(id);
                }
            } else if let Some(id) = extract_len_receiver_ident(&eb.right)
                && matches!(eb.op, BinOp::Ge(_) | BinOp::Gt(_))
            {
                out.insert(id);
            }
        }
        _ => {}
    }
}

fn block_always_exits(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_is_exit(e),
        Stmt::Macro(sm) => sm
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| ident_in_raw(&s.ident, &["panic", "unreachable", "bail"])),
        _ => false,
    })
}

fn expr_is_exit(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Macro(em) => em
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| ident_in_raw(&s.ident, &["panic", "unreachable", "bail"])),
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
    if segs.len() < 2 || segs.last().map(String::as_str) != Some("with_capacity") {
        return None;
    }
    let ty_name = segs[segs.len() - 2].as_str();
    let &matched_ty = COLLECTION_TYPES.iter().find(|&&c| c == ty_name)?;
    if ec.args.len() != 1 {
        return None;
    }
    let ident = extract_unclamped_len_ident(&ec.args[0])?;
    let line = ec.func.span().start().line.max(1);
    Some((matched_ty, ident, line))
}

fn fn_returns_fallible(sig: &syn::Signature) -> bool {
    let syn::ReturnType::Type(_, ret_ty) = &sig.output else {
        return false;
    };
    matches!(
        ret_ty.as_ref(),
        syn::Type::Path(tp) if tp.path.segments.last().is_some_and(|s| s.ident == "Result" || s.ident == "Option")
    )
}

enum ParamKind {
    NotParam,
    Borrowed,
    OwnedVecOrString,
    OtherOwned,
}

fn classify_param(sig: &syn::Signature, ident: &str) -> ParamKind {
    for arg in &sig.inputs {
        let syn::FnArg::Typed(pt) = arg else {
            continue;
        };
        let syn::Pat::Ident(pi) = pt.pat.as_ref() else {
            continue;
        };
        if ident_to_owned_stripped(&pi.ident) != ident {
            continue;
        }
        return match pt.ty.as_ref() {
            syn::Type::Reference(_) => ParamKind::Borrowed,
            syn::Type::Path(tp)
                if tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "Vec" || s.ident == "String") =>
            {
                ParamKind::OwnedVecOrString
            }
            _ => ParamKind::OtherOwned,
        };
    }
    ParamKind::NotParam
}

fn sig_has_max_bound_param(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| {
        if let syn::FnArg::Typed(pt) = arg
            && let syn::Pat::Ident(pi) = pt.pat.as_ref()
        {
            let lower = ident_to_owned_stripped(&pi.ident).to_ascii_lowercase();
            lower.starts_with("max_")
                || lower.ends_with("_max")
                || lower == "max"
                || lower == "limit"
                || lower.ends_with("_limit")
        } else {
            false
        }
    })
}

fn record_try_validated_len_args(expr: &Expr, bounded: &mut HashSet<String>) {
    if let Expr::Try(et) = unwrap_expr_parens_groups(expr) {
        let args: Vec<&Expr> = match unwrap_expr_parens_groups(&et.expr) {
            Expr::Call(ec) => ec.args.iter().collect(),
            Expr::MethodCall(mc) => mc.args.iter().collect(),
            _ => Vec::new(),
        };
        for arg in args {
            if let Some(id) = extract_len_receiver_ident(arg) {
                bounded.insert(id);
            }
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
    bounded: &mut HashSet<String>,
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

fn record_assert_upper_bound(mac: &syn::Macro, bounded: &mut HashSet<String>) {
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
    bounded: &mut HashSet<String>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if block_always_exits(&eif.then_branch) {
        cond_is_upper_bound_rejection(&eif.cond, bounded);
    }
    let mut then_bounded = bounded.clone();
    cond_is_upper_bound_acceptance(&eif.cond, &mut then_bounded);
    scan_block_for_unbounded_capacity(&eif.then_branch, sctx, &mut then_bounded, findings);
    if let Some((_, else_expr)) = &eif.else_branch {
        let mut else_bounded = bounded.clone();
        if expr_is_exit(else_expr) {
            cond_is_upper_bound_acceptance(&eif.cond, bounded);
        }
        cond_is_upper_bound_rejection(&eif.cond, &mut else_bounded);
        scan_expr_for_unbounded_capacity(else_expr, sctx, &mut else_bounded, findings);
    }
}

fn scan_expr_for_unbounded_capacity(
    expr: &Expr,
    sctx: &ScanCtx<'_>,
    bounded: &mut HashSet<String>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match unwrap_expr_parens_groups(expr) {
        Expr::Call(ec) => {
            if let Some((coll_ty, ident, line)) = is_collection_with_capacity_call(ec)
                && !bounded.contains(&ident)
            {
                let param_kind = classify_param(sctx.sig, &ident);
                let ident_has_len_cmp = sctx.len_cmp_idents.contains(&ident);
                let has_max_param = sig_has_max_bound_param(sctx.sig);
                let is_assoc = is_associative_collection(coll_ty);
                let should_flag = if matches!(param_kind, ParamKind::NotParam) {
                    false
                } else if ident_has_len_cmp {
                    true
                } else if sctx.is_private_helper {
                    false
                } else if has_max_param {
                    true
                } else {
                    is_assoc
                        && sctx.returns_fallible
                        && matches!(param_kind, ParamKind::Borrowed | ParamKind::OtherOwned)
                };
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
            let mut inner = bounded.clone();
            scan_block_for_unbounded_capacity(&eb.block, sctx, &mut inner, findings);
        }
        Expr::Macro(ExprMacro { mac, .. }) => record_assert_upper_bound(mac, bounded),
        Expr::Match(em) => {
            for arm in &em.arms {
                let mut arm_bounded = bounded.clone();
                scan_expr_for_unbounded_capacity(&arm.body, sctx, &mut arm_bounded, findings);
            }
        }
        _ => {}
    }
}

fn collect_len_cmp_idents(block: &Block) -> HashSet<String> {
    struct LenCmpFinder {
        idents: HashSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for LenCmpFinder {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(
                node.op,
                BinOp::Gt(_) | BinOp::Ge(_) | BinOp::Lt(_) | BinOp::Le(_)
            ) {
                if let Some(id) = extract_len_receiver_ident(&node.left)
                    && expr_looks_like_bound_const_or_param(&node.right)
                {
                    self.idents.insert(id);
                }
                if let Some(id) = extract_len_receiver_ident(&node.right)
                    && expr_looks_like_bound_const_or_param(&node.left)
                {
                    self.idents.insert(id);
                }
            }
            syn::visit::visit_expr_binary(self, node);
        }
    }
    let mut finder = LenCmpFinder {
        idents: HashSet::new(),
    };
    syn::visit::visit_block(&mut finder, block);
    finder.idents
}

fn audit_fn_block(
    sig: &syn::Signature,
    block: &Block,
    is_private_helper: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = ident_to_owned_stripped(&sig.ident);
    let mut bounded = HashSet::new();
    let sctx = ScanCtx {
        fn_name: &fn_name,
        sig,
        returns_fallible: fn_returns_fallible(sig),
        len_cmp_idents: collect_len_cmp_idents(block),
        is_private_helper,
    };
    scan_block_for_unbounded_capacity(block, &sctx, &mut bounded, findings);
}

/// يدقّق جميع الدوال الإنتاجية بحثًا عن استدعاءات `with_capacity(<ident>.len())` على أي نوع مجموعة
/// دون فحص سقف أعلى مسبق (ويرفض فحوصات الحدّ الأدنى مثل `entries.len() >= MIN_KEYS`).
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
            let is_priv = matches!(f.vis, syn::Visibility::Inherited) && has_pub_fn;
            audit_fn_block(&f.sig, &f.block, is_priv, &mut findings);
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(ctx.skip_cfg_test() && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    let is_priv =
                        matches!(m.vis, syn::Visibility::Inherited) && imp.trait_.is_none();
                    audit_fn_block(&m.sig, &m.block, is_priv, &mut findings);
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
    findings
}
