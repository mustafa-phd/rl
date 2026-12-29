//! حارسان جديدان على مستوى شجرة `syn` 2 AST:
//! 1. `ebpf_unchecked_data_add`: يرفض الجمع غير المفحوص (`+` / `+=`) على `ctx.data()` في شيفرة eBPF.
//! 2. `extern_c_catch_unwind`: يرفض دوال `extern "C" fn` في بيئة `std` التي تفتقر إلى `std::panic::catch_unwind`.

use std::collections::HashSet;

use ex_ast_core::ast::{
    ItemWalkOptions, LexicalScopeStack, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only,
    walk_expanded_items,
};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, ident_eq_raw, strip_raw_ident, unwrap_expr_parens_groups,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, ImplItem, Item, Pat, Signature, Stmt, TraitItem};

use super::SecurityAuditFinding;

// ---------------------------------------------------------------------------
// 1. eBPF unchecked `ctx.data() + ...` guard
// ---------------------------------------------------------------------------

fn expr_is_data_tainted(expr: &Expr, tainted: &LexicalScopeStack<bool>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => mc.args.is_empty() && ident_eq_raw(&mc.method, "data"),
        Expr::Cast(ec) => expr_is_data_tainted(&ec.expr, tainted),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            tainted.is_ident_active(&ep.path.segments[0].ident)
        }
        Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
            expr_is_data_tainted(&eb.left, tainted) || expr_is_data_tainted(&eb.right, tainted)
        }
        _ => false,
    }
}

fn bind_ebpf_pat(pat: &Pat, init_expr: &Expr, tainted: &mut LexicalScopeStack<bool>) {
    match pat {
        Pat::Type(pt) => bind_ebpf_pat(&pt.pat, init_expr, tainted),
        Pat::Paren(pp) => bind_ebpf_pat(&pp.pat, init_expr, tainted),
        Pat::Reference(pr) => bind_ebpf_pat(&pr.pat, init_expr, tainted),
        Pat::Ident(pi) => {
            let val = expr_is_data_tainted(init_expr, tainted);
            tainted.bind(strip_raw_ident(&pi.ident), val);
            if let Some((_, sub)) = &pi.subpat {
                bind_ebpf_pat(sub, init_expr, tainted);
            }
        }
        Pat::Tuple(pt) => {
            if let Expr::Tuple(et) = unwrap_expr_parens_groups(init_expr) {
                if let Some(rest_pos) = pt.elems.iter().position(|p| matches!(p, Pat::Rest(_))) {
                    for (p, e) in pt.elems.iter().take(rest_pos).zip(et.elems.iter()) {
                        bind_ebpf_pat(p, e, tainted);
                    }
                    for (p, e) in pt
                        .elems
                        .iter()
                        .skip(rest_pos + 1)
                        .rev()
                        .zip(et.elems.iter().rev())
                    {
                        bind_ebpf_pat(p, e, tainted);
                    }
                } else {
                    for (idx, p) in pt.elems.iter().enumerate() {
                        if let Some(e) = et.elems.get(idx) {
                            bind_ebpf_pat(p, e, tainted);
                        } else {
                            tainted.bind_pat(p, false);
                        }
                    }
                }
            } else {
                let val = expr_is_data_tainted(init_expr, tainted);
                tainted.bind_pat(pat, val);
            }
        }
        _ => {
            let val = expr_is_data_tainted(init_expr, tainted);
            tainted.bind_pat(pat, val);
        }
    }
}

fn bind_cond_let_ebpf(cond: &Expr, tainted: &mut LexicalScopeStack<bool>) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Let(el) => bind_ebpf_pat(&el.pat, &el.expr, tainted),
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            bind_cond_let_ebpf(&eb.left, tainted);
            bind_cond_let_ebpf(&eb.right, tainted);
        }
        _ => {}
    }
}

fn record_ebpf_finding(
    line: usize,
    op_str: &str,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    if seen_lines.insert(line) {
        findings.push(SecurityAuditFinding {
            audit: "ebpf_unchecked_data_add",
            kind: "ebpf_unchecked_data_add",
            line,
            item_name: item_name.to_owned(),
            detail: format!(
                "ebpf-bounds lint: unchecked `{op_str}` arithmetic on `ctx.data()` can overflow; use `checked_add(...)` before comparing against `ctx.data_end()`"
            ),
        });
    }
}

fn scan_ebpf_expr_scoped(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<bool>,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match expr {
        Expr::Binary(eb) => {
            if matches!(eb.op, BinOp::Add(_))
                && (expr_is_data_tainted(&eb.left, tainted)
                    || expr_is_data_tainted(&eb.right, tainted))
            {
                record_ebpf_finding(
                    eb.op.span().start().line.max(1),
                    "+",
                    item_name,
                    seen_lines,
                    findings,
                );
            } else if matches!(eb.op, BinOp::AddAssign(_))
                && expr_is_data_tainted(&eb.left, tainted)
            {
                record_ebpf_finding(
                    eb.op.span().start().line.max(1),
                    "+=",
                    item_name,
                    seen_lines,
                    findings,
                );
            }
            scan_ebpf_expr_scoped(&eb.left, tainted, item_name, seen_lines, findings);
            scan_ebpf_expr_scoped(&eb.right, tainted, item_name, seen_lines, findings);
        }
        Expr::Assign(ea) => {
            scan_ebpf_expr_scoped(&ea.right, tainted, item_name, seen_lines, findings);
            scan_ebpf_expr_scoped(&ea.left, tainted, item_name, seen_lines, findings);
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ea.left)
                && ep.qself.is_none()
                && ep.path.segments.len() == 1
            {
                let rhs_tainted = expr_is_data_tainted(&ea.right, tainted);
                tainted.assign(&strip_raw_ident(&ep.path.segments[0].ident), rhs_tainted);
            }
        }
        Expr::Block(eb) => {
            scan_ebpf_block_scoped(&eb.block, tainted, item_name, seen_lines, findings);
        }
        Expr::Unsafe(eu) => {
            scan_ebpf_block_scoped(&eu.block, tainted, item_name, seen_lines, findings);
        }
        Expr::Async(ea) => {
            scan_ebpf_block_scoped(&ea.block, tainted, item_name, seen_lines, findings);
        }
        Expr::If(ei) => {
            scan_ebpf_expr_scoped(&ei.cond, tainted, item_name, seen_lines, findings);
            tainted.in_scope(|sub| {
                bind_cond_let_ebpf(&ei.cond, sub);
                scan_ebpf_block_scoped(&ei.then_branch, sub, item_name, seen_lines, findings);
            });
            if let Some((_, else_expr)) = &ei.else_branch {
                tainted.in_scope(|sub| {
                    scan_ebpf_expr_scoped(else_expr, sub, item_name, seen_lines, findings);
                });
            }
        }
        Expr::While(ew) => {
            scan_ebpf_expr_scoped(&ew.cond, tainted, item_name, seen_lines, findings);
            tainted.in_scope(|sub| {
                bind_cond_let_ebpf(&ew.cond, sub);
                scan_ebpf_block_scoped(&ew.body, sub, item_name, seen_lines, findings);
            });
        }
        Expr::Loop(el) => {
            scan_ebpf_block_scoped(&el.body, tainted, item_name, seen_lines, findings);
        }
        Expr::ForLoop(ef) => {
            scan_ebpf_expr_scoped(&ef.expr, tainted, item_name, seen_lines, findings);
            tainted.in_scope(|sub| {
                sub.bind_pat(&ef.pat, false);
                scan_ebpf_block_scoped(&ef.body, sub, item_name, seen_lines, findings);
            });
        }
        Expr::Match(em) => {
            scan_ebpf_expr_scoped(&em.expr, tainted, item_name, seen_lines, findings);
            for arm in &em.arms {
                tainted.in_scope(|sub| {
                    bind_ebpf_pat(&arm.pat, &em.expr, sub);
                    if let Some((_, g)) = &arm.guard {
                        scan_ebpf_expr_scoped(g, sub, item_name, seen_lines, findings);
                    }
                    scan_ebpf_expr_scoped(&arm.body, sub, item_name, seen_lines, findings);
                });
            }
        }
        Expr::Closure(ec) => {
            tainted.in_scope(|sub| {
                for pat in &ec.inputs {
                    sub.bind_pat(pat, false);
                }
                scan_ebpf_expr_scoped(&ec.body, sub, item_name, seen_lines, findings);
            });
        }
        other => scan_ebpf_expr_children(other, tainted, item_name, seen_lines, findings),
    }
}

fn scan_ebpf_expr_children(
    expr: &Expr,
    tainted: &mut LexicalScopeStack<bool>,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match expr {
        Expr::Call(ec) => {
            scan_ebpf_expr_scoped(&ec.func, tainted, item_name, seen_lines, findings);
            for arg in &ec.args {
                scan_ebpf_expr_scoped(arg, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::MethodCall(mc) => {
            scan_ebpf_expr_scoped(&mc.receiver, tainted, item_name, seen_lines, findings);
            for arg in &mc.args {
                scan_ebpf_expr_scoped(arg, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                scan_ebpf_expr_scoped(elem, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                scan_ebpf_expr_scoped(elem, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Struct(es) => {
            for f in &es.fields {
                scan_ebpf_expr_scoped(&f.expr, tainted, item_name, seen_lines, findings);
            }
            if let Some(rest) = &es.rest {
                scan_ebpf_expr_scoped(rest, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Field(ef) => {
            scan_ebpf_expr_scoped(&ef.base, tainted, item_name, seen_lines, findings);
        }
        Expr::Index(ei) => {
            scan_ebpf_expr_scoped(&ei.expr, tainted, item_name, seen_lines, findings);
            scan_ebpf_expr_scoped(&ei.index, tainted, item_name, seen_lines, findings);
        }
        Expr::Cast(ec) => {
            scan_ebpf_expr_scoped(&ec.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Reference(er) => {
            scan_ebpf_expr_scoped(&er.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Unary(eu) => {
            scan_ebpf_expr_scoped(&eu.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Paren(ep) => {
            scan_ebpf_expr_scoped(&ep.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Group(eg) => {
            scan_ebpf_expr_scoped(&eg.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Try(et) => {
            scan_ebpf_expr_scoped(&et.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Await(ea) => {
            scan_ebpf_expr_scoped(&ea.base, tainted, item_name, seen_lines, findings);
        }
        Expr::Let(el) => {
            scan_ebpf_expr_scoped(&el.expr, tainted, item_name, seen_lines, findings);
        }
        Expr::Return(er) => {
            if let Some(e) = &er.expr {
                scan_ebpf_expr_scoped(e, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Break(eb) => {
            if let Some(e) = &eb.expr {
                scan_ebpf_expr_scoped(e, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Range(er) => {
            if let Some(s) = &er.start {
                scan_ebpf_expr_scoped(s, tainted, item_name, seen_lines, findings);
            }
            if let Some(e) = &er.end {
                scan_ebpf_expr_scoped(e, tainted, item_name, seen_lines, findings);
            }
        }
        Expr::Repeat(er) => {
            scan_ebpf_expr_scoped(&er.expr, tainted, item_name, seen_lines, findings);
            scan_ebpf_expr_scoped(&er.len, tainted, item_name, seen_lines, findings);
        }
        Expr::RawAddr(ra) => {
            scan_ebpf_expr_scoped(&ra.expr, tainted, item_name, seen_lines, findings);
        }
        _ => {}
    }
}

fn scan_ebpf_block_scoped(
    block: &Block,
    tainted: &mut LexicalScopeStack<bool>,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    tainted.in_scope(|sub| {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        scan_ebpf_expr_scoped(&init.expr, sub, item_name, seen_lines, findings);
                        if let Some((_, div)) = &init.diverge {
                            sub.in_scope(|div_sub| {
                                scan_ebpf_expr_scoped(
                                    div, div_sub, item_name, seen_lines, findings,
                                );
                            });
                        }
                        bind_ebpf_pat(&local.pat, &init.expr, sub);
                    } else {
                        sub.bind_pat(&local.pat, false);
                    }
                }
                Stmt::Expr(expr, _) => {
                    scan_ebpf_expr_scoped(expr, sub, item_name, seen_lines, findings);
                }
                Stmt::Item(_) | Stmt::Macro(_) => {}
            }
        }
    });
}

fn scan_ebpf_block(
    block: &Block,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut tainted = LexicalScopeStack::new();
    scan_ebpf_block_scoped(block, &mut tainted, item_name, seen_lines, findings);
}

fn scan_ebpf_expr(
    expr: &Expr,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut tainted = LexicalScopeStack::new();
    scan_ebpf_expr_scoped(expr, &mut tainted, item_name, seen_lines, findings);
}

/// يرصد الجمع غير المفحوص (`+` أو `+=`) على `ctx.data()` في شيفرة eBPF.
#[must_use]
pub fn audit_ebpf_unchecked_data_add(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_ebpf_unchecked_data_add_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_ebpf_unchecked_data_add`].
#[must_use]
pub fn audit_ebpf_unchecked_data_add_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut seen_lines = HashSet::new();
    let opts = ItemWalkOptions::default()
        .with_fn_blocks(true)
        .with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _| {
        let is_skipped = |attrs: &[syn::Attribute]| {
            attrs_is_false_in_prod(attrs)
                || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
        };
        match item {
            Item::Fn(f) if !is_skipped(&f.attrs) => {
                let name = strip_raw_ident(&f.sig.ident);
                scan_ebpf_block(&f.block, &name, &mut seen_lines, &mut findings);
            }
            Item::Impl(imp) if !is_skipped(&imp.attrs) => {
                for ii in &imp.items {
                    match ii {
                        ImplItem::Fn(m) if !is_skipped(&m.attrs) => {
                            let name = strip_raw_ident(&m.sig.ident);
                            scan_ebpf_block(&m.block, &name, &mut seen_lines, &mut findings);
                        }
                        ImplItem::Const(c) if !is_skipped(&c.attrs) => {
                            let name = strip_raw_ident(&c.ident);
                            scan_ebpf_expr(&c.expr, &name, &mut seen_lines, &mut findings);
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) if !is_skipped(&tr.attrs) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && !is_skipped(&m.attrs)
                        && let Some(blk) = &m.default
                    {
                        let name = strip_raw_ident(&m.sig.ident);
                        scan_ebpf_block(blk, &name, &mut seen_lines, &mut findings);
                    }
                }
            }
            Item::Const(c) if !is_skipped(&c.attrs) => {
                let name = strip_raw_ident(&c.ident);
                scan_ebpf_expr(&c.expr, &name, &mut seen_lines, &mut findings);
            }
            Item::Static(s) if !is_skipped(&s.attrs) => {
                let name = strip_raw_ident(&s.ident);
                scan_ebpf_expr(&s.expr, &name, &mut seen_lines, &mut findings);
            }
            _ => {}
        }
    });
    findings
}

// ---------------------------------------------------------------------------
// 2. Strict `extern "C"` requires `std::panic::catch_unwind` guard
// ---------------------------------------------------------------------------

fn file_is_no_std(parsed: &ParsedSource) -> bool {
    parsed.file().attrs.iter().any(|attr| {
        if attr.path().is_ident("no_std") {
            return true;
        }
        if attr.path().is_ident("cfg_attr") {
            let mut found = false;
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("no_std") {
                    found = true;
                }
                Ok(())
            });
            return found;
        }
        false
    })
}

fn sig_is_non_unwind_extern(sig: &Signature) -> bool {
    let Some(abi) = &sig.abi else {
        return false;
    };
    match &abi.name {
        None => true,
        Some(lit) => {
            let val = lit.value();
            val != "Rust" && !val.ends_with("-unwind")
        }
    }
}

/// يرفض دوال `extern "C" fn` في بيئة `std` التي لا تحيط جسمها بـ `std::panic::catch_unwind`
/// (دون استثناء دوال الأعداد الصحيحة غير القابلة للذعر وفق القاعدة التعليمية).
#[must_use]
pub fn audit_extern_c_requires_catch_unwind(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_extern_c_requires_catch_unwind_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_extern_c_requires_catch_unwind`].
#[must_use]
pub fn audit_extern_c_requires_catch_unwind_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    if file_is_no_std(parsed) {
        return Vec::new();
    }
    let mut ctx = crate::ffi_audit::FileFfiContext::new(parsed, false);
    ctx.collect_ffi_items(parsed, skip_cfg_test);

    let opts = ItemWalkOptions::default()
        .with_fn_blocks(true)
        .with_skip_cfg_test(skip_cfg_test);
    let mut findings = Vec::new();
    let is_skipped = |attrs: &[syn::Attribute]| {
        attrs_is_false_in_prod(attrs)
            || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
    };
    let mut check_fn = |attrs: &[syn::Attribute],
                        sig: &Signature,
                        block: &Block,
                        mod_path: &[String]| {
        if is_skipped(attrs) || !sig_is_non_unwind_extern(sig) {
            return;
        }
        if !crate::ffi_audit::unwind::block_is_guarded_by_catch_unwind(sig, block, &ctx, mod_path) {
            let name = strip_raw_ident(&sig.ident);
            let detail = format!(
                "ffi-unwind lint: `extern \"C\" fn {name}` must wrap its body in `std::panic::catch_unwind` to prevent unwinding across the FFI boundary"
            );
            findings.push(SecurityAuditFinding {
                audit: "extern_c_catch_unwind",
                kind: "extern_c_missing_catch_unwind",
                line: sig.ident.span().start().line.max(1),
                item_name: name,
                detail,
            });
        }
    };

    walk_expanded_items(parsed, opts, &mut |item, walk_ctx| match item {
        Item::Fn(f) => check_fn(&f.attrs, &f.sig, &f.block, walk_ctx.mod_path),
        Item::Impl(imp) if !is_skipped(&imp.attrs) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_fn(&m.attrs, &m.sig, &m.block, walk_ctx.mod_path);
                }
            }
        }
        _ => {}
    });
    findings
}
