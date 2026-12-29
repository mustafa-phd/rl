//! حارسان جديدان على مستوى شجرة `syn` 2 AST:
//! 1. `ebpf_unchecked_data_add`: يرفض الجمع غير المفحوص (`+` / `+=`) على `ctx.data()` في شيفرة eBPF.
//! 2. `extern_c_catch_unwind`: يرفض دوال `extern "C" fn` في بيئة `std` التي تفتقر إلى `std::panic::catch_unwind`.

use std::collections::HashSet;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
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

fn expr_is_data_call(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => mc.args.is_empty() && ident_eq_raw(&mc.method, "data"),
        Expr::Cast(ec) => expr_is_data_call(&ec.expr),
        _ => false,
    }
}

fn expr_is_data_tainted(expr: &Expr, tainted: &HashSet<String>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => mc.args.is_empty() && ident_eq_raw(&mc.method, "data"),
        Expr::Cast(ec) => expr_is_data_tainted(&ec.expr, tainted),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            let ident = strip_raw_ident(&ep.path.segments[0].ident);
            tainted.contains(&ident)
        }
        Expr::Binary(eb) if matches!(eb.op, BinOp::Add(_)) => {
            expr_is_data_tainted(&eb.left, tainted) || expr_is_data_tainted(&eb.right, tainted)
        }
        _ => false,
    }
}

fn first_pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(strip_raw_ident(&pi.ident)),
        Pat::Type(pt) => first_pat_ident(&pt.pat),
        Pat::Paren(pp) => first_pat_ident(&pp.pat),
        _ => None,
    }
}

fn scan_ebpf_block(
    block: &Block,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut tainted: HashSet<String> = HashSet::new();
    let _ = walk_block_prunable(block, true, |ev, _| {
        match ev {
            AstEvent::Local(local) => {
                if let Some(init) = &local.init
                    && let Some(var) = first_pat_ident(&local.pat)
                {
                    if expr_is_data_tainted(&init.expr, &tainted) {
                        tainted.insert(var);
                    } else {
                        tainted.remove(&var);
                    }
                }
            }
            AstEvent::Expr(Expr::Binary(eb)) if matches!(eb.op, BinOp::Add(_)) => {
                if expr_is_data_tainted(&eb.left, &tainted)
                    || expr_is_data_tainted(&eb.right, &tainted)
                {
                    let line = eb.op.span().start().line.max(1);
                    if seen_lines.insert(line) {
                        findings.push(SecurityAuditFinding {
                            audit: "ebpf_unchecked_data_add",
                            kind: "ebpf_unchecked_data_add",
                            line,
                            item_name: item_name.to_owned(),
                            detail: "ebpf-bounds lint: unchecked `+` arithmetic on `ctx.data()` can overflow; use `checked_add(...)` before comparing against `ctx.data_end()`".to_owned(),
                        });
                    }
                }
            }
            AstEvent::Expr(Expr::Binary(eb))
                if matches!(eb.op, BinOp::AddAssign(_))
                    && expr_is_data_tainted(&eb.left, &tainted) =>
            {
                let line = eb.op.span().start().line.max(1);
                if seen_lines.insert(line) {
                    findings.push(SecurityAuditFinding {
                        audit: "ebpf_unchecked_data_add",
                        kind: "ebpf_unchecked_data_add",
                        line,
                        item_name: item_name.to_owned(),
                        detail: "ebpf-bounds lint: unchecked `+=` arithmetic on `ctx.data()` can overflow; use `checked_add(...)` before comparing against `ctx.data_end()`".to_owned(),
                    });
                }
            }
            _ => {}
        }
        WalkAction::Continue
    });
}

fn scan_ebpf_expr(
    expr: &Expr,
    item_name: &str,
    seen_lines: &mut HashSet<usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if let AstEvent::Expr(Expr::Binary(eb)) = ev
            && matches!(eb.op, BinOp::Add(_))
            && (expr_is_data_call(&eb.left) || expr_is_data_call(&eb.right))
        {
            let line = eb.op.span().start().line.max(1);
            if seen_lines.insert(line) {
                findings.push(SecurityAuditFinding {
                    audit: "ebpf_unchecked_data_add",
                    kind: "ebpf_unchecked_data_add",
                    line,
                    item_name: item_name.to_owned(),
                    detail: "ebpf-bounds lint: unchecked `+` arithmetic on `ctx.data()` can overflow; use `checked_add(...)` before comparing against `ctx.data_end()`".to_owned(),
                });
            }
        }
        WalkAction::Continue
    });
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

fn call_is_catch_unwind(ec: &syn::ExprCall, local_shadowed: bool) -> bool {
    if ec.args.len() != 1 {
        return false;
    }
    let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let mut segs = ep.path.segments.iter();
    match (segs.next(), segs.next(), segs.next(), segs.next()) {
        (Some(s0), None, None, None)
            if ep.path.leading_colon.is_none() && ident_eq_raw(&s0.ident, "catch_unwind") =>
        {
            !local_shadowed
        }
        (Some(s0), Some(s1), None, None)
            if ep.path.leading_colon.is_none()
                && ident_eq_raw(&s0.ident, "panic")
                && ident_eq_raw(&s1.ident, "catch_unwind") =>
        {
            !local_shadowed
        }
        (Some(s0), Some(s1), Some(s2), None)
            if ident_eq_raw(&s0.ident, "std")
                && ident_eq_raw(&s1.ident, "panic")
                && ident_eq_raw(&s2.ident, "catch_unwind") =>
        {
            true
        }
        _ => false,
    }
}

fn block_contains_catch_unwind(block: &Block, file_shadowed: bool) -> bool {
    let mut local_shadowed = file_shadowed;
    for stmt in &block.stmts {
        if let Stmt::Item(Item::Fn(f)) = stmt
            && ident_eq_raw(&f.sig.ident, "catch_unwind")
        {
            local_shadowed = true;
        }
        if let Stmt::Item(Item::Mod(m)) = stmt
            && (ident_eq_raw(&m.ident, "panic") || ident_eq_raw(&m.ident, "std"))
        {
            local_shadowed = true;
        }
    }
    let mut found = false;
    let _ = walk_block_prunable(block, true, |ev, _| {
        if let AstEvent::ExprCall(ec) = ev
            && call_is_catch_unwind(ec, local_shadowed)
        {
            found = true;
            return WalkAction::Break;
        }
        WalkAction::Continue
    });
    found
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
    let mut file_shadowed = false;
    let opts = ItemWalkOptions::default()
        .with_fn_blocks(true)
        .with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Fn(f) if ident_eq_raw(&f.sig.ident, "catch_unwind") => file_shadowed = true,
        Item::Mod(m) if ident_eq_raw(&m.ident, "panic") || ident_eq_raw(&m.ident, "std") => {
            file_shadowed = true;
        }
        _ => {}
    });

    let mut findings = Vec::new();
    let is_skipped = |attrs: &[syn::Attribute]| {
        attrs_is_false_in_prod(attrs)
            || (skip_cfg_test && (attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)))
    };
    let mut check_fn = |attrs: &[syn::Attribute], sig: &Signature, block: &Block| {
        if is_skipped(attrs) || !sig_is_non_unwind_extern(sig) {
            return;
        }
        if !block_contains_catch_unwind(block, file_shadowed) {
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

    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => check_fn(&f.attrs, &f.sig, &f.block),
        Item::Impl(imp) if !is_skipped(&imp.attrs) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_fn(&m.attrs, &m.sig, &m.block);
                }
            }
        }
        _ => {}
    });
    findings
}
