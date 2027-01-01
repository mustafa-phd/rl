//! Helper routines for `level_hygiene` (Level 6/11/12 AST checks).

use std::collections::HashMap;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{
    attrs_is_skipped_in_prod, ident_eq_raw, ident_to_owned_stripped, item_attrs, line_of,
};
use syn::spanned::Spanned;
use syn::{
    BinOp, Expr, ExprLit, FnArg, GenericArgument, ImplItem, Item, Lit, PathArguments, ReturnType,
    Stmt, Type,
};

use super::SecurityAuditFinding;

pub(super) fn push_finding(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    findings.push(SecurityAuditFinding {
        audit: "level_hygiene",
        kind,
        line,
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

fn collect_usize_const_refs_in_block<'a>(
    block: &'a syn::Block,
    skip_cfg_test: bool,
    out: &mut Vec<(String, &'a Expr)>,
) {
    for stmt in &block.stmts {
        if let Stmt::Item(it) = stmt {
            collect_usize_const_refs_in_item(it, skip_cfg_test, out);
        }
    }
}

fn collect_usize_const_refs_in_item<'a>(
    it: &'a Item,
    skip_cfg_test: bool,
    out: &mut Vec<(String, &'a Expr)>,
) {
    if skip_cfg_test && attrs_is_skipped_in_prod(item_attrs(it)) {
        return;
    }
    match it {
        Item::Const(c) => {
            if let Type::Path(tp) = c.ty.as_ref()
                && tp
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq_raw(&s.ident, "usize"))
            {
                out.push((ident_to_owned_stripped(&c.ident), &c.expr));
            }
        }
        Item::Mod(m) => {
            if let Some((_, items)) = &m.content {
                for child in items {
                    collect_usize_const_refs_in_item(child, skip_cfg_test, out);
                }
            }
        }
        Item::Fn(f) => collect_usize_const_refs_in_block(&f.block, skip_cfg_test, out),
        Item::Impl(imp) => {
            for member in &imp.items {
                if let ImplItem::Fn(m) = member
                    && !(skip_cfg_test && attrs_is_skipped_in_prod(&m.attrs))
                {
                    collect_usize_const_refs_in_block(&m.block, skip_cfg_test, out);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn collect_usize_consts(
    file: &syn::File,
    skip_cfg_test: bool,
) -> HashMap<String, usize> {
    let mut raw_consts: Vec<(String, &Expr)> = Vec::new();
    for it in &file.items {
        collect_usize_const_refs_in_item(it, skip_cfg_test, &mut raw_consts);
    }
    let mut resolved = HashMap::new();
    let mut changed = true;
    while changed {
        changed = false;
        let mut i = 0;
        while i < raw_consts.len() {
            if resolved.contains_key(&raw_consts[i].0) {
                raw_consts.swap_remove(i);
            } else if let Some(v) = eval_usize_expr(raw_consts[i].1, &resolved) {
                let (name, _) = raw_consts.swap_remove(i);
                resolved.insert(name, v);
                changed = true;
            } else {
                i += 1;
            }
        }
    }
    resolved
}

pub(super) fn eval_usize_expr(expr: &Expr, resolved: &HashMap<String, usize>) -> Option<usize> {
    match expr {
        Expr::Paren(p) => eval_usize_expr(&p.expr, resolved),
        Expr::Group(g) => eval_usize_expr(&g.expr, resolved),
        Expr::Lit(ExprLit {
            lit: Lit::Int(li), ..
        }) => li.base10_parse::<usize>().ok(),
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            let name = ident_to_owned_stripped(&ep.path.segments[0].ident);
            resolved.get(&name).copied()
        }
        Expr::Binary(b) => {
            let lhs = eval_usize_expr(&b.left, resolved)?;
            let rhs = eval_usize_expr(&b.right, resolved)?;
            match b.op {
                BinOp::Add(_) => lhs.checked_add(rhs),
                BinOp::Mul(_) => lhs.checked_mul(rhs),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn has_derive(attrs: &[syn::Attribute], target: &str) -> bool {
    let mut found = false;
    for attr in attrs {
        if attr.path().is_ident("derive") {
            let _ = attr.parse_nested_meta(|meta| {
                if meta
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| ident_eq_raw(&s.ident, target))
                {
                    found = true;
                }
                Ok(())
            });
        }
    }
    found
}

fn is_instant_now_call(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => is_instant_now_call(&p.expr),
        Expr::Group(g) => is_instant_now_call(&g.expr),
        Expr::Call(c) => {
            if let Expr::Path(ep) = c.func.as_ref() {
                let mut rev = ep.path.segments.iter().rev();
                matches!(
                    (rev.next(), rev.next()),
                    (Some(last), Some(prev))
                        if ident_eq_raw(&prev.ident, "Instant")
                            && ident_eq_raw(&last.ident, "now")
                )
            } else {
                false
            }
        }
        _ => false,
    }
}

fn is_ident_expr(expr: &Expr, name: &str) -> bool {
    match expr {
        Expr::Paren(p) => is_ident_expr(&p.expr, name),
        Expr::Group(g) => is_ident_expr(&g.expr, name),
        Expr::Path(ep) => ep.path.is_ident(name),
        _ => false,
    }
}

pub(super) fn is_allow_unsafe_code_attr(attr: &syn::Attribute) -> bool {
    if !attr.path().is_ident("allow") {
        return false;
    }
    let mut found = false;
    let _ = attr.parse_nested_meta(|meta| {
        if meta.path.is_ident("unsafe_code") {
            found = true;
        }
        Ok(())
    });
    found
}

pub(super) fn check_sig_u8_8(
    sig: &syn::Signature,
    usize_consts: &HashMap<String, usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            check_type_u8_8(&pt.ty, usize_consts, findings);
        }
    }
    if let ReturnType::Type(_, ty) = &sig.output {
        check_type_u8_8(ty, usize_consts, findings);
    }
}

pub(super) fn check_type_u8_8(
    ty: &Type,
    usize_consts: &HashMap<String, usize>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match ty {
        Type::Array(arr) => {
            if let Type::Path(elem) = arr.elem.as_ref()
                && elem.path.is_ident("u8")
                && eval_usize_expr(&arr.len, usize_consts) == Some(8)
            {
                push_finding(
                    findings,
                    "u8_array_len_8",
                    line_of(arr.span()),
                    "[u8; 8]".to_owned(),
                    String::new(),
                );
            }
            check_type_u8_8(&arr.elem, usize_consts, findings);
        }
        Type::Path(tp) => {
            for seg in &tp.path.segments {
                if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            check_type_u8_8(inner, usize_consts, findings);
                        }
                    }
                }
            }
        }
        Type::Reference(r) => check_type_u8_8(&r.elem, usize_consts, findings),
        Type::Slice(s) => check_type_u8_8(&s.elem, usize_consts, findings),
        Type::Tuple(t) => {
            for e in &t.elems {
                check_type_u8_8(e, usize_consts, findings);
            }
        }
        Type::Paren(p) => check_type_u8_8(&p.elem, usize_consts, findings),
        Type::Group(g) => check_type_u8_8(&g.elem, usize_consts, findings),
        _ => {}
    }
}

pub(super) fn check_enqueue_wait_deadline(
    block: &syn::Block,
    fn_line: usize,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let mut has_deadline_check = false;
    let _ = walk_block_prod_prunable(block, skip_cfg_test, |ev, _| {
        if let AstEvent::Expr(Expr::Binary(b)) = ev {
            let ok = match b.op {
                BinOp::Ge(_) => is_instant_now_call(&b.left) && is_ident_expr(&b.right, "target"),
                BinOp::Le(_) => is_ident_expr(&b.left, "target") && is_instant_now_call(&b.right),
                _ => false,
            };
            if ok {
                has_deadline_check = true;
                return WalkAction::Break;
            }
        }
        WalkAction::Continue
    });
    if !has_deadline_check {
        push_finding(
            findings,
            "level12_enqueue_wait_missing_deadline",
            fn_line,
            "enqueue_wait_with_timeout".to_owned(),
            String::new(),
        );
    }
}
