//! مدقّقات المستوى 11 البنيوية عبر `syn` 2 AST و`ex_guard_kit::ast::walker`:
//! 1. مواصفة W3C `traceparent` (`audit_level11_traceparent`)
//! 2. منع تواقيع `Signer::sign` الفارغة (`audit_level11_empty_signer`)
//! 3. منع XOR/rotate القابل للعكس في الخزائن/HSM (`audit_level11_vault_xor`)
//! 4. منع بوابات SLSA/provenance المعتمدة على سلاسل/قيم منطقية بلا تحقق تشفيري (`audit_level11_slsa_gate`)

mod traceparent;
mod vault_slsa;

pub use traceparent::audit_level11_traceparent;
pub use vault_slsa::{audit_level11_slsa_gate, audit_level11_vault_xor};

use std::collections::HashSet;

use ex_guard_kit::ast::ParsedSource;
use ex_guard_kit::ast::walker::{AstEvent, WalkAction, walk_expr_prunable};
use ex_guard_kit::shared::{item_attrs, last_type_ident};
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Lit, Member, Pat, Stmt, TraitItem};

use super::SecurityAuditFinding;
use super::async_blocking::attrs_have_cfg_test;

pub(super) fn line_of(span: proc_macro2::Span) -> usize {
    span.start().line.max(1)
}

pub(super) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}

pub(super) fn expr_simple_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => {
            Some(ep.path.segments[0].ident.to_string())
        }
        _ => None,
    }
}

pub(super) fn expr_last_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => {
            ep.path.segments.last().map(|s| s.ident.to_string())
        }
        Expr::Field(ef) => match &ef.member {
            Member::Named(id) => Some(id.to_string()),
            Member::Unnamed(_) => None,
        },
        Expr::MethodCall(mc)
            if matches!(
                mc.method.to_string().as_str(),
                "as_str" | "trim" | "to_string" | "to_owned" | "as_bytes"
            ) =>
        {
            expr_last_ident(&mc.receiver)
        }
        _ => None,
    }
}

pub(super) fn pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => pat_ident(&pt.pat),
        Pat::Reference(pr) => pat_ident(&pr.pat),
        _ => None,
    }
}

pub(super) fn walk_items_cfg(items: &[Item], skip_cfg_test: bool, f: &mut impl FnMut(&Item)) {
    for item in items {
        if skip_cfg_test && attrs_have_cfg_test(item_attrs(item)) {
            continue;
        }
        f(item);
        match item {
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    walk_items_cfg(sub, skip_cfg_test, f);
                }
            }
            Item::Fn(func) => walk_block_nested_items(&func.block, skip_cfg_test, f),
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                    {
                        walk_block_nested_items(&m.block, skip_cfg_test, f);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                        && let Some(b) = &m.default
                    {
                        walk_block_nested_items(b, skip_cfg_test, f);
                    }
                }
            }
            _ => {}
        }
    }
}

fn walk_block_nested_items(block: &Block, skip_cfg_test: bool, f: &mut impl FnMut(&Item)) {
    for stmt in &block.stmts {
        if let Stmt::Item(it) = stmt {
            walk_items_cfg(std::slice::from_ref(it), skip_cfg_test, f);
        }
    }
}

pub(super) fn walk_all_fn_bodies<'a>(
    items: &'a [Item],
    skip_cfg_test: bool,
    f: &mut impl FnMut(&'a syn::Signature, &'a Block),
) {
    for item in items {
        if skip_cfg_test && attrs_have_cfg_test(item_attrs(item)) {
            continue;
        }
        match item {
            Item::Fn(func) => {
                f(&func.sig, &func.block);
                for stmt in &func.block.stmts {
                    if let Stmt::Item(sub) = stmt {
                        walk_all_fn_bodies(std::slice::from_ref(sub), skip_cfg_test, f);
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                    {
                        f(&m.sig, &m.block);
                        for stmt in &m.block.stmts {
                            if let Stmt::Item(sub) = stmt {
                                walk_all_fn_bodies(std::slice::from_ref(sub), skip_cfg_test, f);
                            }
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && !(skip_cfg_test && attrs_have_cfg_test(&m.attrs))
                        && let Some(b) = &m.default
                    {
                        f(&m.sig, b);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, sub)) = &m.content {
                    walk_all_fn_bodies(sub, skip_cfg_test, f);
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Empty-signature `rustls` `Signer::sign` stub AST audit
// ---------------------------------------------------------------------------

fn has_signer_context(parsed: &ParsedSource, skip_cfg_test: bool) -> bool {
    let mut found = false;
    walk_items_cfg(&parsed.file().items, skip_cfg_test, &mut |item| {
        if found {
            return;
        }
        match item {
            Item::Impl(imp) => {
                if let Some((_, tp, _)) = &imp.trait_
                    && tp.segments.last().is_some_and(|s| s.ident == "Signer")
                {
                    found = true;
                }
                if let Some(id) = last_type_ident(&imp.self_ty)
                    && matches!(id.to_string().as_str(), "Signer" | "SigningKey")
                {
                    found = true;
                }
            }
            Item::Use(u) => {
                let s = quote::ToTokens::to_token_stream(u).to_string();
                if s.contains("rustls")
                    || s.contains("SignatureScheme")
                    || s.contains("SigningKey")
                    || s.contains("Signer")
                {
                    found = true;
                }
            }
            _ => {}
        }
    });
    if found {
        return true;
    }
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, _block| {
        let s = quote::ToTokens::to_token_stream(sig).to_string();
        if s.contains("rustls") || s.contains("SignatureScheme") || s.contains("SigningKey") {
            found = true;
        }
    });
    found
}

fn is_empty_buf_expr(expr: &Expr, empty_locals: &HashSet<String>) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(_) => expr_simple_ident(expr).is_some_and(|id| empty_locals.contains(&id)),
        Expr::Macro(em) => {
            if !em.mac.path.is_ident("vec") {
                return false;
            }
            let toks = em.mac.tokens.to_string();
            let trimmed = toks.trim();
            if trimmed.is_empty() {
                return true;
            }
            if let Some((_, count)) = trimmed.rsplit_once(';') {
                let c = count.trim().trim_end_matches("usize").trim_end_matches('_');
                return c == "0";
            }
            false
        }
        Expr::Call(call) => {
            let Expr::Path(ep) = unwrap_expr(&call.func) else {
                return false;
            };
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            match segs.as_slice() {
                [.., ty, m] if ty == "Vec" && m == "new" && call.args.is_empty() => true,
                [.., ty, m] if ty == "Vec" && m == "default" && call.args.is_empty() => true,
                [.., ty, m] if ty == "Default" && m == "default" && call.args.is_empty() => true,
                [.., ty, m] if ty == "Vec" && m == "with_capacity" && call.args.len() == 1 => {
                    matches!(unwrap_expr(&call.args[0]), Expr::Lit(el)
                        if matches!(&el.lit, Lit::Int(li) if li.base10_parse::<u128>().ok() == Some(0)))
                }
                [.., ty, m] if ty == "Vec" && m == "from" && call.args.len() == 1 => {
                    is_empty_slice_lit(&call.args[0])
                }
                _ => false,
            }
        }
        Expr::MethodCall(mc) if mc.method == "to_vec" && mc.args.is_empty() => {
            is_empty_slice_lit(&mc.receiver)
        }
        Expr::Block(eb) => {
            eb.block.stmts.len() == 1
                && matches!(&eb.block.stmts[0], Stmt::Expr(e, None) if is_empty_buf_expr(e, empty_locals))
        }
        _ => false,
    }
}

fn is_empty_slice_lit(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(el) => matches!(&el.lit, Lit::ByteStr(lbs) if lbs.value().is_empty()),
        Expr::Array(ea) => ea.elems.is_empty(),
        Expr::Index(ei) => is_empty_slice_lit(&ei.expr),
        _ => false,
    }
}

fn invalidate_mutated_locals(expr: &Expr, empty_locals: &mut HashSet<String>) {
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if let AstEvent::Expr(e) = ev {
            match e {
                Expr::MethodCall(mc) => {
                    if matches!(
                        mc.method.to_string().as_str(),
                        "push"
                            | "extend"
                            | "extend_from_slice"
                            | "resize"
                            | "write"
                            | "write_all"
                            | "copy_from_slice"
                            | "append"
                    ) && let Some(id) = expr_simple_ident(&mc.receiver)
                    {
                        empty_locals.remove(&id);
                    }
                }
                Expr::Reference(r) if r.mutability.is_some() => {
                    if let Some(id) = expr_simple_ident(&r.expr) {
                        empty_locals.remove(&id);
                    }
                }
                Expr::Assign(a) => {
                    if let Some(id) = expr_simple_ident(&a.left) {
                        empty_locals.remove(&id);
                    }
                }
                _ => {}
            }
        }
        WalkAction::Continue
    });
}

fn expr_contains_empty_ok(expr: &Expr, empty_locals: &HashSet<String>) -> Option<usize> {
    let mut hit: Option<usize> = None;
    let _ = walk_expr_prunable(expr, true, |ev, _| {
        if hit.is_some() {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Item(_) | AstEvent::Expr(Expr::Closure(_)) => WalkAction::SkipChildren,
            AstEvent::Expr(Expr::Call(call)) => {
                if call.args.len() == 1
                    && expr_last_ident(&call.func).as_deref() == Some("Ok")
                    && is_empty_buf_expr(&call.args[0], empty_locals)
                {
                    hit = Some(line_of(call.span()));
                }
                WalkAction::Continue
            }
            _ => WalkAction::Continue,
        }
    });
    hit
}

fn block_returns_empty_sig(block: &Block) -> Option<usize> {
    let mut empty_locals: HashSet<String> = HashSet::new();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    if let Some(line) = expr_contains_empty_ok(&init.expr, &empty_locals) {
                        return Some(line);
                    }
                    invalidate_mutated_locals(&init.expr, &mut empty_locals);
                    if let Some(id) = pat_ident(&loc.pat) {
                        if is_empty_buf_expr(&init.expr, &empty_locals) {
                            empty_locals.insert(id);
                        } else {
                            empty_locals.remove(&id);
                        }
                    }
                }
            }
            Stmt::Expr(e, _) => {
                invalidate_mutated_locals(e, &mut empty_locals);
                if let Some(line) = expr_contains_empty_ok(e, &empty_locals) {
                    return Some(line);
                }
            }
            _ => {}
        }
    }
    None
}

/// يدقّق تواقيع `Signer::sign` الفارغة عبر `syn` 2 AST مع تتبّع المتغيرات المحلية.
#[must_use]
pub fn audit_level11_empty_signer(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    if !has_signer_context(parsed, skip_cfg_test) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if !findings.is_empty() || sig.ident != "sign" {
            return;
        }
        if let Some(line) = block_returns_empty_sig(block) {
            findings.push(SecurityAuditFinding {
                audit: "level11_empty_signer",
                kind: "empty_signer_stub",
                line,
                item_name: "sign".to_owned(),
                detail: "empty-signer-stub lint: `Signer::sign` returns an empty signature stub (`Ok(vec![])` / `Ok(Vec::new())` / `Ok(Default::default())` / `Ok(b\"\".to_vec())`); delegate to a real cryptographic signer (e.g. `ed25519-dalek`, `ring`, `aws-lc-rs`, or PKCS#11 HSM)".to_owned(),
            });
        }
    });
    findings
}
