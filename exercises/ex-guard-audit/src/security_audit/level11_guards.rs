//! مدقّقات المستوى 11 البنيوية عبر `syn` 2 AST و`ex_ast_core::ast::walker`:
//! 1. مواصفة W3C `traceparent` (`audit_level11_traceparent`)
//! 2. منع تواقيع `Signer::sign` الفارغة (`audit_level11_empty_signer`)
//! 3. منع XOR/rotate القابل للعكس في الخزائن/HSM (`audit_level11_vault_xor`)
//! 4. منع بوابات SLSA/provenance المعتمدة على سلاسل/قيم منطقية بلا تحقق تشفيري (`audit_level11_slsa_gate`)

mod traceparent;
mod vault_slsa;

#[cfg(feature = "cli")]
pub use traceparent::LEVEL11_TRACEPARENT_RULE;
pub use traceparent::audit_level11_traceparent;
#[cfg(feature = "cli")]
pub use vault_slsa::{LEVEL11_SLSA_GATE_RULE, LEVEL11_VAULT_XOR_RULE};
pub use vault_slsa::{audit_level11_slsa_gate, audit_level11_vault_xor};

use std::collections::HashSet;

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_expr_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_to_owned_stripped, item_attrs, last_type_ident,
    path_is_ident_raw,
};
use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Lit, Member, Pat, Stmt, TraitItem};

use super::SecurityAuditFinding;
use super::async_blocking::attrs_have_cfg_test;

pub(super) use ex_ast_core::shared::{line_of, unwrap_expr};

pub(super) fn expr_simple_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() && ep.path.segments.len() == 1 => ep
            .path
            .segments
            .first()
            .map(|s| ident_to_owned_stripped(&s.ident)),
        _ => None,
    }
}

pub(super) fn expr_last_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .segments
            .last()
            .map(|s| ident_to_owned_stripped(&s.ident)),
        Expr::Field(ef) => match &ef.member {
            Member::Named(id) => Some(ident_to_owned_stripped(id)),
            Member::Unnamed(_) => None,
        },
        Expr::MethodCall(mc)
            if ident_in_raw(
                &mc.method,
                &["as_str", "trim", "to_string", "to_owned", "as_bytes"],
            ) =>
        {
            expr_last_ident(&mc.receiver)
        }
        _ => None,
    }
}

pub(super) fn pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(ident_to_owned_stripped(&pi.ident)),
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
                    && tp
                        .segments
                        .last()
                        .is_some_and(|s| ident_eq_raw(&s.ident, "Signer"))
                {
                    found = true;
                }
                if let Some(id) = last_type_ident(&imp.self_ty)
                    && ex_ast_core::shared::ident_in_raw(id, &["Signer", "SigningKey"])
                {
                    found = true;
                }
            }
            Item::Use(u)
                if ex_ast_core::shared::use_tree_mentions_any_ident(
                    &u.tree,
                    &["rustls", "SignatureScheme", "SigningKey", "Signer"],
                ) =>
            {
                found = true;
            }
            _ => {}
        }
    });
    if found {
        return true;
    }
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, _block| {
        if ex_ast_core::shared::sig_mentions_any_ident(
            sig,
            &["rustls", "SignatureScheme", "SigningKey"],
        ) {
            found = true;
        }
    });
    found
}

fn is_empty_buf_expr(expr: &Expr, empty_locals: &HashSet<String>) -> bool {
    match unwrap_expr(expr) {
        Expr::Path(_) => expr_simple_ident(expr).is_some_and(|id| empty_locals.contains(&id)),
        Expr::Macro(em) => {
            if !path_is_ident_raw(&em.mac.path, "vec") {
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
            let mut rev = ep.path.segments.iter().rev();
            let (Some(m_seg), Some(ty_seg)) = (rev.next(), rev.next()) else {
                return false;
            };
            let ty = &ty_seg.ident;
            let m = &m_seg.ident;
            if ((ident_eq_raw(ty, "Vec") && ident_in_raw(m, &["new", "default"]))
                || (ident_eq_raw(ty, "Default") && ident_eq_raw(m, "default")))
                && call.args.is_empty()
            {
                true
            } else if ident_eq_raw(ty, "Vec")
                && ident_eq_raw(m, "with_capacity")
                && call.args.len() == 1
                && let Some(arg0) = call.args.first()
            {
                matches!(unwrap_expr(arg0), Expr::Lit(el)
                    if matches!(&el.lit, Lit::Int(li) if li.base10_parse::<u128>().ok() == Some(0)))
            } else if ident_eq_raw(ty, "Vec")
                && ident_eq_raw(m, "from")
                && call.args.len() == 1
                && let Some(arg0) = call.args.first()
            {
                is_empty_slice_lit(arg0)
            } else {
                false
            }
        }
        Expr::MethodCall(mc) if ident_eq_raw(&mc.method, "to_vec") && mc.args.is_empty() => {
            is_empty_slice_lit(&mc.receiver)
        }
        Expr::Block(eb) => {
            matches!(eb.block.stmts.as_slice(), [Stmt::Expr(e, None)] if is_empty_buf_expr(e, empty_locals))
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
                    if ex_ast_core::shared::ident_in_raw(
                        &mc.method,
                        &[
                            "push",
                            "extend",
                            "extend_from_slice",
                            "resize",
                            "write",
                            "write_all",
                            "copy_from_slice",
                            "append",
                        ],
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
                    && call
                        .args
                        .first()
                        .is_some_and(|a| is_empty_buf_expr(a, empty_locals))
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
pub fn audit_level11_empty_signer(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    if !has_signer_context(parsed, skip_cfg_test) {
        return Vec::new();
    }
    let mut findings = Vec::new();
    walk_all_fn_bodies(&parsed.file().items, skip_cfg_test, &mut |sig, block| {
        if !findings.is_empty() || !ident_eq_raw(&sig.ident, "sign") {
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

/// قاعدة تمرير سياقيّة موحّدة لفحص تواقيع `Signer::sign` الفارغة.
#[cfg(feature = "cli")]
pub const LEVEL11_EMPTY_SIGNER_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_level11_empty_signer,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
