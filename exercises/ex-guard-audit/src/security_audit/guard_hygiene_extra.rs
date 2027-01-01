//! AST rules for guard stack hygiene, hot-clone checks, JSON redaction, unsafe detection,
//! non-volatile zeroize `.fill(0)`, `from_utf8(...).expect/unwrap`, and positive Axum raw auth headers.

use std::collections::HashSet;

use ex_ast_core::ast::walker::{
    AstEvent, WalkAction, walk_block_prod_prunable, walk_file_prunable,
};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned_stripped, unwrap_expr};
use proc_macro2::TokenTree;
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ExprLit, Item, Lit, Pat, Stmt};

use super::SecurityAuditFinding;
use super::guard_hygiene_expr::{inspect_expr, scan_fn_hot_audit};

const AUDIT: &str = "guard_hygiene_extra";

pub(super) fn push(
    out: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    line: usize,
    item_name: impl Into<String>,
    detail: impl Into<String>,
) {
    out.push(SecurityAuditFinding {
        audit: AUDIT,
        kind,
        line: line.max(1),
        item_name: item_name.into(),
        detail: detail.into(),
    });
}

pub(super) fn path_last_ident(path: &syn::Path) -> Option<&syn::Ident> {
    path.segments.last().map(|s| &s.ident)
}

pub(super) fn is_single_ident_expr(expr: &Expr, target: &str) -> bool {
    if let Expr::Path(ep) = expr
        && ep.qself.is_none()
        && ep.path.segments.len() == 1
    {
        return ident_eq_raw(&ep.path.segments[0].ident, target);
    }
    false
}

pub(super) fn is_self_clone(expr: &Expr) -> bool {
    let inner = unwrap_expr(expr);
    if let Expr::Block(b) = inner
        && b.block.stmts.len() == 1
        && let Stmt::Expr(e, None) = &b.block.stmts[0]
    {
        return is_self_clone(e);
    }
    if let Expr::MethodCall(mc) = inner
        && mc.args.is_empty()
        && ident_eq_raw(&mc.method, "clone")
    {
        return is_single_ident_expr(&mc.receiver, "self");
    }
    false
}

pub(super) fn has_unquoted_json_redacted(val: &str) -> bool {
    let bytes = val.as_bytes();
    let needle = b"[REDACTED]";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i;
            while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
            if j > 0 && bytes[j - 1] == b':' {
                j -= 1;
                while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                    j -= 1;
                }
                if j > 0 && bytes[j - 1] == b'"' {
                    return true;
                }
            }
            i += needle.len();
        } else {
            i += 1;
        }
    }
    false
}

fn scan_parse_stream_for_unquoted_redacted(
    input: syn::parse::ParseStream<'_>,
    seen_redacted: &mut HashSet<(usize, usize)>,
    out: &mut Vec<SecurityAuditFinding>,
) -> syn::Result<()> {
    while !input.is_empty() {
        let tt: TokenTree = input.parse()?;
        match tt {
            TokenTree::Literal(lit) => {
                let start = lit.span().start();
                if let Ok(ls) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit).into())
                    && has_unquoted_json_redacted(&ls.value())
                    && seen_redacted.insert((start.line, start.column))
                {
                    push(
                        out,
                        "unquoted_json_redacted",
                        start.line,
                        "",
                        "unquoted `[REDACTED]` JSON value in format string/literal",
                    );
                }
            }
            TokenTree::Group(g) => {
                let _ = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        scan_parse_stream_for_unquoted_redacted(inner, seen_redacted, out)
                    },
                    g.stream(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn scan_macro_for_unquoted_redacted(
    mac: &syn::Macro,
    seen_redacted: &mut HashSet<(usize, usize)>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        scan_parse_stream_for_unquoted_redacted(input, seen_redacted, out)
    });
}

fn scan_parse_stream_for_raw_auth_header(
    input: syn::parse::ParseStream<'_>,
    found: &mut Option<(String, usize)>,
) -> syn::Result<()> {
    while !input.is_empty() && found.is_none() {
        let tt: TokenTree = input.parse()?;
        match tt {
            TokenTree::Literal(lit) => {
                let line = lit.span().start().line;
                if let Ok(ls) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit).into()) {
                    let lower = ls.value().to_ascii_lowercase();
                    if matches!(lower.as_str(), "x-tenant-id" | "x-user-id" | "x-role") {
                        *found = Some((lower, line));
                        return Ok(());
                    }
                }
            }
            TokenTree::Group(g) => {
                let _ = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        scan_parse_stream_for_raw_auth_header(inner, found)
                    },
                    g.stream(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn scan_macro_for_raw_auth_header(
    mac: &syn::Macro,
    found: &mut Option<(String, usize)>,
) {
    if found.is_some() {
        return;
    }
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        scan_parse_stream_for_raw_auth_header(input, found)
    });
}

fn is_zero_int_expr(expr: &Expr) -> bool {
    if let Expr::Lit(ExprLit {
        lit: Lit::Int(li), ..
    }) = expr
    {
        return li.base10_digits() == "0" && (li.suffix().is_empty() || li.suffix() == "u8");
    }
    false
}

pub(super) fn expr_is_bytes_val_start_eq_lbrace(expr: &Expr) -> bool {
    let Expr::Binary(bin) = expr else {
        return false;
    };
    if !matches!(bin.op, BinOp::Eq(_)) {
        return false;
    }
    let lhs_ok = matches!(
        bin.left.as_ref(),
        Expr::Index(idx)
            if is_single_ident_expr(&idx.expr, "bytes")
                && is_single_ident_expr(&idx.index, "val_start")
    );
    let rhs_ok = matches!(
        bin.right.as_ref(),
        Expr::Lit(ExprLit { lit: Lit::Byte(b), .. }) if b.value() == b'{'
    );
    lhs_ok && rhs_ok
}

pub(super) fn block_has_idx_assign_val_start_plus_1(block: &syn::Block) -> bool {
    let mut found = false;
    walk_block_prod_prunable(block, false, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        if let AstEvent::Expr(Expr::Assign(asgn)) = ev
            && is_single_ident_expr(&asgn.left, "idx")
            && let Expr::Binary(bin) = asgn.right.as_ref()
            && matches!(bin.op, BinOp::Add(_))
            && is_single_ident_expr(&bin.left, "val_start")
            && matches!(
                bin.right.as_ref(),
                Expr::Lit(ExprLit { lit: Lit::Int(li), .. }) if li.base10_digits() == "1"
            )
        {
            found = true;
            return WalkAction::SkipChildren;
        }
        WalkAction::Continue
    });
    found
}

fn macro_matches_next_ch_quote(mac: &syn::Macro) -> bool {
    let Some(last) = path_last_ident(&mac.path) else {
        return false;
    };
    if !ident_eq_raw(last, "matches") {
        return false;
    }
    let mut seen_next_ch = false;
    let mut seen_quote = false;
    let _ = mac.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        while !input.is_empty() {
            let tt: TokenTree = input.parse()?;
            match tt {
                TokenTree::Ident(id) if ident_eq_raw(&id, "next_ch") => seen_next_ch = true,
                TokenTree::Literal(lit) => {
                    if let Ok(lc) = syn::parse2::<syn::LitChar>(TokenTree::Literal(lit).into())
                        && matches!(lc.value(), '"' | '\'')
                    {
                        seen_quote = true;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    });
    seen_next_ch && seen_quote
}

fn scan_fn_specific_rules(fn_name: &str, block: &syn::Block, out: &mut Vec<SecurityAuditFinding>) {
    let is_zeroize_fn = fn_name.to_ascii_lowercase().contains("zeroize");
    let is_extend_trees = fn_name == "extend_from_trees";
    let is_resolve_alias = fn_name == "resolve_alias_root_name";
    let is_match_auth = fn_name == "match_auth_scheme";
    if !is_zeroize_fn && !is_extend_trees && !is_resolve_alias && !is_match_auth {
        return;
    }
    walk_block_prod_prunable(block, false, |ev, _| {
        match ev {
            AstEvent::Expr(Expr::MethodCall(mc)) => {
                if is_zeroize_fn
                    && ident_eq_raw(&mc.method, "fill")
                    && mc.args.len() == 1
                    && is_zero_int_expr(&mc.args[0])
                {
                    push(
                        out,
                        "non_volatile_zero_fill",
                        mc.method.span().start().line,
                        fn_name,
                        "non-volatile `.fill(0)` in zeroize function",
                    );
                }
                if is_extend_trees
                    && mc.args.is_empty()
                    && ident_eq_raw(&mc.method, "clone")
                    && is_single_ident_expr(&mc.receiver, "self")
                {
                    push(
                        out,
                        "self_clone_in_extend_from_trees",
                        mc.receiver.span().start().line,
                        "self",
                        "forbidden self clone inside `extend_from_trees`",
                    );
                }
                if is_resolve_alias && mc.args.is_empty() {
                    if ident_eq_raw(&mc.method, "to_owned")
                        && is_single_ident_expr(&mc.receiver, "type_name")
                    {
                        push(
                            out,
                            "per_hop_alias_alloc",
                            mc.receiver.span().start().line,
                            "type_name.to_owned()",
                            "per-hop alias allocation",
                        );
                    } else if ident_eq_raw(&mc.method, "clone")
                        && is_single_ident_expr(&mc.receiver, "current")
                    {
                        push(
                            out,
                            "per_hop_alias_alloc",
                            mc.receiver.span().start().line,
                            concat!("current.", "clone()"),
                            "per-hop alias allocation",
                        );
                    }
                }
            }
            AstEvent::Expr(Expr::Macro(em))
                if is_match_auth && macro_matches_next_ch_quote(&em.mac) =>
            {
                push(
                    out,
                    "auth_scheme_quote_reject",
                    em.mac.path.span().start().line,
                    fn_name,
                    "`match_auth_scheme` rejects quote characters",
                );
            }
            _ => {}
        }
        WalkAction::Continue
    });
}

fn check_attrs_unsafe(attrs: &[syn::Attribute], out: &mut Vec<SecurityAuditFinding>) {
    for attr in attrs {
        if attr.path().is_ident("unsafe") {
            push(
                out,
                "production_unsafe",
                attr.pound_token.span.start().line,
                "#[unsafe(...)]",
                "unsafe attribute in production code",
            );
        }
    }
}

fn inspect_fn_for_guard_hygiene(
    attrs: &[syn::Attribute],
    sig: &syn::Signature,
    block: &syn::Block,
    has_axum_ctx: &mut bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    check_attrs_unsafe(attrs, findings);
    let name = ident_to_owned_stripped(&sig.ident);
    let line = sig.ident.span().start().line;
    if name == "enter_scope" || name == "leave_scope" {
        push(
            findings,
            "manual_scope_token",
            line,
            &name,
            "manual scope token",
        );
    }
    if sig.unsafety.is_some() {
        push(
            findings,
            "production_unsafe",
            line,
            format!("unsafe fn {name}"),
            "unsafe fn",
        );
    }
    if sig.asyncness.is_some() {
        *has_axum_ctx = true;
    }
    scan_fn_specific_rules(&name, block, findings);
    scan_fn_hot_audit(&name, block, findings);
}

fn inspect_macro_item_or_stmt(
    mac: &syn::Macro,
    seen_redacted: &mut HashSet<(usize, usize)>,
    findings: &mut Vec<SecurityAuditFinding>,
    raw_auth_header: &mut Option<(String, usize)>,
) {
    if let Some(last) = path_last_ident(&mac.path)
        && ident_eq_raw(last, "allocation_budget_suite")
    {
        push(
            findings,
            "has_alloc_budget_suite_macro",
            last.span().start().line,
            "allocation_budget_suite!",
            "present",
        );
    }
    scan_macro_for_unquoted_redacted(mac, seen_redacted, findings);
    scan_macro_for_raw_auth_header(mac, raw_auth_header);
}

fn inspect_trait_for_guard_hygiene(tr: &syn::ItemTrait, findings: &mut Vec<SecurityAuditFinding>) {
    check_attrs_unsafe(&tr.attrs, findings);
    if tr.unsafety.is_some() {
        push(
            findings,
            "production_unsafe",
            tr.ident.span().start().line,
            "unsafe trait",
            "unsafe trait",
        );
    }
    if ident_eq_raw(&tr.ident, "DataLoaderCache") {
        for item in &tr.items {
            if let syn::TraitItem::Fn(tf) = item
                && let Some(default_block) = &tf.default
                && ident_eq_raw(&tf.sig.ident, "get_or_insert_ref_with")
            {
                push(
                    findings,
                    "dataloader_cache_default_double_probe",
                    tf.sig.ident.span().start().line,
                    "get_or_insert_ref_with",
                    "DataLoaderCache::get_or_insert_ref_with must be a required trait method",
                );
                scan_fn_hot_audit("get_or_insert_ref_with", default_block, findings);
            }
        }
    }
}

/// Audits guard stack hygiene, hot clones, JSON redaction, production unsafe,
/// non-volatile zeroize `.fill(0)`, `from_utf8(...).expect/unwrap`, and positive Axum raw headers.
#[must_use]
pub fn audit_guard_hygiene_extra(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let skip_cfg_test = ctx.skip_cfg_test();
    let file = ctx.parsed.file();

    let mut has_axum_ctx = false;
    let mut has_crypto_verify = false;
    let mut raw_auth_header: Option<(String, usize)> = None;
    let mut seen_redacted: HashSet<(usize, usize)> = HashSet::new();

    check_attrs_unsafe(&file.attrs, &mut findings);

    walk_file_prunable(file, false, |ev, _| {
        if skip_cfg_test && super::preauth_and_ssrf::is_test_only_event(&ev) {
            return WalkAction::SkipChildren;
        }
        match ev {
            AstEvent::Item(Item::Fn(item_fn)) => inspect_fn_for_guard_hygiene(
                &item_fn.attrs,
                &item_fn.sig,
                &item_fn.block,
                &mut has_axum_ctx,
                &mut findings,
            ),
            AstEvent::ImplItemFn(m) => inspect_fn_for_guard_hygiene(
                &m.attrs,
                &m.sig,
                &m.block,
                &mut has_axum_ctx,
                &mut findings,
            ),
            AstEvent::Item(Item::Impl(imp)) => {
                check_attrs_unsafe(&imp.attrs, &mut findings);
                if imp.unsafety.is_some() {
                    push(
                        &mut findings,
                        "production_unsafe",
                        imp.impl_token.span.start().line,
                        "unsafe impl",
                        "unsafe impl",
                    );
                }
                if let Some((_, tp, _)) = &imp.trait_
                    && let Some(last) = path_last_ident(tp)
                    && ident_eq_raw(last, "FromRequestParts")
                {
                    has_axum_ctx = true;
                }
            }
            AstEvent::Item(Item::Trait(tr)) => inspect_trait_for_guard_hygiene(tr, &mut findings),
            AstEvent::Item(Item::ForeignMod(fm)) => {
                check_attrs_unsafe(&fm.attrs, &mut findings);
                if fm.unsafety.is_some() {
                    push(
                        &mut findings,
                        "production_unsafe",
                        fm.abi.extern_token.span.start().line,
                        "unsafe extern",
                        "unsafe extern",
                    );
                }
            }
            AstEvent::Item(Item::Macro(im)) => inspect_macro_item_or_stmt(
                &im.mac,
                &mut seen_redacted,
                &mut findings,
                &mut raw_auth_header,
            ),
            AstEvent::Item(Item::Use(iu)) => {
                let s = quote::ToTokens::to_token_stream(&iu.tree).to_string();
                if s.contains("axum") || s.contains("HeaderMap") || s.contains("FromRequestParts") {
                    has_axum_ctx = true;
                }
                if s.contains("HmacSha256") || s.contains("AuthIssuer") {
                    has_crypto_verify = true;
                }
            }
            AstEvent::Stmt(Stmt::Macro(sm)) => inspect_macro_item_or_stmt(
                &sm.mac,
                &mut seen_redacted,
                &mut findings,
                &mut raw_auth_header,
            ),
            AstEvent::Stmt(Stmt::Local(loc)) => {
                if let Pat::Ident(pi) = &loc.pat
                    && ident_eq_raw(&pi.ident, "struct_arc_only")
                {
                    push(
                        &mut findings,
                        "struct_arc_only_ident",
                        pi.ident.span().start().line,
                        "struct_arc_only",
                        "duplicate map",
                    );
                }
            }
            AstEvent::Expr(expr) => inspect_expr(
                expr,
                &mut seen_redacted,
                &mut findings,
                &mut has_axum_ctx,
                &mut has_crypto_verify,
                &mut raw_auth_header,
            ),
            _ => {}
        }
        WalkAction::Continue
    });

    if has_axum_ctx
        && !has_crypto_verify
        && let Some((hdr, line)) = raw_auth_header
    {
        push(
            &mut findings,
            "positive_handler_raw_auth_header",
            line,
            hdr,
            "non-vulnerable Axum handler trusts raw auth header without cryptographic verification",
        );
    }

    findings
}
