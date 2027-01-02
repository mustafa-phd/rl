//! AST rules for guard stack hygiene, hot-clone checks, JSON redaction, unsafe detection,
//! non-volatile zeroize `.fill(0)`, `from_utf8(...).expect/unwrap`, and positive Axum raw auth headers.

use std::collections::HashSet;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prod_prunable};
use ex_ast_core::shared::{
    ident_eq_raw, ident_to_owned_stripped, is_single_ident_expr, path_is_ident_raw,
    path_last_ident, unwrap_expr, use_tree_mentions_any_ident,
};
use proc_macro2::TokenTree;
use syn::spanned::Spanned;
use syn::{BinOp, Expr, ExprLit, Item, Lit, Pat, Stmt};

use crate::audit_context::{AstPassKind, AstPassRule, AstPassSession, AuditContext};

use super::guard_hygiene_expr::{inspect_expr, scan_fn_hot_audit};
use super::{FindingSink, SecurityAuditFinding};

const AUDIT: &str = "guard_hygiene_extra";

pub(super) fn is_self_clone(expr: &Expr) -> bool {
    let inner = unwrap_expr(expr);
    if let Expr::Block(b) = inner
        && let [Stmt::Expr(e, None)] = b.block.stmts.as_slice()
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
        if bytes.get(i..i + needle.len()) == Some(needle.as_slice()) {
            let mut j = i;
            while j
                .checked_sub(1)
                .and_then(|k| bytes.get(k))
                .is_some_and(u8::is_ascii_whitespace)
            {
                j -= 1;
            }
            if j.checked_sub(1).and_then(|k| bytes.get(k)) == Some(&b':') {
                j -= 1;
                while j
                    .checked_sub(1)
                    .and_then(|k| bytes.get(k))
                    .is_some_and(u8::is_ascii_whitespace)
                {
                    j -= 1;
                }
                if j.checked_sub(1).and_then(|k| bytes.get(k)) == Some(&b'"') {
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

fn scan_parse_stream_single_pass(
    input: syn::parse::ParseStream<'_>,
    seen_redacted: &mut HashSet<(usize, usize)>,
    raw_auth_header: &mut Option<(String, usize)>,
    sink: &mut FindingSink<'_>,
) -> syn::Result<()> {
    while !input.is_empty() {
        let tt: TokenTree = input.parse()?;
        match tt {
            TokenTree::Literal(lit) => {
                let start = lit.span().start();
                if let Ok(ls) = syn::parse2::<syn::LitStr>(TokenTree::Literal(lit).into()) {
                    let val = ls.value();
                    if has_unquoted_json_redacted(&val)
                        && seen_redacted.insert((start.line, start.column))
                    {
                        sink.push(
                            "unquoted_json_redacted",
                            start.line,
                            "",
                            "unquoted `[REDACTED]` JSON value in format string/literal",
                        );
                    }
                    if raw_auth_header.is_none() {
                        let lower = val.to_ascii_lowercase();
                        if matches!(lower.as_str(), "x-tenant-id" | "x-user-id" | "x-role") {
                            *raw_auth_header = Some((lower, start.line));
                        }
                    }
                }
            }
            TokenTree::Group(g) => {
                let _ = syn::parse::Parser::parse2(
                    |inner: syn::parse::ParseStream<'_>| {
                        scan_parse_stream_single_pass(inner, seen_redacted, raw_auth_header, sink)
                    },
                    g.stream(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn scan_macro_tokens_single_pass(
    mac: &syn::Macro,
    seen_redacted: &mut HashSet<(usize, usize)>,
    raw_auth_header: &mut Option<(String, usize)>,
    sink: &mut FindingSink<'_>,
) {
    let _ = ex_ast_core::ast::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
        scan_parse_stream_single_pass(input, seen_redacted, raw_auth_header, sink)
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
    let _ = ex_ast_core::ast::parse_macro_body_with(mac, |input: syn::parse::ParseStream<'_>| {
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

fn scan_fn_specific_rules(fn_name: &str, block: &syn::Block, sink: &mut FindingSink<'_>) {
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
                    && mc.args.first().is_some_and(is_zero_int_expr)
                {
                    sink.push(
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
                    sink.push(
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
                        sink.push(
                            "per_hop_alias_alloc",
                            mc.receiver.span().start().line,
                            "type_name.to_owned()",
                            "per-hop alias allocation",
                        );
                    } else if ident_eq_raw(&mc.method, "clone")
                        && is_single_ident_expr(&mc.receiver, "current")
                    {
                        sink.push(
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
                sink.push(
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

fn check_attrs_unsafe(attrs: &[syn::Attribute], sink: &mut FindingSink<'_>) {
    for attr in attrs {
        if path_is_ident_raw(attr.path(), "unsafe") {
            sink.push(
                "production_unsafe",
                attr.pound_token.span.start().line,
                "#[unsafe(...)]",
                "unsafe attribute in production code",
            );
        }
    }
}

fn block_has_lbracket_byte_lit(block: &syn::Block) -> bool {
    let mut found = false;
    walk_block_prod_prunable(block, false, |ev, _| {
        if found {
            return WalkAction::SkipChildren;
        }
        let is_lbracket = match ev {
            AstEvent::Expr(Expr::Lit(ExprLit {
                lit: Lit::Byte(b), ..
            })) => b.value() == b'[',
            AstEvent::Pat(Pat::Lit(pl)) => {
                matches!(&pl.lit, Lit::Byte(b) if b.value() == b'[')
            }
            _ => false,
        };
        if is_lbracket {
            found = true;
            return WalkAction::SkipChildren;
        }
        WalkAction::Continue
    });
    found
}

fn inspect_fn_for_guard_hygiene(
    attrs: &[syn::Attribute],
    sig: &syn::Signature,
    block: &syn::Block,
    has_axum_ctx: &mut bool,
    sink: &mut FindingSink<'_>,
) {
    check_attrs_unsafe(attrs, sink);
    let name = ident_to_owned_stripped(&sig.ident);
    let line = sig.ident.span().start().line;
    if name == "enter_scope" || name == "leave_scope" {
        sink.push("manual_scope_token", line, &name, "manual scope token");
    }
    if name == "skip_json_ws" {
        sink.push("has_skip_json_ws", line, "skip_json_ws", "present");
    } else if name == "match_auth_scheme" {
        sink.push(
            "has_match_auth_scheme",
            line,
            "match_auth_scheme",
            "present",
        );
    } else if name == "scan_json_value_end" && block_has_lbracket_byte_lit(block) {
        sink.push(
            "has_scan_json_value_end_lbracket",
            line,
            "scan_json_value_end",
            "present",
        );
    }
    if sig.unsafety.is_some() {
        sink.push(
            "production_unsafe",
            line,
            format!("unsafe fn {name}"),
            "unsafe fn",
        );
    }
    if sig.asyncness.is_some() {
        *has_axum_ctx = true;
    }
    scan_fn_specific_rules(&name, block, sink);
    scan_fn_hot_audit(&name, block, sink);
}

fn inspect_macro_item_or_stmt(
    mac: &syn::Macro,
    seen_redacted: &mut HashSet<(usize, usize)>,
    sink: &mut FindingSink<'_>,
    raw_auth_header: &mut Option<(String, usize)>,
) {
    if let Some(last) = path_last_ident(&mac.path)
        && ident_eq_raw(last, "allocation_budget_suite")
    {
        sink.push(
            "has_alloc_budget_suite_macro",
            last.span().start().line,
            "allocation_budget_suite!",
            "present",
        );
    }
    scan_macro_tokens_single_pass(mac, seen_redacted, raw_auth_header, sink);
}

fn inspect_trait_for_guard_hygiene(tr: &syn::ItemTrait, sink: &mut FindingSink<'_>) {
    check_attrs_unsafe(&tr.attrs, sink);
    if tr.unsafety.is_some() {
        sink.push(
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
                sink.push(
                    "dataloader_cache_default_double_probe",
                    tf.sig.ident.span().start().line,
                    "get_or_insert_ref_with",
                    "DataLoaderCache::get_or_insert_ref_with must be a required trait method",
                );
                scan_fn_hot_audit("get_or_insert_ref_with", default_block, sink);
            }
        }
    }
}

#[derive(Default)]
struct GuardHygieneExtraSession {
    has_axum_ctx: bool,
    has_crypto_verify: bool,
    raw_auth_header: Option<(String, usize)>,
    seen_redacted: HashSet<(usize, usize)>,
}

impl<'ast> AstPassSession<'ast> for GuardHygieneExtraSession {
    fn on_start(&mut self, ctx: &AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        let mut sink = FindingSink::new(AUDIT, out);
        check_attrs_unsafe(&ctx.parsed.file().attrs, &mut sink);
    }

    fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        _ctx: &AuditContext<'ast>,
        out: &mut Vec<SecurityAuditFinding>,
    ) {
        let mut sink = FindingSink::new(AUDIT, out);
        match *ev {
            AstEvent::Item(Item::Fn(item_fn)) => inspect_fn_for_guard_hygiene(
                &item_fn.attrs,
                &item_fn.sig,
                &item_fn.block,
                &mut self.has_axum_ctx,
                &mut sink,
            ),
            AstEvent::ImplItemFn(m) => inspect_fn_for_guard_hygiene(
                &m.attrs,
                &m.sig,
                &m.block,
                &mut self.has_axum_ctx,
                &mut sink,
            ),
            AstEvent::Item(Item::Impl(imp)) => {
                check_attrs_unsafe(&imp.attrs, &mut sink);
                if imp.unsafety.is_some() {
                    sink.push(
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
                    self.has_axum_ctx = true;
                }
            }
            AstEvent::Item(Item::Trait(tr)) => inspect_trait_for_guard_hygiene(tr, &mut sink),
            AstEvent::Item(Item::ForeignMod(fm)) => {
                check_attrs_unsafe(&fm.attrs, &mut sink);
                if fm.unsafety.is_some() {
                    sink.push(
                        "production_unsafe",
                        fm.abi.extern_token.span.start().line,
                        "unsafe extern",
                        "unsafe extern",
                    );
                }
            }
            AstEvent::Item(Item::Macro(im)) => inspect_macro_item_or_stmt(
                &im.mac,
                &mut self.seen_redacted,
                &mut sink,
                &mut self.raw_auth_header,
            ),
            AstEvent::Item(Item::Use(iu)) => {
                if use_tree_mentions_any_ident(&iu.tree, &["axum", "HeaderMap", "FromRequestParts"])
                {
                    self.has_axum_ctx = true;
                }
                if use_tree_mentions_any_ident(&iu.tree, &["HmacSha256", "AuthIssuer"]) {
                    self.has_crypto_verify = true;
                }
            }
            AstEvent::Stmt(Stmt::Macro(sm)) => inspect_macro_item_or_stmt(
                &sm.mac,
                &mut self.seen_redacted,
                &mut sink,
                &mut self.raw_auth_header,
            ),
            AstEvent::Stmt(Stmt::Local(loc)) => {
                if let Pat::Ident(pi) = &loc.pat
                    && ident_eq_raw(&pi.ident, "struct_arc_only")
                {
                    sink.push(
                        "struct_arc_only_ident",
                        pi.ident.span().start().line,
                        "struct_arc_only",
                        "duplicate map",
                    );
                }
            }
            AstEvent::Expr(expr) => inspect_expr(
                expr,
                &mut self.seen_redacted,
                &mut sink,
                &mut self.has_axum_ctx,
                &mut self.has_crypto_verify,
                &mut self.raw_auth_header,
            ),
            _ => {}
        }
    }

    fn on_finish(&mut self, _ctx: &AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        if self.has_axum_ctx
            && !self.has_crypto_verify
            && let Some((hdr, line)) = self.raw_auth_header.take()
        {
            let mut sink = FindingSink::new(AUDIT, out);
            sink.push(
                "positive_handler_raw_auth_header",
                line,
                hdr,
                "non-vulnerable Axum handler trusts raw auth header without cryptographic verification",
            );
        }
    }
}

/// قاعدة تمرير أحادي لمدقّق `guard_hygiene_extra`.
pub struct GuardHygieneExtraRule;

impl AstPassRule for GuardHygieneExtraRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::FileEvents
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(GuardHygieneExtraSession::default())
    }
}

/// Audits guard stack hygiene, hot clones, JSON redaction, production unsafe,
/// non-volatile zeroize `.fill(0)`, `from_utf8(...).expect/unwrap`, and positive Axum raw headers.
#[must_use]
pub fn audit_guard_hygiene_extra(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::audit_context::run_ast_pass_rules(ctx, &[&GuardHygieneExtraRule])
}
