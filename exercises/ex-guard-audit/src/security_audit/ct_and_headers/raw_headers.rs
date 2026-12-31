//! تدقيق `impl FromRequestParts` الذي يثق بترويسات الهوية الخام دون استدعاء `Actor::authenticate`/`AuthIssuer`.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{
    ReachableEvent, alias_resolves_to, walk_macro_cursor_tokens, walk_reachable_block,
};
use ex_ast_core::shared::{
    ident_in_raw, ident_to_owned_stripped, last_type_ident, unwrap_expr_parens_groups,
    with_stripped_ident,
};
use syn::{Block, Expr, ImplItem, Item, Stmt};

use super::super::{
    SecurityAuditFinding, contains_ascii_case_insensitive, impl_is_from_request_parts, visit_impls,
};

const RAW_IDENTITY_HEADERS: &[&str] = &["x-user-id", "x-tenant-id", "x-role"];

/// يرفض كتل `impl FromRequestParts` التي تقرأ ترويسات هوية خام دون استدعاء `Actor::authenticate`/`AuthIssuer`.
#[must_use]
pub fn audit_from_request_parts_raw_headers(
    ctx: &crate::AuditContext<'_>,
) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut findings = Vec::new();
    visit_impls(parsed, skip_cfg_test, &mut |imp, ctx| {
        if !impl_is_from_request_parts(imp, ctx.aliases) {
            return;
        }
        let Some(extractor_ident) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let extractor_name = ident_to_owned_stripped(extractor_ident);
        let mut found_headers: HashSet<&'static str> = HashSet::new();
        let mut has_auth_call = false;
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii {
                scan_from_request_parts_block(
                    &m.block,
                    ctx.aliases,
                    &mut found_headers,
                    &mut has_auth_call,
                );
            }
        }
        if !found_headers.is_empty() && !has_auth_call {
            let mut sorted: Vec<&str> = found_headers.into_iter().collect();
            sorted.sort_unstable();
            let headers_str = sorted
                .iter()
                .map(|h| format!("`{h}`"))
                .collect::<Vec<_>>()
                .join(", ");
            let detail = format!(
                "security-drift lint: `impl FromRequestParts` for `{extractor_name}` trusts raw identity header(s) ({headers_str}) without calling `Actor::authenticate` / `Actor::authenticate_at` / `AuthIssuer` verification"
            );
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "from_request_parts_raw_header",
                line: imp.impl_token.span.start().line,
                item_name: extractor_name,
                detail,
            });
        }
    });
    findings
}

fn scan_from_request_parts_block(
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    found_headers: &mut HashSet<&'static str>,
    has_auth_call: &mut bool,
) {
    // 1) مسح محافظ لاكتشاف أي قراءة محتملة لترويسات الهوية الخام.
    let _ = walk_block_prunable(block, false, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(item)) => {
            if matches!(item, Item::Const(_)) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        AstEvent::Macro(m) => {
            if m.path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "stringify")
            {
                return WalkAction::SkipChildren;
            }
            let _ = walk_macro_cursor_tokens(m, |cursor| {
                if let Some((lit, _)) = cursor.literal() {
                    let text = lit.to_string();
                    for &hdr in RAW_IDENTITY_HEADERS {
                        if contains_ascii_case_insensitive(&text, hdr) {
                            found_headers.insert(hdr);
                        }
                    }
                }
                ControlFlow::Continue::<()>(())
            });
            WalkAction::SkipChildren
        }
        AstEvent::LitStr(ls) => {
            let val = ls.value();
            for &hdr in RAW_IDENTITY_HEADERS {
                if contains_ascii_case_insensitive(&val, hdr) {
                    found_headers.insert(hdr);
                }
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });

    // 2) لا يُقبل `Actor::authenticate` / `AuthIssuer` إلا عبر استدعاء فعلي قابل للوصول.
    if *has_auth_call {
        return;
    }
    let _ = walk_reachable_block(block, 0, |ev, _| match ev {
        ReachableEvent::Stmt(Stmt::Item(item)) => {
            if matches!(item, Item::Const(_)) {
                WalkAction::Continue
            } else {
                WalkAction::SkipChildren
            }
        }
        ReachableEvent::Expr(Expr::Call(ec)) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func) {
                let len = ep.path.segments.len();
                if len >= 2 {
                    let is_actor = with_stripped_ident(&ep.path.segments[len - 2].ident, |prev| {
                        prev == "Actor" || alias_resolves_to(prev, "Actor", aliases)
                    });
                    let is_auth_fn = ident_in_raw(
                        &ep.path.segments[len - 1].ident,
                        &["authenticate", "authenticate_at"],
                    );
                    let is_issuer = ep.path.segments.iter().any(|s| {
                        with_stripped_ident(&s.ident, |name| {
                            name == "AuthIssuer" || alias_resolves_to(name, "AuthIssuer", aliases)
                        })
                    });
                    if (is_actor && is_auth_fn) || is_issuer {
                        *has_auth_call = true;
                        return WalkAction::Break;
                    }
                }
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::MethodCall(mc)) => {
            if ident_in_raw(&mc.method, &["authenticate", "authenticate_at"]) {
                *has_auth_call = true;
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}
