//! تدقيق `impl FromRequestParts` الذي يثق بترويسات الهوية الخام دون استدعاء `Actor::authenticate`/`AuthIssuer`.

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable};
use ex_ast_core::ast::{
    ParsedSource, ReachableEvent, alias_resolves_to, walk_macro_cursor_tokens, walk_reachable_block,
};
use ex_ast_core::shared::{last_type_ident, strip_raw_ident, unwrap_expr_parens_groups};
use syn::{Block, Expr, ImplItem, Item, Stmt};

use super::super::{
    SecurityAuditFinding, contains_ascii_case_insensitive, impl_is_from_request_parts,
    visit_impls_with_cfg,
};

const RAW_IDENTITY_HEADERS: &[&str] = &["x-user-id", "x-tenant-id", "x-role"];

/// يرفض كتل `impl FromRequestParts` التي تقرأ ترويسات هوية خام دون استدعاء `Actor::authenticate`/`AuthIssuer`.
#[must_use]
pub fn audit_from_request_parts_raw_headers(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_from_request_parts_raw_headers_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_from_request_parts_raw_headers`].
#[must_use]
pub fn audit_from_request_parts_raw_headers_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    visit_impls_with_cfg(parsed, skip_cfg_test, &mut |imp, ctx| {
        if !impl_is_from_request_parts(imp, ctx.aliases) {
            return;
        }
        let Some(extractor_ident) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let extractor_name = strip_raw_ident(extractor_ident);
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
                    let prev = strip_raw_ident(&ep.path.segments[len - 2].ident);
                    let last = strip_raw_ident(&ep.path.segments[len - 1].ident);
                    let is_actor = prev == "Actor" || alias_resolves_to(&prev, "Actor", aliases);
                    let is_issuer = ep.path.segments.iter().any(|s| {
                        let name = strip_raw_ident(&s.ident);
                        name == "AuthIssuer" || alias_resolves_to(&name, "AuthIssuer", aliases)
                    });
                    if (is_actor && (last == "authenticate" || last == "authenticate_at"))
                        || is_issuer
                    {
                        *has_auth_call = true;
                        return WalkAction::Break;
                    }
                }
            }
            WalkAction::Continue
        }
        ReachableEvent::Expr(Expr::MethodCall(mc)) => {
            let m = strip_raw_ident(&mc.method);
            if m == "authenticate" || m == "authenticate_at" {
                *has_auth_call = true;
                return WalkAction::Break;
            }
            WalkAction::Continue
        }
        _ => WalkAction::Continue,
    });
}
