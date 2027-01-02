//! تدقيق AST لسلامة المنشئات العامة (`ctor_safety`):
//! - يرصد ماكروهات الذعر واستدعاءات `.unwrap()`/`.expect()`/`panic_any` داخل المنشئات العامة.
//! - يفصل `todo!` بنوع مستقل (`ctor_todo_macro`) حتى تسمح بوابة المستودع بهياكل التمارين
//!   في `exercises/` و`capstones/` وترفضه في `examples/` و`capstones/mini-cms-reference/`.
//! - يتجاهل كتل `const { ... }` (`Expr::Const`) ووحدات `#[cfg(test)]`.
//! - يرصد التخصيصات غير المقيّدة المدفوعة بمعاملات المستدعي عبر `ctor_alloc`.

use std::collections::HashSet;

use ex_ast_core::ast::ItemWalkContext;
use ex_ast_core::shared::{LocalTypeResolver, ident_to_owned_stripped, with_stripped_ident};
use syn::{Expr, ImplItem, Item};

use super::ctor_alloc::scan_ctor_unbounded_allocs;
use super::ttl_and_panics::path_panic_fn;
use super::{
    WalkNode, is_skipped_attrs_cfg, line_of, type_root_ident_str, walk_block_nodes_with_index,
};
use crate::security_audit::SecurityAuditFinding;

const CTOR_EXACT_NAMES: &[&str] = &[
    "new",
    "with_capacity",
    "from_ref",
    "with_tag",
    "try_new",
    "try_with_capacity",
    "try_from_ref",
    "try_with_tag",
];
const CTOR_PREFIXES: &[&str] = &["new_", "with_capacity_", "try_new_"];
const CTOR_PANIC_MACROS: &[&str] = &[
    "panic",
    "assert",
    "assert_eq",
    "assert_ne",
    "unreachable",
    "unimplemented",
    "todo",
];

fn is_public_ctor_name(name: &str) -> bool {
    CTOR_EXACT_NAMES.contains(&name) || CTOR_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_const_static_only_ctor(sig: &syn::Signature) -> bool {
    if sig.constness.is_none() || sig.inputs.is_empty() {
        return false;
    }
    sig.inputs.iter().all(|arg| {
        matches!(
            arg,
            syn::FnArg::Typed(pt)
                if matches!(
                    pt.ty.as_ref(),
                    syn::Type::Reference(tr)
                        if tr.lifetime.as_ref().is_some_and(|lt| lt.ident == "static")
                )
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn audit_ctor_body(
    owner: &str,
    m: &syn::ImplItemFn,
    skip_cfg_test: bool,
    macro_index: &ex_ast_core::ast::MacroIndex,
    resolver: &LocalTypeResolver<'_>,
    walk_ctx: &ItemWalkContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let fn_name = ident_to_owned_stripped(&m.sig.ident);
    let item_name = format!("{owner}::{fn_name}");
    let mut seen: HashSet<(usize, &'static str, &'static str)> = HashSet::new();
    let mut push_unique = |line: usize, kind: &'static str, key: &'static str, detail: String| {
        if seen.insert((line, kind, key)) {
            findings.push(SecurityAuditFinding {
                audit: "ctor_safety",
                kind,
                line,
                item_name: item_name.to_owned(),
                detail,
            });
        }
    };

    walk_block_nodes_with_index(
        &m.block,
        skip_cfg_test,
        true,
        Some(macro_index),
        &mut |node| match node {
            WalkNode::Expr(Expr::MethodCall(mc)) => {
                let matched = with_stripped_ident(&mc.method, |name| match name {
                    "unwrap" => Some("unwrap"),
                    "unwrap_err" => Some("unwrap_err"),
                    "unwrap_unchecked" => Some("unwrap_unchecked"),
                    "expect" => Some("expect"),
                    "expect_err" => Some("expect_err"),
                    _ => None,
                });
                if let Some(method_name) = matched {
                    push_unique(
                        line_of(mc.method.span()),
                        "ctor_panic_method",
                        method_name,
                        format!(
                            "public constructor `{item_name}` must not call `.{method_name}()`; return a typed `Result` instead"
                        ),
                    );
                }
            }
            WalkNode::Expr(Expr::Call(ec)) => {
                if let Expr::Path(ep) = ec.func.as_ref()
                    && let Some((line, _, method_name)) = path_panic_fn(ep, resolver, walk_ctx)
                {
                    push_unique(
                        line,
                        "ctor_panic_call",
                        method_name,
                        format!(
                            "public constructor `{item_name}` must not call `{method_name}`; return a typed `Result` instead"
                        ),
                    );
                }
            }
            WalkNode::Expr(Expr::Path(ep)) => {
                if let Some((line, _, method_name)) = path_panic_fn(ep, resolver, walk_ctx) {
                    push_unique(
                        line,
                        "ctor_panic_call",
                        method_name,
                        format!(
                            "public constructor `{item_name}` must not reference `{method_name}`; return a typed `Result` instead"
                        ),
                    );
                }
            }
            WalkNode::Macro(mac) => {
                if let Some(last) = mac.path.segments.last()
                    && let Some(resolved) = walk_ctx
                        .use_table
                        .resolved_ident_target(&last.ident, CTOR_PANIC_MACROS)
                {
                    let kind = if resolved == "todo" {
                        "ctor_todo_macro"
                    } else {
                        "ctor_panic_macro"
                    };
                    push_unique(
                        line_of(last.ident.span()),
                        kind,
                        resolved,
                        format!(
                            "public constructor `{item_name}` must not call `{resolved}!`; return a typed `Result` instead"
                        ),
                    );
                }
            }
            _ => {}
        },
    );

    scan_ctor_unbounded_allocs(&item_name, &fn_name, &m.sig, &m.block, findings);
}

fn check_ctor_safety_item(
    item: &Item,
    walk_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
    ctx: &crate::AuditContext<'_>,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let Item::Impl(imp) = item else {
        return;
    };
    if imp.trait_.is_some() {
        return;
    }
    let Some(owner) = type_root_ident_str(&imp.self_ty) else {
        return;
    };
    let skip_cfg_test = ctx.skip_cfg_test();
    let resolver = ctx.parsed.local_type_resolver();
    let macro_index = ctx.parsed.macro_index();
    for ii in &imp.items {
        let ImplItem::Fn(m) = ii else {
            continue;
        };
        if is_skipped_attrs_cfg(&m.attrs, skip_cfg_test)
            || !matches!(m.vis, syn::Visibility::Public(_))
            || is_const_static_only_ctor(&m.sig)
        {
            continue;
        }
        if !with_stripped_ident(&m.sig.ident, is_public_ctor_name) {
            continue;
        }
        audit_ctor_body(
            &owner,
            m,
            skip_cfg_test,
            macro_index,
            resolver,
            walk_ctx,
            findings,
        );
    }
}

/// قاعدة [`crate::AstPassRule`] لتدقيق سلامة المنشئات العامة (`ctor_safety`).
pub const CTOR_SAFETY_RULE: crate::ExpandedItemPassRule = crate::ExpandedItemPassRule {
    on_item: check_ctor_safety_item,
    skip_fn_blocks: true,
    crate_context: crate::AstPassCrateContext::None,
};

/// يدقّق جميع المنشئات العامة المتأصّلة بحثًا عن الذعر والتخصيص غير المقيّد (`ctor_safety`).
#[must_use]
pub fn audit_ctor_safety(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&CTOR_SAFETY_RULE])
}
