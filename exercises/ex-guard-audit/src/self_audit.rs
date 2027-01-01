//! قواعد التدقيق الذاتي المضاد للتراجع البنيوي في حزم الحراسة (`ex-ast-core` و`ex-guard-audit`).
//!
//! تمنع هذه القواعد:
//! 1. إعادة إدخال أي أغلفة عامة مكرّرة تنتهي بـ `_with_cfg` أو `_with_context_and_cfg` بدل [`AuditContext`].
//! 2. إعادة إدخال وحدات تدقيق مستودعية (`safety`، `security`، `lifetime_audit`، `verifier_audit`،
//!    `secret_taxonomy`، ...) داخل نواة `ex-ast-core/src/lib.rs`.
//! 3. إعادة إدخال أكثر من موزّع `walk_expr_default` واحد لـ `syn::Expr` داخل `ex-ast-core`.
//! 4. إعادة إدخال مقيّمات تظليل `#[cfg]` متوازية عبر أكثر من وحدة داخل `ex-ast-core`.

use syn::{Block, Expr, ImplItem, Item, Pat, TraitItem, Visibility};

use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_file_prunable};
use ex_ast_core::ast::{ItemWalkOptions, ParsedSource, walk_expanded_items};
use ex_ast_core::shared::{ident_eq_raw, with_stripped_ident};

use crate::audit_context::AuditContext;
use crate::security_audit::SecurityAuditFinding;

/// الوحدات الوحيدة المسموح بها في الجذر العام لنواة `ex-ast-core/src/lib.rs`.
pub const ALLOWED_AST_CORE_MODULES: &[&str] = &["ast", "index", "shared"];

const CFG_SHADOWING_EVAL_CALLEES: &[&str] = &[
    "check_item_slice_shadowing",
    "check_item_ref_slice_shadowing",
    "collect_prod_impl_methods",
    "pair_set_contains",
];

fn is_forbidden_wrapper_name(name: &str) -> bool {
    name.ends_with("_with_cfg") || name.ends_with("_with_context_and_cfg")
}

/// يرصد أي دالة عامة تنتهي بـ `_with_cfg` أو `_with_context_and_cfg` لتجنّب تكرار الأغلفة.
#[must_use]
pub fn audit_no_with_cfg_wrappers(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Fn(func) if !matches!(func.vis, Visibility::Inherited) => {
            with_stripped_ident(&func.sig.ident, |name| {
                if is_forbidden_wrapper_name(name) {
                    findings.push(SecurityAuditFinding {
                        audit: "self_audit",
                        kind: "forbidden_with_cfg_wrapper",
                        line: func.sig.ident.span().start().line.max(1),
                        item_name: name.to_owned(),
                        detail: format!(
                            "self-audit: public `*_with_cfg` wrapper `{name}` is forbidden; accept `&AuditContext<'_>` or `CfgTestPolicy` instead"
                        ),
                    });
                }
            });
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !matches!(m.vis, Visibility::Inherited)
                {
                    with_stripped_ident(&m.sig.ident, |name| {
                        if is_forbidden_wrapper_name(name) {
                            findings.push(SecurityAuditFinding {
                                audit: "self_audit",
                                kind: "forbidden_with_cfg_wrapper",
                                line: m.sig.ident.span().start().line.max(1),
                                item_name: name.to_owned(),
                                detail: format!(
                                    "self-audit: public `*_with_cfg` wrapper method `{name}` is forbidden; accept `&AuditContext<'_>` or `CfgTestPolicy` instead"
                                ),
                            });
                        }
                    });
                }
            }
        }
        _ => {}
    });
    findings
}

/// يتحقق من أن جذر `ex-ast-core/src/lib.rs` يصدّر وحدات النواة الخالصة فقط (`ast`, `index`, `shared`).
#[must_use]
pub fn audit_ast_core_pure_kernel(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    for item in &ctx.parsed.file().items {
        if let Item::Mod(m) = item {
            with_stripped_ident(&m.ident, |name| {
                if !ALLOWED_AST_CORE_MODULES.contains(&name) {
                    findings.push(SecurityAuditFinding {
                        audit: "self_audit",
                        kind: "forbidden_ast_core_audit_module",
                        line: m.ident.span().start().line.max(1),
                        item_name: name.to_owned(),
                        detail: format!(
                            "self-audit: non-kernel module `mod {name}` is forbidden in `ex-ast-core/src/lib.rs`; allowed kernel modules: {ALLOWED_AST_CORE_MODULES:?}"
                        ),
                    });
                }
            });
        }
    }
    findings
}

fn pat_matches_expr_variant(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => pts
            .path
            .segments
            .iter()
            .any(|seg| ident_eq_raw(&seg.ident, "Expr")),
        Pat::Struct(ps) => ps
            .path
            .segments
            .iter()
            .any(|seg| ident_eq_raw(&seg.ident, "Expr")),
        Pat::Path(pp) => pp
            .path
            .segments
            .iter()
            .any(|seg| ident_eq_raw(&seg.ident, "Expr")),
        Pat::Or(po) => po.cases.iter().any(pat_matches_expr_variant),
        Pat::Paren(pp) => pat_matches_expr_variant(&pp.pat),
        _ => false,
    }
}

fn block_dispatches_expr_variants(block: &Block) -> bool {
    walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::ExprMatch(em) if em.arms.iter().any(|arm| pat_matches_expr_variant(&arm.pat)) => {
            WalkAction::Break
        }
        _ => WalkAction::Continue,
    })
}

/// يرصد وجود أكثر من تعريف غير مفوِّض لـ `walk_expr_default` يفكّك عقد `syn::Expr` داخل `ex-ast-core`.
#[must_use]
pub fn audit_no_duplicate_ast_walkers(
    files: &[(&str, &ParsedSource)],
) -> Vec<SecurityAuditFinding> {
    let mut dispatchers: Vec<(&str, usize)> = Vec::new();
    let opts = ItemWalkOptions::default();

    for &(rel_path, parsed) in files {
        walk_expanded_items(parsed, opts, &mut |item, _| match item {
            Item::Fn(func)
                if ident_eq_raw(&func.sig.ident, "walk_expr_default")
                    && block_dispatches_expr_variants(&func.block) =>
            {
                dispatchers.push((rel_path, func.sig.ident.span().start().line.max(1)));
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && ident_eq_raw(&m.sig.ident, "walk_expr_default")
                        && let Some(block) = &m.default
                        && block_dispatches_expr_variants(block)
                    {
                        dispatchers.push((rel_path, m.sig.ident.span().start().line.max(1)));
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && ident_eq_raw(&m.sig.ident, "walk_expr_default")
                        && block_dispatches_expr_variants(&m.block)
                    {
                        dispatchers.push((rel_path, m.sig.ident.span().start().line.max(1)));
                    }
                }
            }
            _ => {}
        });
    }

    if dispatchers.len() <= 1 {
        return Vec::new();
    }

    let (canonical_path, canonical_line) = dispatchers[0];
    dispatchers
        .into_iter()
        .skip(1)
        .map(|(path, line)| SecurityAuditFinding {
            audit: "self_audit",
            kind: "duplicate_walk_expr_default",
            line,
            item_name: path.to_owned(),
            detail: format!(
                "self-audit: duplicate `walk_expr_default` `syn::Expr` dispatcher in `{path}:{line}` (canonical kernel already defined at `{canonical_path}:{canonical_line}`); delegate to `AstTraversalKernel`"
            ),
        })
        .collect()
}

fn first_cfg_shadowing_call(parsed: &ParsedSource) -> Option<(usize, &'static str)> {
    let mut hit: Option<(usize, &'static str)> = None;
    let _ = walk_file_prunable(parsed.file(), true, |ev, _| {
        if let AstEvent::ExprCall(ec) = ev
            && let Expr::Path(ep) = ec.func.as_ref()
            && let Some(seg) = ep.path.segments.last()
        {
            for &callee in CFG_SHADOWING_EVAL_CALLEES {
                if ident_eq_raw(&seg.ident, callee) {
                    hit = Some((seg.ident.span().start().line.max(1), callee));
                    return WalkAction::Break;
                }
            }
        }
        WalkAction::Continue
    });
    hit
}

/// يرصد وجود مقيّمات تظليل `#[cfg]` متوازية عبر أكثر من وحدة داخل `ex-ast-core`.
#[must_use]
pub fn audit_no_parallel_cfg_shadowing_evaluators(
    files: &[(&str, &ParsedSource)],
) -> Vec<SecurityAuditFinding> {
    let mut evaluators: Vec<(&str, usize, &'static str)> = Vec::new();

    for &(rel_path, parsed) in files {
        if rel_path.ends_with("ast/cfg/shadowing.rs") || rel_path.contains("ast/cfg/shadowing/") {
            continue;
        }
        if let Some((line, callee)) = first_cfg_shadowing_call(parsed) {
            evaluators.push((rel_path, line, callee));
        }
    }

    if evaluators.len() <= 1 {
        return Vec::new();
    }

    let (canonical_path, canonical_line, _) = evaluators[0];
    evaluators
        .into_iter()
        .skip(1)
        .map(|(path, line, callee)| SecurityAuditFinding {
            audit: "self_audit",
            kind: "parallel_cfg_shadowing_evaluator",
            line,
            item_name: path.to_owned(),
            detail: format!(
                "self-audit: parallel `#[cfg]` shadowing evaluator `{callee}` in `{path}:{line}` (canonical evaluator already in `{canonical_path}:{canonical_line}`); route through `CfgPolicyEvaluator`"
            ),
        })
        .collect()
}
