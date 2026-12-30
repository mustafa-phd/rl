//! قواعد التدقيق الذاتي المضاد للتراجع البنيوي في حزم الحراسة (`ex-ast-core` و`ex-guard-audit`).
//!
//! تمنع هذه القواعد:
//! 1. إعادة إدخال أي أغلفة عامة مكرّرة تنتهي بـ `_with_cfg` أو `_with_context_and_cfg` بدل [`AuditContext`].
//! 2. إعادة إدخال وحدات تدقيق مستودعية (`safety`، `security`، `lifetime_audit`، `verifier_audit`،
//!    `secret_taxonomy`، ...) داخل نواة `ex-ast-core/src/lib.rs`.

use syn::{ImplItem, Item, Visibility};

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::with_stripped_ident;

use crate::audit_context::AuditContext;
use crate::security_audit::SecurityAuditFinding;

/// الوحدات الوحيدة المسموح بها في الجذر العام لنواة `ex-ast-core/src/lib.rs`.
pub const ALLOWED_AST_CORE_MODULES: &[&str] = &["ast", "index", "shared"];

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
