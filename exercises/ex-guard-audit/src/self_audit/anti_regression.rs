//! قواعد التدقيق الذاتي المضاد لعودة مسار `AuditKind::Rule` القديم أو نداءات `.parse_body_with(` الخام.

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_file_prunable};
use ex_ast_core::shared::{ident_eq_raw, ident_in_raw, path_last_ident};
use syn::{Expr, Item};

use crate::security_audit::{FindingSink, SecurityAuditFinding};

const FORBIDDEN_LEGACY_RULE_MACROS: &[&str] = &[
    "rule_audit",
    "rule_audit_prod_default",
    "rule_audit_with_options",
];

fn path_is_audit_kind_rule(path: &syn::Path) -> bool {
    let mut rev = path.segments.iter().rev();
    matches!(
        (rev.next(), rev.next()),
        (Some(last), Some(prev))
            if ident_eq_raw(&prev.ident, "AuditKind") && ident_eq_raw(&last.ident, "Rule")
    )
}

fn check_raw_parse_body_with(rel_path: &str, parsed: &ParsedSource, sink: &mut FindingSink<'_>) {
    let _ = walk_file_prunable(parsed.file(), true, |ev, _| {
        if let AstEvent::Expr(Expr::MethodCall(mc)) = ev
            && ident_eq_raw(&mc.method, "parse_body_with")
        {
            let line = mc.method.span().start().line.max(1);
            sink.push(
                "forbidden_raw_parse_body_with",
                line,
                rel_path,
                format!(
                    "self-audit: `{rel_path}:{line}` calls `.parse_body_with(...)` directly; use `ex_ast_core::ast::macros::parse_macro_*` helpers instead"
                ),
            );
        }
        WalkAction::Continue
    });
}

/// يمنع إعادة إدخال `AuditKind::Rule` أو ماكروهات `rule_audit*!` في `ex-guard-audit/src`
/// أو نداءات `.parse_body_with(` الخام خارج `ex-ast-core/src/ast/macros.rs`.
#[must_use]
pub fn audit_no_legacy_rule_or_raw_parse_body(
    guard_audit_files: &[(&str, &ParsedSource)],
    ast_core_files: &[(&str, &ParsedSource)],
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let mut sink = FindingSink::new("self_audit", &mut findings);

    for &(rel_path, parsed) in guard_audit_files {
        if rel_path == "self_audit.rs" || rel_path.starts_with("self_audit/") {
            continue;
        }
        let _ = walk_file_prunable(parsed.file(), true, |ev, _| {
            match ev {
                AstEvent::Item(Item::Enum(ie)) if ident_eq_raw(&ie.ident, "AuditKind") => {
                    for variant in &ie.variants {
                        if ident_eq_raw(&variant.ident, "Rule") {
                            let line = variant.ident.span().start().line.max(1);
                            sink.push(
                                "forbidden_legacy_audit_kind_rule",
                                line,
                                rel_path,
                                format!(
                                    "self-audit: `{rel_path}:{line}` reintroduces `AuditKind::Rule`; register rules via `AstPass` / `AstPassRule` instead"
                                ),
                            );
                        }
                    }
                }
                AstEvent::Path(path) if path_is_audit_kind_rule(path) => {
                    let line = path
                        .segments
                        .last()
                        .map_or(1, |s| s.ident.span().start().line.max(1));
                    sink.push(
                        "forbidden_legacy_audit_kind_rule",
                        line,
                        rel_path,
                        format!(
                            "self-audit: `{rel_path}:{line}` references `AuditKind::Rule`; register rules via `AstPass` / `AstPassRule` instead"
                        ),
                    );
                }
                AstEvent::Item(Item::Macro(im))
                    if im
                        .ident
                        .as_ref()
                        .is_some_and(|id| ident_in_raw(id, FORBIDDEN_LEGACY_RULE_MACROS)) =>
                {
                    let line = im
                        .ident
                        .as_ref()
                        .map_or(1, |id| id.span().start().line.max(1));
                    sink.push(
                        "forbidden_legacy_rule_audit_macro",
                        line,
                        rel_path,
                        format!(
                            "self-audit: `{rel_path}:{line}` defines legacy `rule_audit*!` macro; use `ast_pass_audit!` / `context_pass_audit!` instead"
                        ),
                    );
                }
                AstEvent::Macro(mac)
                    if path_last_ident(&mac.path)
                        .is_some_and(|id| ident_in_raw(id, FORBIDDEN_LEGACY_RULE_MACROS)) =>
                {
                    let line =
                        path_last_ident(&mac.path).map_or(1, |id| id.span().start().line.max(1));
                    sink.push(
                        "forbidden_legacy_rule_audit_macro",
                        line,
                        rel_path,
                        format!(
                            "self-audit: `{rel_path}:{line}` invokes legacy `rule_audit*!` macro; use `ast_pass_audit!` / `context_pass_audit!` instead"
                        ),
                    );
                }
                AstEvent::Expr(Expr::MethodCall(mc))
                    if ident_eq_raw(&mc.method, "parse_body_with") =>
                {
                    let line = mc.method.span().start().line.max(1);
                    sink.push(
                        "forbidden_raw_parse_body_with",
                        line,
                        rel_path,
                        format!(
                            "self-audit: `{rel_path}:{line}` calls `.parse_body_with(...)` directly; use `ex_ast_core::ast::macros::parse_macro_*` helpers instead"
                        ),
                    );
                }
                _ => {}
            }
            WalkAction::Continue
        });
    }

    for &(rel_path, parsed) in ast_core_files {
        if rel_path == "ast/macros.rs" || rel_path.starts_with("ast/macros/") {
            continue;
        }
        check_raw_parse_body_with(rel_path, parsed, &mut sink);
    }

    findings
}
