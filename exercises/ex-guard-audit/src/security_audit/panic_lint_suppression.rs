//! قاعدة تدقيق AST تحكم كبت تحذيرات الذعر والفهرسة في `Clippy`
//! (`clippy::unwrap_used`، `clippy::expect_used`، `clippy::panic`، `clippy::indexing_slicing`):
//! - ترفض أي `#[allow(...)]` أو `#![allow(...)]` لهذه القواعد في شيفرة الإنتاج.
//! - ترفض أي `#[expect(...)]` أو `#![expect(...)]` بدون `reason = "..."` غير فارغ.

use std::collections::BTreeSet;

use ex_ast_core::ast::walker::AstEvent;
use ex_ast_core::shared::{attrs_is_skipped_in_prod, ident_eq_raw};
use syn::spanned::Spanned;
use syn::{Attribute, Meta, Path};

use super::{FindingSink, SecurityAuditFinding};
use crate::audit_context::{AstPassKind, AstPassRule, AstPassSession, run_ast_pass_rules};

const TARGET_PANIC_CLIPPY_LINTS: &[&str] =
    &["unwrap_used", "expect_used", "panic", "indexing_slicing"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum SuppressionAttrKind {
    Allow,
    Expect,
}

fn classify_suppression_attr(path: &Path) -> Option<SuppressionAttrKind> {
    let last = path.segments.last()?;
    let kind = if ident_eq_raw(&last.ident, "allow") {
        SuppressionAttrKind::Allow
    } else if ident_eq_raw(&last.ident, "expect") {
        SuppressionAttrKind::Expect
    } else {
        return None;
    };
    if path.segments.len() == 1 {
        return Some(kind);
    }
    let first = path.segments.first()?;
    if ident_eq_raw(&first.ident, "core") || ident_eq_raw(&first.ident, "std") {
        return Some(kind);
    }
    None
}

fn match_target_clippy_lint(path: &Path) -> Option<&'static str> {
    let mut rev = path.segments.iter().rev();
    let last = rev.next()?;
    let prev = rev.next()?;
    if rev.next().is_some() || !ident_eq_raw(&prev.ident, "clippy") {
        return None;
    }
    TARGET_PANIC_CLIPPY_LINTS
        .iter()
        .copied()
        .find(|&lint| ident_eq_raw(&last.ident, lint))
}

struct PanicLintSuppressionCollector {
    findings: Vec<SecurityAuditFinding>,
    seen: BTreeSet<(usize, &'static str, &'static str)>,
    skip_entire_file: bool,
}

impl PanicLintSuppressionCollector {
    fn record(&mut self, line: usize, kind: &'static str, lint: &'static str, detail: String) {
        let line = line.max(1);
        if self.seen.insert((line, kind, lint)) {
            FindingSink::new("panic_lint_suppression", &mut self.findings).push(
                kind,
                line,
                format!("clippy::{lint}"),
                detail,
            );
        }
    }

    fn inspect_attribute(&mut self, attr: &Attribute) {
        if self.skip_entire_file {
            return;
        }
        let Some(attr_kind) = classify_suppression_attr(attr.path()) else {
            return;
        };
        let Meta::List(meta_list) = &attr.meta else {
            return;
        };

        let mut matched_lints: Vec<&'static str> = Vec::new();
        let mut has_non_empty_reason = false;
        let _ = meta_list.parse_nested_meta(|meta| {
            if meta.path.segments.len() == 1
                && let Some(seg) = meta.path.segments.first()
                && ident_eq_raw(&seg.ident, "reason")
            {
                let value = meta.value()?;
                if let Ok(lit) = value.parse::<syn::LitStr>() {
                    if !lit.value().trim().is_empty() {
                        has_non_empty_reason = true;
                    }
                } else {
                    let _: proc_macro2::TokenStream = value.parse()?;
                }
                return Ok(());
            }

            if let Some(lint) = match_target_clippy_lint(&meta.path) {
                matched_lints.push(lint);
            }

            if meta.input.peek(syn::Token![=]) {
                let value = meta.value()?;
                let _: syn::Expr = value.parse()?;
            } else if meta.input.peek(syn::token::Paren) {
                let _ = meta.parse_nested_meta(|_| Ok(()));
            }
            Ok(())
        });

        if matched_lints.is_empty() {
            return;
        }

        let line = attr.span().start().line;
        match attr_kind {
            SuppressionAttrKind::Allow => {
                for lint in matched_lints {
                    self.record(
                        line,
                        "blanket_panic_lint_allow",
                        lint,
                        format!(
                            "panic-lint-suppression lint: `#[allow(clippy::{lint})]` is forbidden in non-test production code; fix the panic/indexing site or use `#[expect(clippy::{lint}, reason = \"...\")]` for provably safe invariants"
                        ),
                    );
                }
            }
            SuppressionAttrKind::Expect if !has_non_empty_reason => {
                for lint in matched_lints {
                    self.record(
                        line,
                        "reasonless_panic_lint_expect",
                        lint,
                        format!(
                            "panic-lint-suppression lint: `#[expect(clippy::{lint})]` in non-test production code must include a non-empty `reason = \"...\"` justification"
                        ),
                    );
                }
            }
            SuppressionAttrKind::Expect => {}
        }
    }
}

/// قاعدة تمرير AST موحّدة لمنع `#[allow(clippy::...)]` و`#[expect(clippy::...)]` بدون سبب لقواعد الذعر والفهرسة.
pub struct PanicLintSuppressionRule;

impl<'ast> AstPassSession<'ast> for PanicLintSuppressionCollector {
    fn on_start(&mut self, ctx: &crate::AuditContext<'ast>, _out: &mut Vec<SecurityAuditFinding>) {
        if ctx.skip_cfg_test() && attrs_is_skipped_in_prod(&ctx.parsed.file().attrs) {
            self.skip_entire_file = true;
        }
    }

    fn on_event(
        &mut self,
        ev: &AstEvent<'_>,
        _ctx: &crate::AuditContext<'ast>,
        _out: &mut Vec<SecurityAuditFinding>,
    ) {
        if let AstEvent::Attribute(attr) = ev {
            self.inspect_attribute(attr);
        }
    }

    fn on_finish(&mut self, _ctx: &crate::AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        out.append(&mut self.findings);
    }
}

impl AstPassRule for PanicLintSuppressionRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::FileEvents
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(PanicLintSuppressionCollector {
            findings: Vec::new(),
            seen: BTreeSet::new(),
            skip_entire_file: false,
        })
    }
}

/// يدقّق شجرة AST لرصد `#[allow(clippy::...)]` أو `#[expect(clippy::...)]` بلا `reason` لقواعد الذعر والفهرسة.
#[must_use]
pub fn audit_panic_lint_suppression(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    run_ast_pass_rules(ctx, &[&PanicLintSuppressionRule])
}
