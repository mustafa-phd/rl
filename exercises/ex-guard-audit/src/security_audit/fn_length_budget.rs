//! Workspace-wide Rust function line-budget rule (`<= 150` lines per function).

use ex_ast_core::shared::ident_to_owned_stripped;
use syn::{Block, ImplItem, Item, Signature, Stmt, TraitItem};

use crate::security_audit::{FindingSink, SecurityAuditFinding};
use crate::{AstPassKind, AstPassRule, AstPassSession, AuditContext};

const AUDIT: &str = "fn_length_budget";

/// Maximum allowed line span for any Rust function across workspace crates.
pub const MAX_RUST_FN_LINES: usize = 150;

fn check_fn_span(sig: &Signature, block: &Block, out: &mut Vec<SecurityAuditFinding>) {
    let start_line = sig.fn_token.span.start().line;
    let end_line = block.brace_token.span.close().end().line;
    let span_lines = end_line.saturating_sub(start_line) + 1;
    if span_lines > MAX_RUST_FN_LINES {
        let name = ident_to_owned_stripped(&sig.ident);
        let mut sink = FindingSink::new(AUDIT, out);
        sink.push(
            "fn_exceeds_max_lines",
            start_line,
            &name,
            format!(
                "guard-fn-length-budget lint: `fn {name}` spans {span_lines} lines (max {MAX_RUST_FN_LINES}); split into focused helper functions"
            ),
        );
    }
}

fn check_block_nested_items(block: &Block, out: &mut Vec<SecurityAuditFinding>) {
    for stmt in &block.stmts {
        if let Stmt::Item(item) = stmt {
            check_item(item, out);
        }
    }
}

fn check_item(item: &Item, out: &mut Vec<SecurityAuditFinding>) {
    match item {
        Item::Fn(func) => {
            check_fn_span(&func.sig, &func.block, out);
            check_block_nested_items(&func.block, out);
        }
        Item::Impl(imp) => {
            for member in &imp.items {
                if let ImplItem::Fn(method) = member {
                    check_fn_span(&method.sig, &method.block, out);
                    check_block_nested_items(&method.block, out);
                }
            }
        }
        Item::Trait(tr) => {
            for member in &tr.items {
                if let TraitItem::Fn(method) = member
                    && let Some(block) = &method.default
                {
                    check_fn_span(&method.sig, block, out);
                    check_block_nested_items(block, out);
                }
            }
        }
        Item::Mod(m) => {
            if let Some((_, items)) = &m.content {
                for inner in items {
                    check_item(inner, out);
                }
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct FnLengthBudgetSession;

impl<'ast> AstPassSession<'ast> for FnLengthBudgetSession {
    fn on_start(&mut self, ctx: &AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        for item in &ctx.parsed.file().items {
            check_item(item, out);
        }
    }
}

/// قاعدة [`AstPassRule`] لفرض حد 150 سطرًا لكل دالة Rust عبر مساحة العمل.
pub struct FnLengthBudgetRule;

impl AstPassRule for FnLengthBudgetRule {
    fn pass_kind(&self) -> AstPassKind {
        AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(&self, _ctx: &AuditContext<'ast>) -> Box<dyn AstPassSession<'ast> + 'ast> {
        Box::new(FnLengthBudgetSession)
    }
}

/// Audits all Rust functions, methods, and default trait methods against the 150-line budget.
#[must_use]
pub fn audit_fn_length_budget(ctx: &AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&FnLengthBudgetRule])
}
