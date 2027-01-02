//! قاعدة تدقيق AST شاملة للمستودع لسياسة أمان المحتوى (`Content-Security-Policy`):
//! - رفض تضمين `nonce-{}` غير متحقق منه أو ثابتًا مشفرًا في ترويسة `Content-Security-Policy`.
//! - رفض دمج توجيهات/مصادر CSP ديناميكية (`format!`, `push_str`, `+`) دون التحقق من حقن الفاصلة المنقوطة أو أسطر CRLF.
//! - رفض التوجيهات غير الآمنة (`'unsafe-inline'`, `'unsafe-eval'`) في شيفرة الإنتاج.

use std::collections::{HashMap, HashSet};

use ex_ast_core::shared::{ident_to_owned_stripped, unwrap_expr_parens_groups};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, ExprBinary, ExprLit, ExprMacro, ExprMethodCall, ImplItem, Item, Lit, Local,
    StmtMacro, TraitItem,
};

use super::{FindingSink, SecurityAuditFinding, contains_ascii_case_insensitive};

mod validation;

use validation::{
    collect_validated_vars, expr_is_validated, expr_root_ident, extract_named_format_placeholders,
    has_any_format_placeholder, pat_ident_name,
};

const CSP_DIRECTIVE_MARKERS: &[&str] = &[
    "content-security-policy",
    "default-src",
    "script-src",
    "style-src",
    "frame-ancestors",
    "object-src",
    "base-uri",
    "connect-src",
    "img-src",
];

const UNSAFE_CSP_TOKENS: &[&str] = &["'unsafe-inline'", "'unsafe-eval'"];

const STRING_BUILDER_METHODS: &[&str] = &[
    "push_str",
    "push",
    "extend",
    "append",
    "insert_str",
    "write_str",
];

fn is_csp_text(s: &str) -> bool {
    CSP_DIRECTIVE_MARKERS
        .iter()
        .any(|m| contains_ascii_case_insensitive(s, m))
}

fn has_unsafe_csp_directive(s: &str) -> Option<&'static str> {
    UNSAFE_CSP_TOKENS
        .iter()
        .copied()
        .find(|tok| contains_ascii_case_insensitive(s, tok))
}

fn has_static_hardcoded_nonce(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(pos) = rest.find("'nonce-") {
        let after = &rest[pos + "'nonce-".len()..];
        if let Some(end) = after.find('\'') {
            let val = &after[..end];
            if !val.is_empty()
                && !val.contains('{')
                && !val.contains('}')
                && val != "..."
                && !val.starts_with('<')
            {
                return true;
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    false
}

struct CspBlockVisitor<'a> {
    fn_name: &'a str,
    validated_vars: HashSet<String>,
    csp_builder_vars: HashMap<String, bool>,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl CspBlockVisitor<'_> {
    fn mark_csp_builder(&mut self, var: String, is_nonce: bool) {
        self.csp_builder_vars
            .entry(var)
            .and_modify(|existing| *existing |= is_nonce)
            .or_insert(is_nonce);
    }

    fn push_finding(&mut self, kind: &'static str, line: usize, detail: String) {
        FindingSink::new("csp_policy", self.findings).push(kind, line, self.fn_name, detail);
    }

    fn audit_csp_literal_text(&mut self, val: &str, line: usize, context_verb: &str) {
        if let Some(unsafe_tok) = has_unsafe_csp_directive(val) {
            self.push_finding(
                "csp_unsafe_directive",
                line,
                format!(
                    "csp-policy lint: `{}` {context_verb} a Content-Security-Policy header containing `{unsafe_tok}`; use cryptographic per-request nonces or strict hashes instead",
                    self.fn_name
                ),
            );
        }
        if has_static_hardcoded_nonce(val) {
            self.push_finding(
                "csp_static_nonce",
                line,
                format!(
                    "csp-policy lint: `{}` embeds a static hardcoded CSP nonce literal; generate a fresh cryptographically random per-request nonce",
                    self.fn_name
                ),
            );
        }
    }

    fn format_args_all_validated<'a>(
        &self,
        fmt_val: &str,
        fmt_args: impl IntoIterator<Item = &'a Expr>,
    ) -> bool {
        let mut named_args: HashMap<String, &Expr> = HashMap::new();
        for arg in fmt_args {
            if let Expr::Assign(ea) = unwrap_expr_parens_groups(arg)
                && let Some(lhs_name) = expr_root_ident(&ea.left)
            {
                named_args.insert(lhs_name, &ea.right);
                if !expr_is_validated(&ea.right, &self.validated_vars) {
                    return false;
                }
            } else if !expr_is_validated(arg, &self.validated_vars) {
                return false;
            }
        }
        for placeholder in extract_named_format_placeholders(fmt_val) {
            if !named_args.contains_key(&placeholder) && !self.validated_vars.contains(&placeholder)
            {
                return false;
            }
        }
        true
    }

    fn audit_format_call<'a>(
        &mut self,
        fmt_lit: &syn::LitStr,
        fmt_args: impl IntoIterator<Item = &'a Expr>,
    ) {
        let fmt_val = fmt_lit.value();
        if !is_csp_text(&fmt_val) {
            return;
        }
        let line = fmt_lit.span().start().line.max(1);
        self.audit_csp_literal_text(&fmt_val, line, "builds");
        if has_any_format_placeholder(&fmt_val)
            && !self.format_args_all_validated(&fmt_val, fmt_args)
        {
            let is_nonce = contains_ascii_case_insensitive(&fmt_val, "nonce-");
            let (kind, detail) = if is_nonce {
                (
                    "csp_unvalidated_nonce",
                    format!(
                        "csp-policy lint: `{}` interpolates a dynamic CSP nonce without charset/CRLF/quote validation; validate base64url/alphanumeric nonce characters or use a validated `CspNonce` newtype",
                        self.fn_name
                    ),
                )
            } else {
                (
                    "csp_directive_injection",
                    format!(
                        "csp-policy lint: `{}` interpolates dynamic input into a Content-Security-Policy directive without rejecting `;`, `\\r`, `\\n`, or unsafe tokens",
                        self.fn_name
                    ),
                )
            };
            self.push_finding(kind, line, detail);
        }
    }
    fn audit_macro(&mut self, mac: &syn::Macro) {
        let mac_name = mac
            .path
            .segments
            .last()
            .map(|s| ident_to_owned_stripped(&s.ident));
        if let Some(name) = mac_name.as_deref()
            && let Ok(args) = ex_ast_core::ast::parse_macro_expr_args(mac)
        {
            match name {
                "format" => {
                    if let Some(Expr::Lit(ExprLit {
                        lit: Lit::Str(fmt_lit),
                        ..
                    })) = args.first()
                    {
                        self.audit_format_call(fmt_lit, args.iter().skip(1));
                    }
                }
                "write" | "writeln" => {
                    if let Some(Expr::Lit(ExprLit {
                        lit: Lit::Str(fmt_lit),
                        ..
                    })) = args.iter().nth(1)
                    {
                        let fmt_val = fmt_lit.value();
                        if is_csp_text(&fmt_val)
                            && let Some(writer_expr) = args.first()
                            && let Some(writer_id) = expr_root_ident(writer_expr)
                        {
                            self.mark_csp_builder(
                                writer_id,
                                contains_ascii_case_insensitive(&fmt_val, "nonce-"),
                            );
                        }
                        self.audit_format_call(fmt_lit, args.iter().skip(2));
                    }
                }
                "concat" => {
                    let mut combined = String::new();
                    for arg in &args {
                        if let Expr::Lit(ExprLit {
                            lit: Lit::Str(s), ..
                        }) = unwrap_expr_parens_groups(arg)
                        {
                            combined.push_str(&s.value());
                        }
                    }
                    if is_csp_text(&combined) {
                        let line = mac.span().start().line.max(1);
                        self.audit_csp_literal_text(&combined, line, "builds");
                    }
                }
                _ => {}
            }
        }
    }
}

fn expr_str_lit_value(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.value()),
        Expr::Reference(r) => expr_str_lit_value(&r.expr),
        Expr::MethodCall(mc)
            if mc.method == "to_owned" || mc.method == "to_string" || mc.method == "into" =>
        {
            expr_str_lit_value(&mc.receiver)
        }
        Expr::Call(call) if call.args.len() == 1 => call.args.first().and_then(expr_str_lit_value),
        _ => None,
    }
}

fn expr_is_csp_str_lit(expr: &Expr) -> bool {
    expr_str_lit_value(expr).is_some_and(|v| is_csp_text(&v))
}

fn expr_has_nonce_str_lit(expr: &Expr) -> bool {
    expr_str_lit_value(expr).is_some_and(|v| contains_ascii_case_insensitive(&v, "nonce-"))
}

impl<'ast> Visit<'ast> for CspBlockVisitor<'_> {
    fn visit_local(&mut self, node: &'ast Local) {
        if let Some(init) = &node.init
            && let Some(var_name) = pat_ident_name(&node.pat)
            && expr_is_csp_str_lit(&init.expr)
        {
            self.mark_csp_builder(var_name, expr_has_nonce_str_lit(&init.expr));
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        self.audit_macro(&node.mac);
        visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast StmtMacro) {
        self.audit_macro(&node.mac);
        visit::visit_stmt_macro(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = ident_to_owned_stripped(&node.method);
        if STRING_BUILDER_METHODS.contains(&method.as_str()) {
            let arg_opt = if method == "insert_str" {
                node.args.iter().nth(1)
            } else {
                node.args.first()
            };
            if let Some(arg) = arg_opt {
                let recv_id = expr_root_ident(&node.receiver);
                let recv_state = recv_id
                    .as_deref()
                    .and_then(|id| self.csp_builder_vars.get(id).copied());
                let mut recv_is_csp = expr_is_csp_str_lit(&node.receiver) || recv_state.is_some();
                let recv_is_nonce =
                    expr_has_nonce_str_lit(&node.receiver) || recv_state == Some(true);

                if let Some(lit_val) = expr_str_lit_value(arg) {
                    let lit_has_nonce = contains_ascii_case_insensitive(&lit_val, "nonce-");
                    if is_csp_text(&lit_val) {
                        recv_is_csp = true;
                        if let Some(id) = recv_id {
                            self.mark_csp_builder(id, lit_has_nonce);
                        }
                    } else if recv_is_csp
                        && lit_has_nonce
                        && let Some(id) = recv_id
                    {
                        self.mark_csp_builder(id, true);
                    }
                    if recv_is_csp {
                        let line = arg.span().start().line.max(1);
                        self.audit_csp_literal_text(&lit_val, line, "builds");
                    }
                } else if recv_is_csp && !expr_is_validated(arg, &self.validated_vars) {
                    let line = node.method.span().start().line.max(1);
                    let (kind, detail) = if recv_is_nonce {
                        (
                            "csp_unvalidated_nonce",
                            format!(
                                "csp-policy lint: `{}` appends an unvalidated dynamic CSP nonce via `{method}` without charset/CRLF/quote validation",
                                self.fn_name
                            ),
                        )
                    } else {
                        (
                            "csp_directive_injection",
                            format!(
                                "csp-policy lint: `{}` appends dynamic input onto a Content-Security-Policy header via `{method}` without rejecting `;`, `\\r`, or `\\n`",
                                self.fn_name
                            ),
                        )
                    };
                    self.push_finding(kind, line, detail);
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if matches!(node.op, BinOp::Add(_)) {
            let lhs_csp = expr_is_csp_str_lit(&node.left)
                || expr_root_ident(&node.left)
                    .is_some_and(|id| self.csp_builder_vars.contains_key(&id));
            if lhs_csp && !expr_is_validated(&node.right, &self.validated_vars) {
                let line = node.left.span().start().line.max(1);
                self.push_finding(
                    "csp_directive_injection",
                    line,
                    format!(
                        "csp-policy lint: `{}` concatenates dynamic input onto a Content-Security-Policy header without rejecting `;`, `\\r`, or `\\n`",
                        self.fn_name
                    ),
                );
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if let Lit::Str(s) = &node.lit {
            let val = s.value();
            if is_csp_text(&val) {
                let line = s.span().start().line.max(1);
                self.audit_csp_literal_text(&val, line, "defines");
            }
        }
        visit::visit_expr_lit(self, node);
    }
}

fn audit_csp_in_block(
    fn_name: &str,
    sig: &syn::Signature,
    block: &Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let validated_vars = collect_validated_vars(sig, block);
    let mut visitor = CspBlockVisitor {
        fn_name,
        validated_vars,
        csp_builder_vars: HashMap::new(),
        findings,
    };
    visit::visit_block(&mut visitor, block);
}

fn audit_csp_in_expr(item_name: &str, expr: &Expr, findings: &mut Vec<SecurityAuditFinding>) {
    let mut visitor = CspBlockVisitor {
        fn_name: item_name,
        validated_vars: HashSet::new(),
        csp_builder_vars: HashMap::new(),
        findings,
    };
    visit::visit_expr(&mut visitor, expr);
}

#[derive(Default)]
struct CspPolicySession {
    findings: Vec<SecurityAuditFinding>,
}

impl<'ast> crate::AstPassSession<'ast> for CspPolicySession {
    fn on_expanded_item(
        &mut self,
        item: &Item,
        _item_ctx: &ex_ast_core::ast::ItemWalkContext<'_>,
        ctx: &crate::AuditContext<'ast>,
        _out: &mut Vec<SecurityAuditFinding>,
    ) {
        let findings = &mut self.findings;
        match item {
            Item::Fn(f) => {
                let name = ident_to_owned_stripped(&f.sig.ident);
                audit_csp_in_block(&name, &f.sig, &f.block, findings);
            }
            Item::Const(c) => {
                let name = ident_to_owned_stripped(&c.ident);
                audit_csp_in_expr(&name, &c.expr, findings);
            }
            Item::Static(s) => {
                let name = ident_to_owned_stripped(&s.ident);
                audit_csp_in_expr(&name, &s.expr, findings);
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    match ii {
                        ImplItem::Fn(m)
                            if !(ctx.skip_cfg_test()
                                && ex_ast_core::ast::attrs_is_test_only(&m.attrs)) =>
                        {
                            let name = ident_to_owned_stripped(&m.sig.ident);
                            audit_csp_in_block(&name, &m.sig, &m.block, findings);
                        }
                        ImplItem::Const(c)
                            if !(ctx.skip_cfg_test()
                                && ex_ast_core::ast::attrs_is_test_only(&c.attrs)) =>
                        {
                            let name = ident_to_owned_stripped(&c.ident);
                            audit_csp_in_expr(&name, &c.expr, findings);
                        }
                        _ => {}
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    match ti {
                        TraitItem::Fn(m)
                            if !(ctx.skip_cfg_test()
                                && ex_ast_core::ast::attrs_is_test_only(&m.attrs)) =>
                        {
                            if let Some(default_block) = &m.default {
                                let name = ident_to_owned_stripped(&m.sig.ident);
                                audit_csp_in_block(&name, &m.sig, default_block, findings);
                            }
                        }
                        TraitItem::Const(c)
                            if !(ctx.skip_cfg_test()
                                && ex_ast_core::ast::attrs_is_test_only(&c.attrs)) =>
                        {
                            if let Some((_, default_expr)) = &c.default {
                                let name = ident_to_owned_stripped(&c.ident);
                                audit_csp_in_expr(&name, default_expr, findings);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn on_finish(&mut self, _ctx: &crate::AuditContext<'ast>, out: &mut Vec<SecurityAuditFinding>) {
        self.findings.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.kind.cmp(b.kind))
                .then_with(|| a.item_name.cmp(&b.item_name))
        });
        self.findings
            .dedup_by(|a, b| a.line == b.line && a.kind == b.kind && a.item_name == b.item_name);
        out.append(&mut self.findings);
    }
}

/// قاعدة [`crate::AstPassRule`] لسياسة أمان المحتوى (`Content-Security-Policy`).
pub struct CspPolicyRule;

impl crate::AstPassRule for CspPolicyRule {
    fn pass_kind(&self) -> crate::AstPassKind {
        crate::AstPassKind::ExpandedItems
    }

    fn new_session<'ast>(
        &self,
        _ctx: &crate::AuditContext<'ast>,
    ) -> Box<dyn crate::AstPassSession<'ast> + 'ast> {
        Box::new(CspPolicySession::default())
    }
}

/// يدقّق ترويسات `Content-Security-Policy` ضد حقن التوجيهات والرموز المؤقتة (`nonce`) غير
/// المتحقّق منها أو الثابتة والتوجيهات غير الآمنة (`'unsafe-inline'` / `'unsafe-eval'`).
#[must_use]
pub fn audit_csp_policy(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    crate::run_ast_pass_rules(ctx, &[&CspPolicyRule])
}
