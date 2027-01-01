//! قاعدة تدقيق AST شاملة للمستودع لسياسة أمان المحتوى (`Content-Security-Policy`):
//! - رفض تضمين `nonce-{}` غير متحقق منه أو ثابتًا مشفرًا في ترويسة `Content-Security-Policy`.
//! - رفض دمج توجيهات/مصادر CSP ديناميكية (`format!`, `push_str`, `+`) دون التحقق من حقن الفاصلة المنقوطة أو أسطر CRLF.
//! - رفض التوجيهات غير الآمنة (`'unsafe-inline'`, `'unsafe-eval'`) في شيفرة الإنتاج.

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::ident_to_owned_stripped;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, ExprBinary, ExprCall, ExprLit, ExprMacro, ExprMethodCall, ImplItem, Item,
    Lit, Token, TraitItem,
};

use super::{SecurityAuditFinding, contains_ascii_case_insensitive};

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

const VALIDATION_HELPER_HINTS: &[&str] = &[
    "is_ascii_alphanumeric",
    "is_ascii_hexdigit",
    "is_ascii_graphic",
    "validate_csp",
    "validate_nonce",
    "sanitize_csp",
    "is_valid_csp",
    "is_valid_nonce",
    "csp_nonce",
    "encode_nonce",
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

fn block_has_csp_validation(block: &Block) -> bool {
    struct ValidationFinder {
        found: bool,
    }
    impl<'ast> Visit<'ast> for ValidationFinder {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if self.found {
                return;
            }
            let m = ident_to_owned_stripped(&node.method).to_ascii_lowercase();
            if VALIDATION_HELPER_HINTS.iter().any(|h| m.contains(h)) {
                self.found = true;
                return;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if self.found {
                return;
            }
            if let Expr::Path(ep) = node.func.as_ref()
                && let Some(seg) = ep.path.segments.last()
            {
                let name = ident_to_owned_stripped(&seg.ident).to_ascii_lowercase();
                if VALIDATION_HELPER_HINTS.iter().any(|h| name.contains(h)) {
                    self.found = true;
                    return;
                }
            }
            visit::visit_expr_call(self, node);
        }

        fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
            if self.found {
                return;
            }
            match &node.lit {
                Lit::Char(c) if matches!(c.value(), ';' | '\r' | '\n' | '\'') => {
                    self.found = true;
                }
                Lit::Byte(b) if matches!(b.value(), b';' | b'\r' | b'\n' | b'\'') => {
                    self.found = true;
                }
                Lit::Str(s) => {
                    let v = s.value();
                    if (v.contains(';') || v.contains('\r') || v.contains('\n'))
                        && !is_csp_text(&v)
                        && v.len() <= 16
                    {
                        self.found = true;
                    }
                }
                _ => {}
            }
        }
    }
    let mut finder = ValidationFinder { found: false };
    visit::visit_block(&mut finder, block);
    finder.found
}

fn sig_uses_validated_csp_newtypes_only(sig: &syn::Signature) -> bool {
    let mut has_any_param = false;
    for arg in &sig.inputs {
        let syn::FnArg::Typed(pt) = arg else {
            continue;
        };
        has_any_param = true;
        let ty_str = quote::ToTokens::to_token_stream(&pt.ty).to_string();
        if ty_str.contains("str") || ty_str.contains("String") {
            return false;
        }
    }
    has_any_param
}

struct CspBlockVisitor<'a> {
    fn_name: &'a str,
    validated: bool,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl CspBlockVisitor<'_> {
    fn push_finding(&mut self, kind: &'static str, line: usize, detail: String) {
        self.findings.push(SecurityAuditFinding {
            audit: "csp_policy",
            kind,
            line,
            item_name: self.fn_name.to_owned(),
            detail,
        });
    }

    fn audit_format_literal(&mut self, fmt_lit: &syn::LitStr) {
        let fmt_val = fmt_lit.value();
        if !is_csp_text(&fmt_val) {
            return;
        }
        let line = fmt_lit.span().start().line.max(1);
        if let Some(unsafe_tok) = has_unsafe_csp_directive(&fmt_val) {
            self.push_finding(
                "csp_unsafe_directive",
                line,
                format!(
                    "csp-policy lint: `{}` builds a Content-Security-Policy header containing `{unsafe_tok}`; use cryptographic per-request nonces or strict hashes instead",
                    self.fn_name
                ),
            );
        }
        if has_static_hardcoded_nonce(&fmt_val) {
            self.push_finding(
                "csp_static_nonce",
                line,
                format!(
                    "csp-policy lint: `{}` embeds a static hardcoded CSP nonce literal; generate a fresh cryptographically random per-request nonce",
                    self.fn_name
                ),
            );
        }
        if fmt_val.contains('{') && !self.validated {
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
}

fn expr_is_csp_str_lit(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => is_csp_text(&s.value()),
        Expr::Paren(p) => expr_is_csp_str_lit(&p.expr),
        Expr::Reference(r) => expr_is_csp_str_lit(&r.expr),
        Expr::MethodCall(mc)
            if mc.method == "to_owned" || mc.method == "to_string" || mc.method == "into" =>
        {
            expr_is_csp_str_lit(&mc.receiver)
        }
        Expr::Call(call) if call.args.len() == 1 => expr_is_csp_str_lit(&call.args[0]),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for CspBlockVisitor<'_> {
    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        if node
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "format")
            && let Ok(args) = node
                .mac
                .parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
            && let Some(Expr::Lit(ExprLit {
                lit: Lit::Str(fmt_lit),
                ..
            })) = args.first()
        {
            self.audit_format_literal(fmt_lit);
        }
        visit::visit_expr_macro(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        if matches!(node.op, BinOp::Add(_)) && !self.validated {
            let lhs_csp = expr_is_csp_str_lit(&node.left);
            let rhs_dynamic = !matches!(node.right.as_ref(), Expr::Lit(_));
            if lhs_csp && rhs_dynamic {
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
                if let Some(unsafe_tok) = has_unsafe_csp_directive(&val) {
                    self.push_finding(
                        "csp_unsafe_directive",
                        line,
                        format!(
                            "csp-policy lint: `{}` defines a Content-Security-Policy literal containing `{unsafe_tok}`; use cryptographic per-request nonces or strict hashes instead",
                            self.fn_name
                        ),
                    );
                }
                if has_static_hardcoded_nonce(&val) {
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
    let validated = block_has_csp_validation(block) || sig_uses_validated_csp_newtypes_only(sig);
    let mut visitor = CspBlockVisitor {
        fn_name,
        validated,
        findings,
    };
    visit::visit_block(&mut visitor, block);
}

/// يدقّق ترويسات `Content-Security-Policy` ضد حقن التوجيهات والرموز المؤقتة (`nonce`) غير
/// المتحقّق منها أو الثابتة والتوجيهات غير الآمنة (`'unsafe-inline'` / `'unsafe-eval'`).
#[must_use]
pub fn audit_csp_policy(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let opts = ItemWalkOptions::default().with_skip_cfg_test(ctx.skip_cfg_test());
    let mut findings = Vec::new();
    walk_expanded_items(ctx.parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => {
            let name = ident_to_owned_stripped(&f.sig.ident);
            audit_csp_in_block(&name, &f.sig, &f.block, &mut findings);
        }
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(ctx.skip_cfg_test() && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    let name = ident_to_owned_stripped(&m.sig.ident);
                    audit_csp_in_block(&name, &m.sig, &m.block, &mut findings);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(default_block) = &m.default
                    && !(ctx.skip_cfg_test() && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    let name = ident_to_owned_stripped(&m.sig.ident);
                    audit_csp_in_block(&name, &m.sig, default_block, &mut findings);
                }
            }
        }
        _ => {}
    });
    findings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.item_name.cmp(&b.item_name))
    });
    findings.dedup_by(|a, b| a.line == b.line && a.kind == b.kind && a.item_name == b.item_name);
    findings
}
