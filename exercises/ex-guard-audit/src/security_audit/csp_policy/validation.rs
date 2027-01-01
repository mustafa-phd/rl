//! تتبّع المتغيرات المتحقّق منها لسياسة أمان المحتوى (`CSP`) على مستوى كل معرّف بدلًا من علم عام للدالة.

use std::collections::HashSet;

use ex_ast_core::shared::{ident_to_owned_stripped, unwrap_expr_parens_groups};
use syn::visit::{self, Visit};
use syn::{Block, Expr, ExprCall, ExprLit, ExprMethodCall, Lit, Local, Pat};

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

pub(super) fn pat_ident_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(ident_to_owned_stripped(&pi.ident)),
        Pat::Type(pt) => pat_ident_name(&pt.pat),
        Pat::Reference(pr) => pat_ident_name(&pr.pat),
        Pat::Paren(pp) => pat_ident_name(&pp.pat),
        _ => None,
    }
}

pub(super) fn expr_root_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep.path.get_ident().map(ident_to_owned_stripped),
        Expr::Reference(r) => expr_root_ident(&r.expr),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr_root_ident(&u.expr),
        Expr::Try(t) => expr_root_ident(&t.expr),
        Expr::Cast(c) => expr_root_ident(&c.expr),
        Expr::MethodCall(mc) => expr_root_ident(&mc.receiver),
        Expr::Field(ef) => expr_root_ident(&ef.base),
        _ => None,
    }
}

fn name_matches_validation_hint(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VALIDATION_HELPER_HINTS.iter().any(|h| lower.contains(h))
}

fn expr_contains_csp_guard_token(expr: &Expr) -> bool {
    struct GuardTokenFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for GuardTokenFinder {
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
                    if (v.contains(';') || v.contains('\r') || v.contains('\n') || v.contains('\''))
                        && v.len() <= 16
                    {
                        self.found = true;
                    }
                }
                _ => {}
            }
        }

        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if self.found {
                return;
            }
            if name_matches_validation_hint(&ident_to_owned_stripped(&node.method)) {
                self.found = true;
                return;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if self.found {
                return;
            }
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&node.func)
                && let Some(seg) = ep.path.segments.last()
                && name_matches_validation_hint(&ident_to_owned_stripped(&seg.ident))
            {
                self.found = true;
                return;
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = GuardTokenFinder { found: false };
    visit::visit_expr(&mut finder, expr);
    finder.found
}

pub(super) fn expr_is_validated(expr: &Expr, validated_vars: &HashSet<String>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(_) => true,
        Expr::Reference(r) => expr_is_validated(&r.expr, validated_vars),
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => {
            expr_is_validated(&u.expr, validated_vars)
        }
        Expr::Try(t) => expr_is_validated(&t.expr, validated_vars),
        Expr::Cast(c) => expr_is_validated(&c.expr, validated_vars),
        Expr::Path(_) | Expr::Field(_) => {
            expr_root_ident(expr).is_some_and(|id| validated_vars.contains(&id))
        }
        Expr::MethodCall(mc) => {
            name_matches_validation_hint(&ident_to_owned_stripped(&mc.method))
                || expr_is_validated(&mc.receiver, validated_vars)
        }
        Expr::Call(ec) => {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
                && let Some(seg) = ep.path.segments.last()
                && name_matches_validation_hint(&ident_to_owned_stripped(&seg.ident))
            {
                return true;
            }
            ec.args.len() == 1 && expr_is_validated(&ec.args[0], validated_vars)
        }
        _ => false,
    }
}

pub(super) fn collect_validated_vars(sig: &syn::Signature, block: &Block) -> HashSet<String> {
    let mut validated = HashSet::new();
    for arg in &sig.inputs {
        let syn::FnArg::Typed(pt) = arg else {
            continue;
        };
        let ty_str = quote::ToTokens::to_token_stream(&pt.ty).to_string();
        if !ty_str.contains("str")
            && !ty_str.contains("String")
            && let Some(name) = pat_ident_name(&pt.pat)
        {
            validated.insert(name);
        }
    }

    struct ValidationVarCollector {
        validated: HashSet<String>,
    }

    impl<'ast> Visit<'ast> for ValidationVarCollector {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            let method = ident_to_owned_stripped(&node.method);
            let is_hint = name_matches_validation_hint(&method);
            let is_guard_predicate = matches!(
                method.as_str(),
                "contains" | "find" | "rfind" | "matches" | "any" | "all"
            ) && node.args.iter().any(expr_contains_csp_guard_token);

            if is_hint || is_guard_predicate {
                if let Some(root) = expr_root_ident(&node.receiver) {
                    self.validated.insert(root);
                }
                if is_hint {
                    for arg in &node.args {
                        if let Some(id) = expr_root_ident(arg) {
                            self.validated.insert(id);
                        }
                    }
                }
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast ExprCall) {
            if let Expr::Path(ep) = unwrap_expr_parens_groups(&node.func)
                && let Some(seg) = ep.path.segments.last()
                && name_matches_validation_hint(&ident_to_owned_stripped(&seg.ident))
            {
                for arg in &node.args {
                    if let Some(id) = expr_root_ident(arg) {
                        self.validated.insert(id);
                    }
                }
            }
            visit::visit_expr_call(self, node);
        }

        fn visit_local(&mut self, node: &'ast Local) {
            visit::visit_local(self, node);
            if let Some(init) = &node.init
                && let Some(name) = pat_ident_name(&node.pat)
                && expr_is_validated(&init.expr, &self.validated)
            {
                self.validated.insert(name);
            }
        }
    }

    let mut collector = ValidationVarCollector { validated };
    visit::visit_block(&mut collector, block);
    collector.validated
}

pub(super) fn has_any_format_placeholder(fmt: &str) -> bool {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn extract_named_format_placeholders(fmt: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            if end < bytes.len() {
                let inner = &fmt[start..end];
                let ident_part = inner.split(':').next().unwrap_or("").trim();
                if !ident_part.is_empty()
                    && ident_part
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && ident_part
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    out.push(ident_part.to_owned());
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}
