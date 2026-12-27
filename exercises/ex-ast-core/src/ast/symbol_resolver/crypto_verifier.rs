//! فحص استدعاءات التحقق التشفيري القابلة للوصول وغير المظلَّلة مع اشتراط استخدام نتيجتها
//! في فرع (`if`/`while`) أو `match` أو `?` أو `assert*!` أو قيمة إرجاع.

use syn::{Block, Expr, ExprCall, ExprMethodCall, ExprPath, Item, Stmt};

use super::super::aliases::alias_resolves_to;
use super::super::source::ParsedSource;
use super::super::walker::{AstEvent, any_in_file};
use super::{LexicalShadowScope, parsed_shadows_value_or_type};
use crate::shared::{strip_raw_ident, unwrap_expr};

const ASSERT_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
];

fn parsed_defines_method(source: &ParsedSource, method: &str) -> bool {
    any_in_file(source.file(), |ev| match ev {
        AstEvent::ImplItemFn(m) => strip_raw_ident(&m.sig.ident) == method,
        AstEvent::TraitItemFn(m) => strip_raw_ident(&m.sig.ident) == method,
        _ => false,
    })
}

fn path_is_unshadowed_verifier(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    shadows: &LexicalShadowScope,
    verifiers: &[&str],
) -> bool {
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect();
    if segs.is_empty() {
        return false;
    }
    let Some(first) = segs.first() else {
        return false;
    };
    let Some(last) = segs.last() else {
        return false;
    };

    if segs.len() == 1 && ep.qself.is_none() {
        if shadows.contains(first) {
            return false;
        }
        if let Some(src) = source {
            if parsed_shadows_value_or_type(src, first) {
                return false;
            }
            if let Some(targets) = src.use_aliases().get(first) {
                return !targets.is_empty()
                    && targets.iter().all(|t| {
                        verifiers
                            .iter()
                            .any(|&v| alias_resolves_to(t, v, src.use_aliases()))
                            && !parsed_shadows_value_or_type(src, t)
                    });
            }
        }
        return verifiers.iter().any(|&v| v == first);
    }

    let matches_any = segs.iter().any(|s| verifiers.contains(&s.as_str()));
    if !matches_any {
        return false;
    }
    if ep.qself.is_none() {
        if matches!(first.as_str(), "self" | "super" | "crate") {
            if source.is_some_and(|src| parsed_shadows_value_or_type(src, last)) {
                return false;
            }
        } else {
            if shadows.contains(first) {
                return false;
            }
            if source.is_some_and(|src| parsed_shadows_value_or_type(src, first)) {
                return false;
            }
        }
    }
    true
}

fn method_is_unshadowed_verifier(
    mc: &ExprMethodCall,
    source: Option<&ParsedSource>,
    verifiers: &[&str],
) -> bool {
    let method = strip_raw_ident(&mc.method);
    if !verifiers.iter().any(|&v| v == method) {
        return false;
    }
    if source.is_some_and(|src| parsed_defines_method(src, &method)) {
        return false;
    }
    true
}

fn eval_const_bool(expr: &Expr) -> Option<bool> {
    #[cfg(feature = "taint")]
    {
        super::super::taint::expr_const_bool_in(
            expr,
            &super::super::taint::ConstBoolScope::default(),
        )
    }
    #[cfg(not(feature = "taint"))]
    {
        match unwrap_expr(expr) {
            Expr::Lit(el) => match &el.lit {
                syn::Lit::Bool(lb) => Some(lb.value),
                _ => None,
            },
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
                eval_const_bool(&eu.expr).map(|b| !b)
            }
            _ => None,
        }
    }
}

struct VerifierUseScan<'a> {
    source: Option<&'a ParsedSource>,
    verifiers: &'a [&'a str],
    shadows: LexicalShadowScope,
    verifier_vars: Vec<String>,
    used: bool,
}

impl<'a> VerifierUseScan<'a> {
    fn is_verifier_var(&self, name: &str) -> bool {
        self.verifier_vars.iter().any(|v| v == name)
    }

    fn call_is_verifier(&self, ec: &ExprCall) -> bool {
        matches!(
            unwrap_expr(&ec.func),
            Expr::Path(ep) if path_is_unshadowed_verifier(ep, self.source, &self.shadows, self.verifiers)
        )
    }

    fn expr_produces_verifier(&self, expr: &Expr) -> bool {
        match expr {
            Expr::Closure(_) => false,
            Expr::Call(ec) => {
                self.call_is_verifier(ec)
                    || self.expr_produces_verifier(&ec.func)
                    || ec.args.iter().any(|a| self.expr_produces_verifier(a))
            }
            Expr::MethodCall(mc) => {
                method_is_unshadowed_verifier(mc, self.source, self.verifiers)
                    || self.expr_produces_verifier(&mc.receiver)
                    || mc.args.iter().any(|a| self.expr_produces_verifier(a))
            }
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .is_some_and(|id| self.is_verifier_var(&strip_raw_ident(id))),
            Expr::Paren(e) => self.expr_produces_verifier(&e.expr),
            Expr::Group(e) => self.expr_produces_verifier(&e.expr),
            Expr::Reference(e) => self.expr_produces_verifier(&e.expr),
            Expr::Unary(e) => self.expr_produces_verifier(&e.expr),
            Expr::Try(e) => self.expr_produces_verifier(&e.expr),
            Expr::Await(e) => self.expr_produces_verifier(&e.base),
            Expr::Cast(e) => self.expr_produces_verifier(&e.expr),
            Expr::Field(e) => self.expr_produces_verifier(&e.base),
            Expr::Binary(b) => {
                self.expr_produces_verifier(&b.left) || self.expr_produces_verifier(&b.right)
            }
            Expr::Let(el) => self.expr_produces_verifier(&el.expr),
            Expr::Tuple(t) => t.elems.iter().any(|e| self.expr_produces_verifier(e)),
            Expr::Array(a) => a.elems.iter().any(|e| self.expr_produces_verifier(e)),
            Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
                Stmt::Expr(e, None) => self.expr_produces_verifier(e),
                _ => false,
            }),
            _ => false,
        }
    }

    fn scan_macro(&mut self, mac: &syn::Macro, in_used: bool) {
        let is_assert = mac
            .path
            .segments
            .last()
            .is_some_and(|s| ASSERT_MACROS.contains(&strip_raw_ident(&s.ident).as_str()));
        let child_used = in_used || is_assert;
        if !child_used {
            return;
        }
        let Ok(args) = mac
            .parse_body_with(syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated)
        else {
            return;
        };
        for arg in &args {
            self.scan_expr(arg, true);
        }
    }

    fn scan_block(&mut self, block: &Block, tail_is_used: bool) {
        let shadow_mark = self.shadows.names.len();
        let var_mark = self.verifier_vars.len();
        for stmt in &block.stmts {
            if let Stmt::Item(item) = stmt
                && !matches!(item, Item::Const(_))
            {
                self.shadows.push_item_shadows(item);
            }
        }
        let last_idx = block.stmts.len().saturating_sub(1);
        for (idx, stmt) in block.stmts.iter().enumerate() {
            if self.used {
                break;
            }
            match stmt {
                Stmt::Local(loc) => {
                    let mut init_produces = false;
                    if let Some(init) = &loc.init {
                        self.scan_expr(&init.expr, false);
                        init_produces = self.expr_produces_verifier(&init.expr);
                        if let Some((_, div)) = &init.diverge {
                            self.scan_expr(div, false);
                        }
                    }
                    let mut bound = Vec::new();
                    super::super::collect_pat_idents(&loc.pat, &mut bound);
                    for name in bound {
                        let clean = crate::shared::strip_raw_ident_str(&name).to_owned();
                        if init_produces {
                            self.verifier_vars.push(clean.clone());
                        }
                        self.shadows.push_name(clean);
                    }
                }
                Stmt::Expr(expr, semi) => {
                    let is_tail = idx == last_idx && semi.is_none();
                    self.scan_expr(expr, is_tail && tail_is_used);
                }
                Stmt::Macro(sm) => self.scan_macro(&sm.mac, false),
                Stmt::Item(_) => {}
            }
        }
        self.verifier_vars.truncate(var_mark);
        self.shadows.names.truncate(shadow_mark);
    }

    fn scan_expr(&mut self, expr: &Expr, in_used: bool) {
        if self.used {
            return;
        }
        match expr {
            Expr::Closure(_) => {}
            Expr::Return(er) => {
                if let Some(e) = &er.expr {
                    self.scan_expr(e, true);
                }
            }
            Expr::Try(et) => self.scan_expr(&et.expr, true),
            Expr::If(ei) => {
                self.scan_expr(&ei.cond, true);
                let cond_val = eval_const_bool(&ei.cond);
                if cond_val != Some(false) {
                    self.scan_block(&ei.then_branch, in_used);
                }
                if cond_val != Some(true)
                    && let Some((_, eb)) = &ei.else_branch
                {
                    self.scan_expr(eb, in_used);
                }
            }
            Expr::While(ew) => {
                self.scan_expr(&ew.cond, true);
                if eval_const_bool(&ew.cond) != Some(false) {
                    self.scan_block(&ew.body, false);
                }
            }
            Expr::Match(em) => {
                self.scan_expr(&em.expr, true);
                for arm in &em.arms {
                    if let Some((_, g)) = &arm.guard {
                        self.scan_expr(g, true);
                    }
                    self.scan_expr(&arm.body, in_used);
                }
            }
            Expr::Loop(el) => self.scan_block(&el.body, false),
            Expr::ForLoop(ef) => {
                self.scan_expr(&ef.expr, false);
                self.scan_block(&ef.body, false);
            }
            Expr::Block(eb) => self.scan_block(&eb.block, in_used),
            Expr::Unsafe(eu) => self.scan_block(&eu.block, in_used),
            Expr::Async(ea) => self.scan_block(&ea.block, in_used),
            Expr::Call(ec) => {
                if in_used && self.call_is_verifier(ec) {
                    self.used = true;
                    return;
                }
                self.scan_expr(&ec.func, in_used);
                for arg in &ec.args {
                    self.scan_expr(arg, in_used);
                }
            }
            Expr::MethodCall(mc) => {
                if in_used && method_is_unshadowed_verifier(mc, self.source, self.verifiers) {
                    self.used = true;
                    return;
                }
                self.scan_expr(&mc.receiver, in_used);
                for arg in &mc.args {
                    self.scan_expr(arg, in_used);
                }
            }
            Expr::Path(ep) if in_used && ep.qself.is_none() => {
                if ep
                    .path
                    .get_ident()
                    .is_some_and(|id| self.is_verifier_var(&strip_raw_ident(id)))
                {
                    self.used = true;
                }
            }
            Expr::Macro(em) => self.scan_macro(&em.mac, in_used),
            Expr::Paren(e) => self.scan_expr(&e.expr, in_used),
            Expr::Group(e) => self.scan_expr(&e.expr, in_used),
            Expr::Reference(e) => self.scan_expr(&e.expr, in_used),
            Expr::Unary(e) => self.scan_expr(&e.expr, in_used),
            Expr::Cast(e) => self.scan_expr(&e.expr, in_used),
            Expr::Await(e) => self.scan_expr(&e.base, in_used),
            Expr::Field(e) => self.scan_expr(&e.base, in_used),
            Expr::Let(e) => self.scan_expr(&e.expr, in_used),
            Expr::Binary(b) => {
                self.scan_expr(&b.left, in_used);
                self.scan_expr(&b.right, in_used);
            }
            Expr::Assign(a) => {
                self.scan_expr(&a.left, false);
                self.scan_expr(&a.right, false);
            }
            Expr::Tuple(t) => {
                for e in &t.elems {
                    self.scan_expr(e, in_used);
                }
            }
            Expr::Array(a) => {
                for e in &a.elems {
                    self.scan_expr(e, in_used);
                }
            }
            Expr::Break(eb) => {
                if let Some(e) = &eb.expr {
                    self.scan_expr(e, in_used);
                }
            }
            _ => {}
        }
    }
}

/// يتحقق من وجود استدعاء تحقق تشفيري قابل للوصول وغير مظلَّل (`verifiers`) داخل `block`
/// بحيث تُستعمَل نتيجته فعليًا في فرع (`if`/`while`) أو `match` أو `?` أو `assert*!` أو قيمة إرجاع
/// (مع رفض النتائج المهملة مثل `let _ = Sha256::new();` والرموز المظلَّلة محليًا).
#[must_use]
pub fn block_has_used_crypto_verifier(
    block: &Block,
    source: Option<&ParsedSource>,
    verifiers: &[&str],
) -> bool {
    let mut scan = VerifierUseScan {
        source,
        verifiers,
        shadows: LexicalShadowScope::new(),
        verifier_vars: Vec::new(),
        used: false,
    };
    scan.scan_block(block, true);
    scan.used
}
