//! فحص استدعاءات التحقق التشفيري القابلة للوصول وغير المظلَّلة مع اشتراط استخدام نتيجتها
//! في فرع (`if`/`while`) أو `match` أو `?` أو `assert*!` أو قيمة إرجاع.

use std::collections::HashMap;

use syn::{Block, Expr, ExprCall, ExprMethodCall, ExprPath, Item, Stmt};

use super::super::aliases::alias_resolves_to;
use super::super::source::ParsedSource;
use super::super::walker::{AstEvent, any_in_file};
use super::{parsed_shadows_value_or_type, visit_item_shadow_idents};
use crate::shared::{ident_eq_raw, ident_to_owned_stripped, unwrap_expr, with_stripped_ident};

#[derive(Default)]
struct VerifierScope {
    frames: Vec<HashMap<String, bool>>,
}

impl VerifierScope {
    fn enter(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn leave(&mut self) {
        self.frames.pop();
    }

    fn insert(&mut self, name: String, is_verifier: bool) {
        let clean = crate::shared::strip_raw_ident_str(&name);
        if clean.is_empty() || clean == "_" {
            return;
        }
        let owned = if clean.len() == name.len() {
            name
        } else {
            clean.to_owned()
        };
        if let Some(frame) = self.frames.last_mut() {
            let entry = frame.entry(owned).or_insert(false);
            *entry |= is_verifier;
        }
    }

    fn is_shadowed(&self, name: &str) -> bool {
        let clean = crate::shared::strip_raw_ident_str(name);
        self.frames.iter().rev().any(|f| f.contains_key(clean))
    }

    fn is_verifier_var(&self, name: &str) -> bool {
        let clean = crate::shared::strip_raw_ident_str(name);
        self.frames
            .iter()
            .rev()
            .any(|f| f.get(clean).copied().unwrap_or(false))
    }
}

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
        AstEvent::ImplItemFn(m) => ident_eq_raw(&m.sig.ident, method),
        AstEvent::TraitItemFn(m) => ident_eq_raw(&m.sig.ident, method),
        _ => false,
    })
}

fn path_is_unshadowed_verifier(
    ep: &ExprPath,
    source: Option<&ParsedSource>,
    scope: &VerifierScope,
    verifiers: &[&str],
) -> bool {
    let segs = &ep.path.segments;
    if segs.is_empty() {
        return false;
    }
    let Some(first_seg) = segs.first() else {
        return false;
    };
    let Some(last_seg) = segs.last() else {
        return false;
    };

    if segs.len() == 1 && ep.qself.is_none() {
        return with_stripped_ident(&first_seg.ident, |first| {
            if scope.is_shadowed(first) {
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
            verifiers.contains(&first)
        });
    }

    let matches_any = segs
        .iter()
        .any(|s| with_stripped_ident(&s.ident, |name| verifiers.contains(&name)));
    if !matches_any {
        return false;
    }
    if ep.qself.is_none() {
        return with_stripped_ident(&first_seg.ident, |first| {
            if matches!(first, "self" | "super" | "crate") {
                if with_stripped_ident(&last_seg.ident, |last| {
                    source.is_some_and(|src| parsed_shadows_value_or_type(src, last))
                }) {
                    return false;
                }
            } else {
                if scope.is_shadowed(first) {
                    return false;
                }
                if source.is_some_and(|src| parsed_shadows_value_or_type(src, first)) {
                    return false;
                }
            }
            true
        });
    }
    true
}

fn method_is_unshadowed_verifier(
    mc: &ExprMethodCall,
    source: Option<&ParsedSource>,
    verifiers: &[&str],
) -> bool {
    with_stripped_ident(&mc.method, |method| {
        if !verifiers.contains(&method) {
            return false;
        }
        if source.is_some_and(|src| parsed_defines_method(src, method)) {
            return false;
        }
        true
    })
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
    scope: VerifierScope,
    macro_depth: usize,
    used: bool,
}

impl<'a> VerifierUseScan<'a> {
    fn is_verifier_var(&self, name: &str) -> bool {
        self.scope.is_verifier_var(name)
    }

    fn call_is_verifier(&self, ec: &ExprCall) -> bool {
        matches!(
            unwrap_expr(&ec.func),
            Expr::Path(ep) if path_is_unshadowed_verifier(ep, self.source, &self.scope, self.verifiers)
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
                .is_some_and(|id| with_stripped_ident(id, |name| self.is_verifier_var(name))),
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
}

impl<'a> crate::ast::MacroExpandingWalker<'a> for VerifierUseScan<'a> {
    type Ctx = bool;

    fn should_stop(&self) -> bool {
        self.used
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn on_scope_enter(&mut self) {
        self.scope.enter();
    }

    fn on_scope_exit(&mut self) {
        self.scope.leave();
    }

    fn visit_block(&mut self, block: &Block, tail_is_used: bool) {
        self.with_lexical_scope(|this| {
            for stmt in &block.stmts {
                if let Stmt::Item(item) = stmt
                    && !matches!(item, Item::Const(_))
                {
                    visit_item_shadow_idents(item, &mut |id| {
                        this.scope.insert(ident_to_owned_stripped(id), false);
                    });
                }
            }
            this.walk_block_default(block, tail_is_used);
        });
    }

    fn visit_stmt(&mut self, stmt: &Stmt, tail_is_used: bool, is_tail: bool) {
        match stmt {
            Stmt::Local(loc) => {
                let mut init_produces = false;
                if let Some(init) = &loc.init {
                    self.visit_expr(&init.expr, false);
                    init_produces = self.expr_produces_verifier(&init.expr);
                    if let Some((_, div)) = &init.diverge {
                        self.visit_expr(div, false);
                    }
                }
                let mut bound = Vec::new();
                super::super::collect_pat_idents(&loc.pat, &mut bound);
                for name in bound {
                    self.scope.insert(name, init_produces);
                }
            }
            Stmt::Expr(expr, _) => {
                self.visit_expr(expr, is_tail && tail_is_used);
            }
            Stmt::Macro(sm) => self.visit_macro(&sm.mac, false),
            Stmt::Item(_) => {}
        }
    }

    fn visit_macro(&mut self, mac: &syn::Macro, in_used: bool) {
        let is_assert = mac
            .path
            .segments
            .last()
            .is_some_and(|s| crate::shared::ident_in_raw(&s.ident, ASSERT_MACROS));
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
            self.walk_expr(arg, true);
        }
    }

    fn visit_expr(&mut self, expr: &Expr, in_used: bool) {
        if self.used {
            return;
        }
        match expr {
            Expr::Closure(_) => {}
            Expr::Return(er) => {
                if let Some(e) = &er.expr {
                    self.visit_expr(e, true);
                }
            }
            Expr::Try(et) => self.visit_expr(&et.expr, true),
            Expr::If(ei) => {
                self.visit_expr(&ei.cond, true);
                let cond_val = eval_const_bool(&ei.cond);
                if cond_val != Some(false) {
                    self.visit_block(&ei.then_branch, in_used);
                }
                if cond_val != Some(true)
                    && let Some((_, eb)) = &ei.else_branch
                {
                    self.visit_expr(eb, in_used);
                }
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond, true);
                if eval_const_bool(&ew.cond) != Some(false) {
                    self.visit_block(&ew.body, false);
                }
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr, true);
                for arm in &em.arms {
                    if let Some((_, g)) = &arm.guard {
                        self.visit_expr(g, true);
                    }
                    self.visit_expr(&arm.body, in_used);
                }
            }
            Expr::Loop(el) => self.visit_block(&el.body, false),
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr, false);
                self.visit_block(&ef.body, false);
            }
            Expr::Call(ec) => {
                if in_used && self.call_is_verifier(ec) {
                    self.used = true;
                    return;
                }
                self.walk_expr_default(expr, in_used);
            }
            Expr::MethodCall(mc) => {
                if in_used && method_is_unshadowed_verifier(mc, self.source, self.verifiers) {
                    self.used = true;
                    return;
                }
                self.walk_expr_default(expr, in_used);
            }
            Expr::Path(ep) if in_used && ep.qself.is_none() => {
                if ep
                    .path
                    .get_ident()
                    .is_some_and(|id| with_stripped_ident(id, |name| self.is_verifier_var(name)))
                {
                    self.used = true;
                }
            }
            Expr::Macro(em) => self.visit_macro(&em.mac, in_used),
            Expr::Assign(a) => {
                self.visit_expr(&a.left, false);
                self.visit_expr(&a.right, false);
            }
            _ => self.walk_expr_default(expr, in_used),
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
    use crate::ast::MacroExpandingWalker;
    let mut scan = VerifierUseScan {
        source,
        verifiers,
        scope: VerifierScope::default(),
        macro_depth: 0,
        used: false,
    };
    scan.walk_block(block, true);
    scan.used
}
