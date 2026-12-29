//! مدقّق الزمن الثابت لدوّال التحقق من MAC/HMAC/التوقيع (`mac_verifier_ct`).

use std::collections::HashSet;

use ex_ast_core::ast::symbol_resolver::parsed_shadows_value_or_type;
use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, collect_pat_idents,
    has_reachable_short_circuit_on_tainted_bindings_with_source, walk_expanded_items,
};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, ident_in_raw, strip_raw_ident, unwrap_expr_parens_groups,
};
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Block, Expr, FnArg, ImplItem, Item, Signature, Stmt, TraitItem};

use super::scan_helpers::{block_has_early_exit, block_is_pure_stub, expr_has_early_exit};
use crate::security_audit::SecurityAuditFinding;

const MAC_VERIFIER_PREFIXES: &[&str] = &[
    "verify_hmac",
    "verify_signature",
    "verify_mac",
    "verify_tag",
];

const SAFE_CT_CALLS: &[&str] = &[
    "ct_eq",
    "constant_time_eq",
    "constant_time_eq_choice",
    "verify_slice",
    "verify_mac",
    "verify_bytes",
    "verify_tag",
];

const BENIGN_CT_ADAPTERS: &[&str] = &[
    "into",
    "unwrap_u8",
    "is_ok",
    "is_err",
    "ok",
    "err",
    "map_err",
    "as_ref",
    "as_deref",
];

const LAZY_COMBINATORS: &[&str] = &[
    "and_then",
    "or_else",
    "map",
    "map_or",
    "map_or_else",
    "unwrap_or_else",
    "ok_or_else",
    "filter",
    "then",
];

fn expr_is_ct_cmp_result(expr: &Expr, ct_calls: &[&str], ct_locals: &HashSet<String>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Unary(eu) => expr_is_ct_cmp_result(&eu.expr, ct_calls, ct_locals),
        Expr::Reference(er) => expr_is_ct_cmp_result(&er.expr, ct_calls, ct_locals),
        Expr::Cast(ec) => expr_is_ct_cmp_result(&ec.expr, ct_calls, ct_locals),
        Expr::Try(et) => expr_is_ct_cmp_result(&et.expr, ct_calls, ct_locals),
        Expr::Path(ep) if ep.qself.is_none() => ep
            .path
            .get_ident()
            .is_some_and(|id| ct_locals.contains(&strip_raw_ident(id))),
        Expr::Call(ec) => {
            let direct = matches!(
                unwrap_expr_parens_groups(&ec.func),
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                    ident_in_raw(&s.ident, ct_calls)
                })
            );
            direct
                || ec
                    .args
                    .iter()
                    .any(|a| expr_is_ct_cmp_result(a, ct_calls, ct_locals))
        }
        Expr::MethodCall(mc) => {
            ident_in_raw(&mc.method, ct_calls)
                || ((ident_in_raw(&mc.method, BENIGN_CT_ADAPTERS)
                    || ident_in_raw(&mc.method, LAZY_COMBINATORS))
                    && expr_is_ct_cmp_result(&mc.receiver, ct_calls, ct_locals))
        }
        Expr::Binary(eb)
            if matches!(
                eb.op,
                BinOp::BitAnd(_)
                    | BinOp::BitOr(_)
                    | BinOp::And(_)
                    | BinOp::Or(_)
                    | BinOp::Eq(_)
                    | BinOp::Ne(_)
            ) =>
        {
            expr_is_ct_cmp_result(&eb.left, ct_calls, ct_locals)
                || expr_is_ct_cmp_result(&eb.right, ct_calls, ct_locals)
        }
        Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_is_ct_cmp_result(e, ct_calls, ct_locals),
            _ => false,
        }),
        _ => false,
    }
}

struct CtCallFinder<'a> {
    ct_calls: &'a [&'a str],
    found: bool,
}

impl<'ast> Visit<'ast> for CtCallFinder<'_> {
    fn visit_item(&mut self, _i: &'ast Item) {}

    fn visit_expr_call(&mut self, ec: &'ast syn::ExprCall) {
        if self.found {
            return;
        }
        if let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
            && ep
                .path
                .segments
                .last()
                .is_some_and(|s| ident_in_raw(&s.ident, self.ct_calls))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_call(self, ec);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
        if self.found {
            return;
        }
        if ident_in_raw(&mc.method, self.ct_calls) {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, mc);
    }
}

impl<'a> CtCallFinder<'a> {
    fn new(ct_calls: &'a [&'a str]) -> Self {
        Self {
            ct_calls,
            found: false,
        }
    }
}

fn expr_contains_ct_call(expr: &Expr, ct_calls: &[&str]) -> bool {
    let mut f = CtCallFinder::new(ct_calls);
    f.visit_expr(expr);
    f.found
}

fn block_contains_ct_call(block: &Block, ct_calls: &[&str]) -> bool {
    let mut f = CtCallFinder::new(ct_calls);
    f.visit_block(block);
    f.found
}

fn stmt_contains_ct_call(stmt: &Stmt, ct_calls: &[&str]) -> bool {
    let mut f = CtCallFinder::new(ct_calls);
    f.visit_stmt(stmt);
    f.found
}

fn expr_is_ct_early_exit(expr: &Expr, ct_calls: &[&str], ct_locals: &HashSet<String>) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::If(ei) => {
            (expr_is_ct_cmp_result(&ei.cond, ct_calls, ct_locals)
                && (block_has_early_exit(&ei.then_branch, false)
                    || ei
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, e)| expr_has_early_exit(e, false))))
                || block_is_ct_early_exit(&ei.then_branch, ct_calls, ct_locals)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, e)| expr_is_ct_early_exit(e, ct_calls, ct_locals))
        }
        Expr::Match(em) => {
            (expr_is_ct_cmp_result(&em.expr, ct_calls, ct_locals)
                && em
                    .arms
                    .iter()
                    .any(|arm| expr_has_early_exit(&arm.body, false)))
                || em
                    .arms
                    .iter()
                    .any(|arm| expr_is_ct_early_exit(&arm.body, ct_calls, ct_locals))
        }
        Expr::Try(et) => {
            expr_is_ct_cmp_result(&et.expr, ct_calls, ct_locals)
                || expr_is_ct_early_exit(&et.expr, ct_calls, ct_locals)
        }
        Expr::Call(ec) => ec
            .args
            .iter()
            .any(|a| expr_is_ct_early_exit(a, ct_calls, ct_locals)),
        Expr::MethodCall(mc) => {
            expr_is_ct_early_exit(&mc.receiver, ct_calls, ct_locals)
                || mc
                    .args
                    .iter()
                    .any(|a| expr_is_ct_early_exit(a, ct_calls, ct_locals))
        }
        Expr::Assign(syn::ExprAssign { right: e, .. })
        | Expr::Unary(syn::ExprUnary { expr: e, .. })
        | Expr::Reference(syn::ExprReference { expr: e, .. })
        | Expr::Cast(syn::ExprCast { expr: e, .. }) => {
            expr_is_ct_early_exit(e, ct_calls, ct_locals)
        }
        Expr::Block(syn::ExprBlock { block, .. }) | Expr::Unsafe(syn::ExprUnsafe { block, .. }) => {
            block_is_ct_early_exit(block, ct_calls, ct_locals)
        }
        _ => false,
    }
}

fn block_is_ct_early_exit(block: &Block, ct_calls: &[&str], ct_locals: &HashSet<String>) -> bool {
    block
        .stmts
        .iter()
        .any(|s| stmt_is_ct_early_exit(s, ct_calls, ct_locals))
}

fn stmt_is_ct_early_exit(stmt: &Stmt, ct_calls: &[&str], ct_locals: &HashSet<String>) -> bool {
    match stmt {
        Stmt::Expr(expr, _) => expr_is_ct_early_exit(expr, ct_calls, ct_locals),
        Stmt::Local(loc) => loc.init.as_ref().is_some_and(|init| {
            expr_is_ct_early_exit(&init.expr, ct_calls, ct_locals)
                || init.diverge.as_ref().is_some_and(|(_, div)| {
                    (expr_is_ct_cmp_result(&init.expr, ct_calls, ct_locals)
                        && expr_has_early_exit(div, false))
                        || expr_is_ct_early_exit(div, ct_calls, ct_locals)
                })
        }),
        _ => false,
    }
}

enum CtLocalUndo {
    Inserted(String),
    Removed(String),
}

struct CtShortCircuitVisitor<'a> {
    ct_calls: &'a [&'a str],
    ct_locals: HashSet<String>,
    undo_log: Vec<CtLocalUndo>,
    found: bool,
}

impl CtShortCircuitVisitor<'_> {
    fn insert_local(&mut self, name: String) {
        if !self.ct_locals.contains(&name) {
            self.ct_locals.insert(name.clone());
            self.undo_log.push(CtLocalUndo::Inserted(name));
        }
    }

    fn remove_local(&mut self, name: &str) {
        if let Some(removed) = self.ct_locals.take(name) {
            self.undo_log.push(CtLocalUndo::Removed(removed));
        }
    }

    fn rewind_locals(&mut self, mark: usize) {
        for entry in self.undo_log.drain(mark..).rev() {
            match entry {
                CtLocalUndo::Inserted(name) => _ = self.ct_locals.remove(&name),
                CtLocalUndo::Removed(name) => _ = self.ct_locals.insert(name),
            }
        }
    }
}

impl<'ast> Visit<'ast> for CtShortCircuitVisitor<'_> {
    fn visit_item(&mut self, _i: &'ast Item) {}

    fn visit_block(&mut self, block: &'ast Block) {
        if self.found {
            return;
        }
        let mark = self.undo_log.len();
        for (idx, stmt) in block.stmts.iter().enumerate() {
            if self.found {
                break;
            }
            if stmt_is_ct_early_exit(stmt, self.ct_calls, &self.ct_locals)
                && block.stmts[idx + 1..]
                    .iter()
                    .any(|s| stmt_contains_ct_call(s, self.ct_calls))
            {
                self.found = true;
                break;
            }
            match stmt {
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init {
                        self.visit_expr(&init.expr);
                        if let Some((_, div)) = &init.diverge {
                            self.visit_expr(div);
                        }
                        if self.found {
                            break;
                        }
                        let mut idents = Vec::new();
                        collect_pat_idents(&loc.pat, &mut idents);
                        if expr_is_ct_cmp_result(&init.expr, self.ct_calls, &self.ct_locals) {
                            idents.into_iter().for_each(|id| self.insert_local(id));
                        } else {
                            idents.iter().for_each(|id| self.remove_local(id));
                        }
                    }
                }
                Stmt::Expr(expr, _) => self.visit_expr(expr),
                Stmt::Item(_) | Stmt::Macro(_) => {}
            }
        }
        self.rewind_locals(mark);
    }

    fn visit_expr_binary(&mut self, eb: &'ast syn::ExprBinary) {
        if self.found {
            return;
        }
        if matches!(eb.op, BinOp::And(_) | BinOp::Or(_))
            && expr_is_ct_cmp_result(&eb.left, self.ct_calls, &self.ct_locals)
            && expr_is_ct_cmp_result(&eb.right, self.ct_calls, &self.ct_locals)
        {
            self.found = true;
            return;
        }
        visit::visit_expr_binary(self, eb);
    }

    fn visit_expr_assign(&mut self, ea: &'ast syn::ExprAssign) {
        if self.found {
            return;
        }
        visit::visit_expr_assign(self, ea);
        if self.found {
            return;
        }
        if let Expr::Path(ep) = unwrap_expr_parens_groups(&ea.left)
            && ep.qself.is_none()
            && let Some(id) = ep.path.get_ident()
        {
            let name = strip_raw_ident(id);
            if expr_is_ct_cmp_result(&ea.right, self.ct_calls, &self.ct_locals) {
                self.insert_local(name);
            } else {
                self.remove_local(&name);
            }
        }
    }

    fn visit_expr_if(&mut self, ei: &'ast syn::ExprIf) {
        if self.found {
            return;
        }
        if matches!(
            unwrap_expr_parens_groups(&ei.cond),
            Expr::Lit(syn::ExprLit { lit: syn::Lit::Bool(b), .. }) if !b.value
        ) {
            if let Some((_, else_expr)) = &ei.else_branch {
                self.visit_expr(else_expr);
            }
            return;
        }
        if expr_is_ct_cmp_result(&ei.cond, self.ct_calls, &self.ct_locals) {
            let then_has = block_contains_ct_call(&ei.then_branch, self.ct_calls);
            let else_has = ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, e)| expr_contains_ct_call(e, self.ct_calls));
            if (then_has || else_has)
                && (then_has != else_has
                    || block_has_early_exit(&ei.then_branch, false)
                    || ei
                        .else_branch
                        .as_ref()
                        .is_some_and(|(_, e)| expr_has_early_exit(e, false)))
            {
                self.found = true;
                return;
            }
        }
        visit::visit_expr_if(self, ei);
    }

    fn visit_expr_match(&mut self, em: &'ast syn::ExprMatch) {
        if self.found {
            return;
        }
        if expr_is_ct_cmp_result(&em.expr, self.ct_calls, &self.ct_locals) {
            let any_ct = em
                .arms
                .iter()
                .any(|a| expr_contains_ct_call(&a.body, self.ct_calls));
            let any_non_ct = em
                .arms
                .iter()
                .any(|a| !expr_contains_ct_call(&a.body, self.ct_calls));
            if any_ct && any_non_ct {
                self.found = true;
                return;
            }
        }
        visit::visit_expr_match(self, em);
    }

    fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
        if self.found {
            return;
        }
        if ident_in_raw(&mc.method, LAZY_COMBINATORS)
            && expr_is_ct_cmp_result(&mc.receiver, self.ct_calls, &self.ct_locals)
            && mc
                .args
                .iter()
                .any(|arg| expr_contains_ct_call(arg, self.ct_calls))
        {
            self.found = true;
            return;
        }
        visit::visit_expr_method_call(self, mc);
    }

    fn visit_expr_closure(&mut self, ec: &'ast syn::ExprClosure) {
        if self.found {
            return;
        }
        let mark = self.undo_log.len();
        for pat in &ec.inputs {
            let mut idents = Vec::new();
            collect_pat_idents(pat, &mut idents);
            idents.iter().for_each(|id| self.remove_local(id));
        }
        self.visit_expr(&ec.body);
        self.rewind_locals(mark);
    }
}

fn is_mac_verifier_fn_name(name: &str) -> bool {
    MAC_VERIFIER_PREFIXES.iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
    })
}

fn is_non_secret_time_or_meta_ident(ident: &str) -> bool {
    ex_ast_core::secret_taxonomy::is_non_secret_metadata_or_public_field(ident)
        || ident.eq_ignore_ascii_case("now")
        || ident.split('_').any(|seg| {
            seg.eq_ignore_ascii_case("now")
                || seg.eq_ignore_ascii_case("unix")
                || seg.eq_ignore_ascii_case("epoch")
        })
}

fn collect_sig_seed_idents(sig: &Signature) -> Vec<String> {
    let mut seeds = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(_) => {
                if !seeds.iter().any(|s| s == "self") {
                    seeds.push("self".to_string());
                }
            }
            FnArg::Typed(pat_ty) => {
                let mut param_idents = Vec::new();
                collect_pat_idents(&pat_ty.pat, &mut param_idents);
                for id in param_idents {
                    if !is_non_secret_time_or_meta_ident(&id) {
                        seeds.push(id);
                    }
                }
            }
        }
    }
    seeds
}

fn check_mac_verifier_fn(
    sig: &Signature,
    attrs: &[Attribute],
    block: &Block,
    parsed: &ParsedSource,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let name = strip_raw_ident(&sig.ident);
    if attrs_have_test_fn_attr(attrs)
        || !is_mac_verifier_fn_name(&name)
        || block_is_pure_stub(block)
    {
        return;
    }
    let seeds = collect_sig_seed_idents(sig);
    let seed_refs: Vec<&str> = seeds.iter().map(String::as_str).collect();
    let unshadowed_ct_calls: Vec<&str> = SAFE_CT_CALLS
        .iter()
        .copied()
        .filter(|&c| !parsed_shadows_value_or_type(parsed, c))
        .collect();
    if has_reachable_short_circuit_on_tainted_bindings_with_source(
        block,
        Some(parsed),
        &seed_refs,
        &[],
        &[],
        &unshadowed_ct_calls,
    ) {
        let line = sig.ident.span().start().line;
        let detail = format!(
            "mac-verifier-ct lint: `{name}` compares MAC/signature with short-circuiting `==`/`!=` without constant-time delegation (`ct_eq` / `subtle::ConstantTimeEq` / `verify_slice`)"
        );
        findings.push(SecurityAuditFinding {
            audit: "mac_verifier_ct",
            kind: "mac_verifier_short_circuit_eq",
            line,
            item_name: name,
            detail,
        });
    } else {
        let mut ct_visitor = CtShortCircuitVisitor {
            ct_calls: &unshadowed_ct_calls,
            ct_locals: HashSet::new(),
            undo_log: Vec::new(),
            found: false,
        };
        ct_visitor.visit_block(block);
        if ct_visitor.found {
            let line = sig.ident.span().start().line;
            let detail = format!(
                "mac-verifier-ct lint: `{name}` short-circuits two constant-time equality checks via `&&`/`||`, `?`, `let-else`, or lazy combinators (`and_then`/`or_else`/`map`/`then`); combine `subtle::Choice` values with bitwise `&`/`|` (e.g. `constant_time_eq_choice(a, b) & constant_time_eq_choice(c, d)`)"
            );
            findings.push(SecurityAuditFinding {
                audit: "mac_verifier_ct",
                kind: "mac_verifier_short_circuit_ct",
                line,
                item_name: name,
                detail,
            });
        }
    }
}

/// يدقّق دوال التحقق من MAC/HMAC/التوقيع (`verify_hmac*`, `verify_signature*`, `verify_mac*`, `verify_tag*`)
/// لضمان عدم استخدام مقارنات قصيرة الدائرة على المعاملات دون تفويض إلى مقارنة بالزمن الثابت.
#[must_use]
pub fn audit_mac_verifier_ct(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    audit_mac_verifier_ct_with_cfg(parsed, false)
}

/// نسخة تقبل `skip_cfg_test` من [`audit_mac_verifier_ct`].
#[must_use]
pub fn audit_mac_verifier_ct_with_cfg(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(skip_cfg_test);
    walk_expanded_items(parsed, opts, &mut |item, _ctx| match item {
        Item::Fn(f) => check_mac_verifier_fn(&f.sig, &f.attrs, &f.block, parsed, &mut findings),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_mac_verifier_fn(&m.sig, &m.attrs, &m.block, parsed, &mut findings);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(blk) = &m.default
                    && !(skip_cfg_test && ex_ast_core::ast::attrs_is_test_only(&m.attrs))
                {
                    check_mac_verifier_fn(&m.sig, &m.attrs, blk, parsed, &mut findings);
                }
            }
        }
        _ => {}
    });
    findings
}
