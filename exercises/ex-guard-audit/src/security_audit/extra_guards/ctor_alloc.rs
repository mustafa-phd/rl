//! فحص التخصيصات غير المقيّدة المدفوعة بمعاملات المستدعي داخل المنشئات العامة (`ctor_safety`).

use std::collections::HashSet;

use ex_ast_core::shared::{
    ident_eq_raw, ident_in_raw, ident_in_stripped_string_set, ident_to_owned_stripped,
    unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, Stmt};

use super::line_of;
use crate::security_audit::SecurityAuditFinding;
use crate::security_audit::unbounded_capacity::bounds::{
    ScopedBoundedSet, block_always_exits, cond_is_upper_bound_acceptance,
    cond_is_upper_bound_rejection_with_lower_limit, expr_is_clamped, expr_is_exit,
    extract_subject_ident,
};

const ALLOC_COLLECTIONS: &[&str] = &[
    "Vec",
    "VecDeque",
    "String",
    "HashMap",
    "HashSet",
    "BinaryHeap",
    "IndexMap",
    "IndexSet",
];

fn collect_param_idents(sig: &syn::Signature) -> HashSet<String> {
    let mut params = HashSet::new();
    for arg in &sig.inputs {
        if let syn::FnArg::Typed(pt) = arg
            && let syn::Pat::Ident(pi) = pt.pat.as_ref()
        {
            let is_raw_size_int = matches!(
                pt.ty.as_ref(),
                syn::Type::Path(tp)
                    if tp.path.segments.last().is_some_and(|s| {
                        with_stripped_ident(&s.ident, |name| {
                            matches!(name, "usize" | "u64" | "u32" | "u16" | "isize")
                        })
                    })
            );
            if is_raw_size_int {
                params.insert(ident_to_owned_stripped(&pi.ident));
            }
        }
    }
    params
}

fn find_unclamped_param<'a>(
    expr: &'a Expr,
    params: &HashSet<String>,
    bounded: &ScopedBoundedSet,
) -> Option<&'a syn::Ident> {
    let e = unwrap_expr_parens_groups(expr);
    if expr_is_clamped(e) {
        return None;
    }
    if let Some(id) = extract_subject_ident(e) {
        return (ident_in_stripped_string_set(id, params) && !bounded.contains_ident(id))
            .then_some(id);
    }
    match e {
        Expr::Binary(eb)
            if matches!(
                eb.op,
                BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_) | BinOp::Div(_)
            ) =>
        {
            find_unclamped_param(&eb.left, params, bounded)
                .or_else(|| find_unclamped_param(&eb.right, params, bounded))
        }
        Expr::MethodCall(mc)
            if ident_in_raw(
                &mc.method,
                &[
                    "saturating_add",
                    "saturating_sub",
                    "saturating_mul",
                    "wrapping_add",
                    "next_power_of_two",
                ],
            ) =>
        {
            find_unclamped_param(&mc.receiver, params, bounded)
        }
        _ => None,
    }
}

fn extract_range_end_param<'a>(
    expr: &'a Expr,
    params: &HashSet<String>,
    bounded: &ScopedBoundedSet,
) -> Option<&'a syn::Ident> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Range(er) => er
            .end
            .as_deref()
            .and_then(|end| find_unclamped_param(end, params, bounded)),
        Expr::MethodCall(mc) => {
            if ident_eq_raw(&mc.method, "take") && mc.args.len() == 1 {
                return (!expr_is_clamped(&mc.args[0]))
                    .then(|| find_unclamped_param(&mc.args[0], params, bounded))
                    .flatten();
            }
            if ident_in_raw(
                &mc.method,
                &[
                    "map",
                    "filter",
                    "filter_map",
                    "enumerate",
                    "into_iter",
                    "rev",
                    "step_by",
                ],
            ) {
                return extract_range_end_param(&mc.receiver, params, bounded);
            }
            None
        }
        _ => None,
    }
}

struct CtorAllocScanner<'a> {
    item_name: &'a str,
    allow_direct_with_capacity: bool,
    params: &'a HashSet<String>,
    bounded: ScopedBoundedSet,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl CtorAllocScanner<'_> {
    fn push_alloc_finding(&mut self, line: usize, detail: String) {
        crate::security_audit::FindingSink::new("ctor_safety", self.findings).push(
            "ctor_unbounded_alloc",
            line,
            self.item_name,
            detail,
        );
    }

    fn scan_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        if let syn::Pat::Ident(pi) = &local.pat
                            && expr_is_clamped(&init.expr)
                        {
                            self.bounded.insert_ident(&pi.ident);
                        }
                        self.scan_expr(&init.expr);
                        if let Some((_, diverge)) = &init.diverge {
                            let cp = self.bounded.checkpoint();
                            self.scan_expr(diverge);
                            self.bounded.restore(cp);
                        }
                    }
                }
                Stmt::Expr(expr, _) => self.scan_expr(expr),
                Stmt::Macro(_) | Stmt::Item(_) => {}
            }
        }
    }

    fn scan_call(&mut self, ec: &syn::ExprCall) {
        if !self.allow_direct_with_capacity
            && ec.args.len() == 1
            && let Expr::Path(ep) = unwrap_expr_parens_groups(&ec.func)
            && ep.path.segments.len() >= 2
            && ep
                .path
                .segments
                .last()
                .is_some_and(|s| ident_eq_raw(&s.ident, "with_capacity"))
        {
            let coll_ident = &ep.path.segments[ep.path.segments.len() - 2].ident;
            if ident_in_raw(coll_ident, ALLOC_COLLECTIONS)
                && let Some(param) = find_unclamped_param(&ec.args[0], self.params, &self.bounded)
            {
                let detail = with_stripped_ident(coll_ident, |coll| {
                    with_stripped_ident(param, |param_name| {
                        format!(
                            "public constructor `{}` passes unclamped `{param_name}` to `{coll}::with_capacity`; enforce an explicit upper bound before allocating",
                            self.item_name
                        )
                    })
                });
                self.push_alloc_finding(line_of(ec.func.span()), detail);
            }
        }
        self.scan_expr(&ec.func);
        for arg in &ec.args {
            self.scan_expr(arg);
        }
    }

    fn scan_method_call(&mut self, mc: &syn::ExprMethodCall) {
        if mc.args.len() == 1
            && ident_in_raw(&mc.method, &["reserve", "reserve_exact"])
            && let Some(param) = find_unclamped_param(&mc.args[0], self.params, &self.bounded)
        {
            let detail = with_stripped_ident(&mc.method, |method| {
                with_stripped_ident(param, |param_name| {
                    format!(
                        "public constructor `{}` passes unclamped `{param_name}` to `.{method}(...)`; enforce an explicit upper bound before allocating",
                        self.item_name
                    )
                })
            });
            self.push_alloc_finding(line_of(mc.method.span()), detail);
        } else if mc.args.is_empty()
            && ident_eq_raw(&mc.method, "collect")
            && let Some(param) = extract_range_end_param(&mc.receiver, self.params, &self.bounded)
        {
            let detail = with_stripped_ident(param, |param_name| {
                format!(
                    "public constructor `{}` allocates via unbounded iterator `.collect()` driven by `{param_name}`; enforce an explicit upper bound before allocating",
                    self.item_name
                )
            });
            self.push_alloc_finding(line_of(mc.method.span()), detail);
        }
        self.scan_expr(&mc.receiver);
        for arg in &mc.args {
            self.scan_expr(arg);
        }
    }

    fn scan_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Const(_) => {}
            Expr::If(eif) => {
                self.scan_expr(&eif.cond);
                let then_cp = self.bounded.checkpoint();
                cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
                self.scan_block(&eif.then_branch);
                self.bounded.restore(then_cp);
                if let Some((_, else_expr)) = &eif.else_branch {
                    let else_cp = self.bounded.checkpoint();
                    cond_is_upper_bound_rejection_with_lower_limit(&eif.cond, &mut self.bounded, 2);
                    self.scan_expr(else_expr);
                    self.bounded.restore(else_cp);
                    if expr_is_exit(else_expr) {
                        cond_is_upper_bound_acceptance(&eif.cond, &mut self.bounded);
                    }
                }
                if block_always_exits(&eif.then_branch) {
                    cond_is_upper_bound_rejection_with_lower_limit(&eif.cond, &mut self.bounded, 2);
                }
            }
            Expr::Call(ec) => self.scan_call(ec),
            Expr::MethodCall(mc) => self.scan_method_call(mc),
            Expr::Block(eb) => {
                let cp = self.bounded.checkpoint();
                self.scan_block(&eb.block);
                self.bounded.restore(cp);
            }
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.scan_expr(&f.expr);
                }
                if let Some(rest) = &es.rest {
                    self.scan_expr(rest);
                }
            }
            Expr::Tuple(et) => et.elems.iter().for_each(|e| self.scan_expr(e)),
            Expr::Array(ea) => ea.elems.iter().for_each(|e| self.scan_expr(e)),
            Expr::Match(em) => {
                self.scan_expr(&em.expr);
                for arm in &em.arms {
                    let cp = self.bounded.checkpoint();
                    if let Some((_, guard)) = &arm.guard {
                        self.scan_expr(guard);
                    }
                    self.scan_expr(&arm.body);
                    self.bounded.restore(cp);
                }
            }
            Expr::ForLoop(ef) => {
                self.scan_expr(&ef.expr);
                let cp = self.bounded.checkpoint();
                self.scan_block(&ef.body);
                self.bounded.restore(cp);
            }
            Expr::While(ew) => {
                self.scan_expr(&ew.cond);
                let cp = self.bounded.checkpoint();
                cond_is_upper_bound_acceptance(&ew.cond, &mut self.bounded);
                self.scan_block(&ew.body);
                self.bounded.restore(cp);
            }
            Expr::Loop(el) => {
                let cp = self.bounded.checkpoint();
                self.scan_block(&el.body);
                self.bounded.restore(cp);
            }
            Expr::Closure(ec) => {
                let cp = self.bounded.checkpoint();
                self.scan_expr(&ec.body);
                self.bounded.restore(cp);
            }
            Expr::Async(ea) => {
                let cp = self.bounded.checkpoint();
                self.scan_block(&ea.block);
                self.bounded.restore(cp);
            }
            Expr::Paren(ep) => self.scan_expr(&ep.expr),
            Expr::Group(eg) => self.scan_expr(&eg.expr),
            Expr::Reference(er) => self.scan_expr(&er.expr),
            Expr::Unary(eu) => self.scan_expr(&eu.expr),
            Expr::Try(et) => self.scan_expr(&et.expr),
            Expr::Await(ea) => self.scan_expr(&ea.base),
            Expr::Cast(ec) => self.scan_expr(&ec.expr),
            Expr::Field(ef) => self.scan_expr(&ef.base),
            Expr::Let(el) => self.scan_expr(&el.expr),
            Expr::Return(er) => {
                if let Some(e) = &er.expr {
                    self.scan_expr(e);
                }
            }
            Expr::Assign(ea) => {
                self.scan_expr(&ea.left);
                self.scan_expr(&ea.right);
            }
            Expr::Binary(eb) => {
                self.scan_expr(&eb.left);
                self.scan_expr(&eb.right);
            }
            _ => {}
        }
    }
}

pub(super) fn scan_ctor_unbounded_allocs(
    item_name: &str,
    fn_name: &str,
    sig: &syn::Signature,
    block: &Block,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let params = collect_param_idents(sig);
    if params.is_empty() {
        return;
    }
    let mut scanner = CtorAllocScanner {
        item_name,
        allow_direct_with_capacity: fn_name == "with_capacity",
        params: &params,
        bounded: ScopedBoundedSet::default(),
        findings,
    };
    scanner.scan_block(block);
}
