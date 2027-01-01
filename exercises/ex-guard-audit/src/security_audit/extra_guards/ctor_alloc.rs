//! فحص التخصيصات غير المقيّدة المدفوعة بمعاملات المستدعي داخل المنشئات العامة (`ctor_safety`).

use std::collections::HashSet;

use ex_ast_core::shared::{
    ident_to_owned_stripped, unwrap_expr_parens_groups, with_stripped_ident,
};
use syn::spanned::Spanned;
use syn::{BinOp, Block, Expr, Stmt, UnOp};

use super::line_of;
use crate::security_audit::SecurityAuditFinding;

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

#[derive(Default)]
struct ScopedBounded {
    names: Vec<String>,
}

impl ScopedBounded {
    fn insert(&mut self, name: String) {
        if !self.contains(&name) {
            self.names.push(name);
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.names.iter().any(|existing| existing == name)
    }

    fn checkpoint(&self) -> usize {
        self.names.len()
    }

    fn restore(&mut self, checkpoint: usize) {
        self.names.truncate(checkpoint);
    }
}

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

fn expr_single_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Path(ep) if ep.qself.is_none() => ep.path.get_ident().map(ident_to_owned_stripped),
        Expr::Reference(er) => expr_single_ident(&er.expr),
        Expr::MethodCall(mc) if mc.method == "len" && mc.args.is_empty() => {
            expr_single_ident(&mc.receiver)
        }
        Expr::Cast(ec) => expr_single_ident(&ec.expr),
        _ => None,
    }
}

fn expr_is_clamped(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::MethodCall(mc) => mc.method == "min" || mc.method == "clamp",
        Expr::Call(ec) => matches!(
            unwrap_expr_parens_groups(&ec.func),
            Expr::Path(ep)
                if ep.path.segments.last().is_some_and(|s| s.ident == "min" || s.ident == "clamp")
        ),
        _ => false,
    }
}

fn expr_looks_like_small_lower_bound(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(li),
            ..
        }) => li.base10_parse::<usize>().is_ok_and(|v| v <= 2),
        Expr::Path(ep) => ep.path.segments.last().is_some_and(|s| {
            let lower = ident_to_owned_stripped(&s.ident).to_ascii_lowercase();
            lower == "min" || lower.starts_with("min_") || lower.ends_with("_min")
        }),
        _ => false,
    }
}

fn find_unclamped_param(
    expr: &Expr,
    params: &HashSet<String>,
    bounded: &ScopedBounded,
) -> Option<String> {
    let e = unwrap_expr_parens_groups(expr);
    if expr_is_clamped(e) {
        return None;
    }
    if let Some(id) = expr_single_ident(e) {
        return (params.contains(&id) && !bounded.contains(&id)).then_some(id);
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
            if matches!(
                ident_to_owned_stripped(&mc.method).as_str(),
                "saturating_add"
                    | "saturating_sub"
                    | "saturating_mul"
                    | "wrapping_add"
                    | "next_power_of_two"
            ) =>
        {
            find_unclamped_param(&mc.receiver, params, bounded)
        }
        _ => None,
    }
}

fn block_always_exits(block: &Block) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        Stmt::Expr(e, _) => expr_always_exits(e),
        Stmt::Macro(sm) => sm.mac.path.segments.last().is_some_and(|s| {
            with_stripped_ident(&s.ident, |n| {
                matches!(n, "panic" | "unreachable" | "bail" | "todo")
            })
        }),
        _ => false,
    })
}

fn expr_always_exits(expr: &Expr) -> bool {
    match unwrap_expr_parens_groups(expr) {
        Expr::Return(_) | Expr::Break(_) | Expr::Continue(_) => true,
        Expr::Block(eb) => block_always_exits(&eb.block),
        _ => false,
    }
}

fn record_upper_bound_rejection(cond: &Expr, bounded: &mut ScopedBounded) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::Or(_)) => {
            record_upper_bound_rejection(&eb.left, bounded);
            record_upper_bound_rejection(&eb.right, bounded);
        }
        Expr::Binary(eb) => {
            if let Some(id) = expr_single_ident(&eb.left)
                && (matches!(eb.op, BinOp::Gt(_))
                    || (matches!(eb.op, BinOp::Ge(_))
                        && !expr_looks_like_small_lower_bound(&eb.right)))
            {
                bounded.insert(id);
            } else if let Some(id) = expr_single_ident(&eb.right)
                && (matches!(eb.op, BinOp::Lt(_))
                    || (matches!(eb.op, BinOp::Le(_))
                        && !expr_looks_like_small_lower_bound(&eb.left)))
            {
                bounded.insert(id);
            }
        }
        Expr::Unary(eu) if matches!(eu.op, UnOp::Not(_)) => {
            record_upper_bound_acceptance(&eu.expr, bounded);
        }
        _ => {}
    }
}

fn record_upper_bound_acceptance(cond: &Expr, bounded: &mut ScopedBounded) {
    match unwrap_expr_parens_groups(cond) {
        Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) => {
            record_upper_bound_acceptance(&eb.left, bounded);
            record_upper_bound_acceptance(&eb.right, bounded);
        }
        Expr::Binary(eb) => {
            if let Some(id) = expr_single_ident(&eb.left)
                && matches!(eb.op, BinOp::Le(_) | BinOp::Lt(_))
            {
                bounded.insert(id);
            } else if let Some(id) = expr_single_ident(&eb.right)
                && matches!(eb.op, BinOp::Ge(_) | BinOp::Gt(_))
            {
                bounded.insert(id);
            }
        }
        Expr::MethodCall(mc) if mc.method == "contains" && mc.args.len() == 1 => {
            if let Expr::Range(er) = unwrap_expr_parens_groups(&mc.receiver)
                && er.end.is_some()
                && let Some(id) = expr_single_ident(&mc.args[0])
            {
                bounded.insert(id);
            }
        }
        _ => {}
    }
}

fn extract_range_end_param(
    expr: &Expr,
    params: &HashSet<String>,
    bounded: &ScopedBounded,
) -> Option<String> {
    match unwrap_expr_parens_groups(expr) {
        Expr::Range(er) => er
            .end
            .as_deref()
            .and_then(|end| find_unclamped_param(end, params, bounded)),
        Expr::MethodCall(mc) => {
            let m = ident_to_owned_stripped(&mc.method);
            if m == "take" && mc.args.len() == 1 {
                return (!expr_is_clamped(&mc.args[0]))
                    .then(|| find_unclamped_param(&mc.args[0], params, bounded))
                    .flatten();
            }
            if matches!(
                m.as_str(),
                "map" | "filter" | "filter_map" | "enumerate" | "into_iter" | "rev" | "step_by"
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
    bounded: ScopedBounded,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl CtorAllocScanner<'_> {
    fn push_alloc_finding(&mut self, line: usize, detail: String) {
        self.findings.push(SecurityAuditFinding {
            audit: "ctor_safety",
            kind: "ctor_unbounded_alloc",
            line,
            item_name: self.item_name.to_owned(),
            detail,
        });
    }

    fn scan_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    if let Some(init) = &local.init {
                        if let syn::Pat::Ident(pi) = &local.pat
                            && expr_is_clamped(&init.expr)
                        {
                            self.bounded.insert(ident_to_owned_stripped(&pi.ident));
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
                .is_some_and(|s| s.ident == "with_capacity")
        {
            let coll = ident_to_owned_stripped(&ep.path.segments[ep.path.segments.len() - 2].ident);
            if ALLOC_COLLECTIONS.contains(&coll.as_str())
                && let Some(param) = find_unclamped_param(&ec.args[0], self.params, &self.bounded)
            {
                self.push_alloc_finding(
                    line_of(ec.func.span()),
                    format!(
                        "public constructor `{}` passes unclamped `{param}` to `{coll}::with_capacity`; enforce an explicit upper bound before allocating",
                        self.item_name
                    ),
                );
            }
        }
        self.scan_expr(&ec.func);
        for arg in &ec.args {
            self.scan_expr(arg);
        }
    }

    fn scan_method_call(&mut self, mc: &syn::ExprMethodCall) {
        let method = ident_to_owned_stripped(&mc.method);
        if (method == "reserve" || method == "reserve_exact")
            && mc.args.len() == 1
            && let Some(param) = find_unclamped_param(&mc.args[0], self.params, &self.bounded)
        {
            self.push_alloc_finding(
                line_of(mc.method.span()),
                format!(
                    "public constructor `{}` passes unclamped `{param}` to `.{method}(...)`; enforce an explicit upper bound before allocating",
                    self.item_name
                ),
            );
        } else if method == "collect"
            && mc.args.is_empty()
            && let Some(param) = extract_range_end_param(&mc.receiver, self.params, &self.bounded)
        {
            self.push_alloc_finding(
                line_of(mc.method.span()),
                format!(
                    "public constructor `{}` allocates via unbounded iterator `.collect()` driven by `{param}`; enforce an explicit upper bound before allocating",
                    self.item_name
                ),
            );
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
                record_upper_bound_acceptance(&eif.cond, &mut self.bounded);
                self.scan_block(&eif.then_branch);
                self.bounded.restore(then_cp);
                if let Some((_, else_expr)) = &eif.else_branch {
                    let else_cp = self.bounded.checkpoint();
                    record_upper_bound_rejection(&eif.cond, &mut self.bounded);
                    self.scan_expr(else_expr);
                    self.bounded.restore(else_cp);
                    if expr_always_exits(else_expr) {
                        record_upper_bound_acceptance(&eif.cond, &mut self.bounded);
                    }
                }
                if block_always_exits(&eif.then_branch) {
                    record_upper_bound_rejection(&eif.cond, &mut self.bounded);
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
                record_upper_bound_acceptance(&ew.cond, &mut self.bounded);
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
        bounded: ScopedBounded::default(),
        findings,
    };
    scanner.scan_block(block);
}
