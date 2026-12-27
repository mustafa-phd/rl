//! AST audit for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`
//! on the same map receiver and key within a production function body.

use std::collections::HashMap;

use ex_ast_core::ast::{
    ItemWalkOptions, ParsedSource, attrs_is_false_in_prod, attrs_is_test_only, walk_expanded_items,
};
use ex_ast_core::shared::{attrs_have_test_fn_attr, strip_raw_ident};
use quote::ToTokens;
use syn::{Block, Expr, ImplItem, Item, Member, Stmt, TraitItem, UnOp};

use crate::security_audit::SecurityAuditFinding;

const KEY_CONVERSION_METHODS: &[&str] = &[
    "to_string",
    "to_owned",
    "into",
    "clone",
    "as_str",
    "as_ref",
    "borrow",
];

fn unwrap_transparent(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

fn ufcs_map_method(ep: &syn::ExprPath) -> Option<String> {
    let last = ep.path.segments.last()?;
    let method = strip_raw_ident(&last.ident);
    if method != "contains_key" && method != "insert" {
        return None;
    }
    let is_map_name = |name: &str| {
        matches!(
            name,
            "HashMap" | "BTreeMap" | "IndexMap" | "FxHashMap" | "AHashMap"
        )
    };
    if let Some(qself) = &ep.qself {
        if let syn::Type::Path(tp) = &*qself.ty
            && tp
                .path
                .segments
                .last()
                .is_some_and(|s| is_map_name(&strip_raw_ident(&s.ident)))
        {
            return Some(method);
        }
        return None;
    }
    let segs: Vec<_> = ep.path.segments.iter().collect();
    if segs.len() >= 2 && is_map_name(&strip_raw_ident(&segs[segs.len() - 2].ident)) {
        return Some(method);
    }
    None
}

fn merge_seen(dst: &mut HashMap<(String, String), usize>, src: HashMap<(String, String), usize>) {
    for (k, line) in src {
        dst.entry(k)
            .and_modify(|existing| *existing = (*existing).min(line))
            .or_insert(line);
    }
}

fn compact_tokens(expr: &Expr) -> String {
    expr.to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn normalize_receiver(expr: &Expr) -> Option<String> {
    let cur = unwrap_transparent(expr);
    match cur {
        Expr::Path(ep) if ep.qself.is_none() => {
            let parts: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| strip_raw_ident(&s.ident))
                .collect();
            (!parts.is_empty()).then(|| parts.join("::"))
        }
        Expr::Field(ef) => {
            let base = normalize_receiver(&ef.base)?;
            let member = match &ef.member {
                Member::Named(id) => strip_raw_ident(id),
                Member::Unnamed(idx) => idx.index.to_string(),
            };
            Some(format!("{base}.{member}"))
        }
        Expr::Index(ei) => {
            let base = normalize_receiver(&ei.expr)?;
            let idx = compact_tokens(&ei.index);
            Some(format!("{base}[{idx}]"))
        }
        _ => None,
    }
}

fn normalize_key(mut expr: &Expr) -> String {
    loop {
        let unwrapped = unwrap_transparent(expr);
        if let Expr::MethodCall(mc) = unwrapped
            && mc.args.is_empty()
            && KEY_CONVERSION_METHODS.contains(&strip_raw_ident(&mc.method).as_str())
        {
            expr = &mc.receiver;
            continue;
        }
        return match unwrapped {
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .segments
                .iter()
                .map(|s| strip_raw_ident(&s.ident))
                .collect::<Vec<_>>()
                .join("::"),
            Expr::Field(ef) => {
                let base = normalize_key(&ef.base);
                let member = match &ef.member {
                    Member::Named(id) => strip_raw_ident(id),
                    Member::Unnamed(idx) => idx.index.to_string(),
                };
                format!("{base}.{member}")
            }
            other => compact_tokens(other),
        };
    }
}

struct FnProbeState {
    seen_contains_key: HashMap<(String, String), usize>,
    findings: Vec<SecurityAuditFinding>,
}

impl FnProbeState {
    fn record_contains_key(&mut self, recv_expr: &Expr, key_expr: &Expr, line: usize) {
        if let Some(recv) = normalize_receiver(recv_expr) {
            let key = normalize_key(key_expr);
            if !key.is_empty() {
                self.seen_contains_key.entry((recv, key)).or_insert(line);
            }
        }
    }

    fn record_insert(&mut self, recv_expr: &Expr, key_expr: &Expr) {
        if let Some(recv) = normalize_receiver(recv_expr) {
            let key = normalize_key(key_expr);
            if let Some(((recv, key), seen_line)) =
                self.seen_contains_key.remove_entry(&(recv, key))
            {
                let detail = format!(
                    "map-entry-lookup lint: `{recv}.contains_key(...)` followed by `{recv}.insert(...)` on the same key `{key}`; use `HashMap::entry` for a single probe"
                );
                self.findings.push(SecurityAuditFinding {
                    audit: "contains_key_before_insert",
                    kind: "contains_key_before_insert",
                    line: seen_line,
                    item_name: recv,
                    detail,
                });
            }
        }
    }

    fn visit_block(&mut self, block: &Block) {
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(loc) => {
                    if let Some(init) = &loc.init {
                        self.visit_expr(&init.expr);
                        if let Some((_, diverge)) = &init.diverge {
                            self.visit_expr(diverge);
                        }
                    }
                }
                Stmt::Expr(expr, _) => self.visit_expr(expr),
                Stmt::Item(Item::Fn(f)) => check_fn_body(&f.attrs, &f.block, &mut self.findings),
                Stmt::Item(Item::Impl(imp)) => {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii {
                            check_fn_body(&m.attrs, &m.block, &mut self.findings);
                        }
                    }
                }
                Stmt::Item(_) | Stmt::Macro(_) => {}
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::MethodCall(mc) => {
                self.visit_expr(&mc.receiver);
                for arg in &mc.args {
                    self.visit_expr(arg);
                }
                let method = strip_raw_ident(&mc.method);
                if method == "contains_key" && mc.args.len() == 1 {
                    let line = mc.method.span().start().line.max(1);
                    self.record_contains_key(&mc.receiver, &mc.args[0], line);
                } else if method == "insert" && mc.args.len() == 2 {
                    self.record_insert(&mc.receiver, &mc.args[0]);
                }
            }
            Expr::Block(eb) => self.visit_block(&eb.block),
            Expr::Unsafe(eu) => self.visit_block(&eu.block),
            Expr::Async(ea) => self.visit_block(&ea.block),
            Expr::If(ei) => {
                self.visit_expr(&ei.cond);
                let base = self.seen_contains_key.clone();
                self.visit_block(&ei.then_branch);
                let after_then = std::mem::replace(&mut self.seen_contains_key, base);
                if let Some((_, eb)) = &ei.else_branch {
                    self.visit_expr(eb);
                }
                merge_seen(&mut self.seen_contains_key, after_then);
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr);
                if em.arms.is_empty() {
                    return;
                }
                let base = self.seen_contains_key.clone();
                let mut merged = HashMap::new();
                for arm in &em.arms {
                    self.seen_contains_key = base.clone();
                    if let Some((_, g)) = &arm.guard {
                        self.visit_expr(g);
                    }
                    self.visit_expr(&arm.body);
                    let arm_seen = std::mem::take(&mut self.seen_contains_key);
                    merge_seen(&mut merged, arm_seen);
                }
                self.seen_contains_key = merged;
            }
            Expr::While(ew) => {
                self.visit_expr(&ew.cond);
                self.visit_block(&ew.body);
            }
            Expr::ForLoop(ef) => {
                self.visit_expr(&ef.expr);
                self.visit_block(&ef.body);
            }
            Expr::Loop(el) => self.visit_block(&el.body),
            Expr::Call(ec) => {
                self.visit_expr(&ec.func);
                for arg in &ec.args {
                    self.visit_expr(arg);
                }
                if let Expr::Path(ep) = unwrap_transparent(&ec.func)
                    && let Some(method) = ufcs_map_method(ep)
                {
                    if method == "contains_key" && ec.args.len() == 2 {
                        let line = ep
                            .path
                            .segments
                            .last()
                            .map_or(1, |s| s.ident.span().start().line.max(1));
                        self.record_contains_key(&ec.args[0], &ec.args[1], line);
                    } else if method == "insert" && ec.args.len() == 3 {
                        self.record_insert(&ec.args[0], &ec.args[1]);
                    }
                }
            }
            Expr::Paren(ep) => self.visit_expr(&ep.expr),
            Expr::Group(eg) => self.visit_expr(&eg.expr),
            Expr::Unary(eu) => self.visit_expr(&eu.expr),
            Expr::Reference(er) => self.visit_expr(&er.expr),
            Expr::Cast(ec) => self.visit_expr(&ec.expr),
            Expr::Try(et) => self.visit_expr(&et.expr),
            Expr::Await(ea) => self.visit_expr(&ea.base),
            Expr::Field(ef) => self.visit_expr(&ef.base),
            Expr::Let(el) => self.visit_expr(&el.expr),
            Expr::Binary(eb) => {
                self.visit_expr(&eb.left);
                self.visit_expr(&eb.right);
            }
            Expr::Assign(ea) => {
                self.visit_expr(&ea.left);
                self.visit_expr(&ea.right);
            }
            Expr::Index(ei) => {
                self.visit_expr(&ei.expr);
                self.visit_expr(&ei.index);
            }
            Expr::Tuple(et) => {
                for e in &et.elems {
                    self.visit_expr(e);
                }
            }
            Expr::Array(ea) => {
                for e in &ea.elems {
                    self.visit_expr(e);
                }
            }
            Expr::Repeat(er) => {
                self.visit_expr(&er.expr);
                self.visit_expr(&er.len);
            }
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.visit_expr(&f.expr);
                }
                if let Some(rest) = &es.rest {
                    self.visit_expr(rest);
                }
            }
            Expr::Return(er) => {
                if let Some(e) = &er.expr {
                    self.visit_expr(e);
                }
            }
            Expr::Break(eb) => {
                if let Some(e) = &eb.expr {
                    self.visit_expr(e);
                }
            }
            Expr::Closure(ec) => self.visit_expr(&ec.body),
            _ => {}
        }
    }
}

fn check_fn_body(attrs: &[syn::Attribute], block: &Block, out: &mut Vec<SecurityAuditFinding>) {
    if attrs_is_false_in_prod(attrs) || attrs_is_test_only(attrs) || attrs_have_test_fn_attr(attrs)
    {
        return;
    }
    let mut state = FnProbeState {
        seen_contains_key: HashMap::new(),
        findings: Vec::new(),
    };
    state.visit_block(block);
    out.extend(state.findings);
}

/// Audits production functions for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`.
#[must_use]
pub fn audit_contains_key_before_insert(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut out = Vec::new();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => check_fn_body(&f.attrs, &f.block, &mut out),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_fn_body(&m.attrs, &m.block, &mut out);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_fn_body(&m.attrs, block, &mut out);
                }
            }
        }
        _ => {}
    });
    out
}
