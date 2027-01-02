//! AST extractor for `ex-guard-kit` structural API guard calls (`assert_non_exhaustive`,
//! `type_has_non_exhaustive`, `assert_newtype_private`, `struct_all_fields_private`) across test
//! and `#[cfg(test)]` files.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
use ex_ast_core::shared::{
    attrs_have_test_fn_attr, collect_reachable_fns, ident_in_raw, ident_in_stripped_string_set,
    ident_to_owned_stripped, last_type_ident, unwrap_expr_ref_paren as unwrap_ref_paren,
    with_stripped_ident,
};
use syn::{BinOp, Expr, ImplItem, Item, Pat, TraitItem};

use crate::security_audit::SecurityAuditFinding;

mod helpers;
mod visitor;

use helpers::{
    collect_direct_callees_in_block, expr_bool_lit, extract_str_lit, unwrap_iter_receiver,
    unwrap_pat_transparent,
};

const GUARD_METHODS: &[&str] = &[
    "assert_non_exhaustive",
    "type_has_non_exhaustive",
    "assert_newtype_private",
    "struct_all_fields_private",
];

pub(super) struct PendingBoolGuard {
    pub(super) kind: &'static str,
    pub(super) names: Rc<[String]>,
    pub(super) line: usize,
    pub(super) inverted: bool,
}

#[derive(Clone, Copy)]
pub(super) struct VisitCtx {
    pub(super) asserted: bool,
    pub(super) negated: bool,
    pub(super) discarded: bool,
}

impl VisitCtx {
    pub(super) const PLAIN: Self = Self {
        asserted: false,
        negated: false,
        discarded: false,
    };
}

pub(super) struct GuardCallCollector {
    pub(super) consts: HashMap<String, Vec<String>>,
    pub(super) locals: Vec<(String, Vec<String>)>,
    pub(super) pending_bools: Vec<(Rc<str>, Vec<PendingBoolGuard>)>,
    pub(super) shadow_types: HashSet<String>,
    pub(super) shadow_methods: HashSet<&'static str>,
    pub(super) shadow_vars: Vec<(Rc<str>, bool)>,
    pub(super) findings: Vec<SecurityAuditFinding>,
}

impl GuardCallCollector {
    fn lookup_env(&self, name: &str) -> Option<&[String]> {
        self.locals
            .iter()
            .rev()
            .find_map(|(k, v)| (k == name).then_some(v.as_slice()))
            .or_else(|| self.consts.get(name).map(Vec::as_slice))
    }

    fn is_shadow_var(&self, name: &str) -> bool {
        self.shadow_vars
            .iter()
            .rev()
            .find_map(|(k, is_sh)| (k.as_ref() == name).then_some(*is_sh))
            .unwrap_or(false)
    }

    fn expr_is_shadow_receiver(&self, expr: &Expr) -> bool {
        if self.shadow_types.is_empty() {
            return false;
        }
        match unwrap_ref_paren(expr) {
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    return with_stripped_ident(id, |name| {
                        self.shadow_types.contains(name) || self.is_shadow_var(name)
                    });
                }
                ep.path
                    .segments
                    .last()
                    .is_some_and(|s| ident_in_stripped_string_set(&s.ident, &self.shadow_types))
            }
            Expr::Struct(es) => es
                .path
                .segments
                .last()
                .is_some_and(|s| ident_in_stripped_string_set(&s.ident, &self.shadow_types)),
            Expr::Call(ec) => {
                if let Expr::Path(ep) = unwrap_ref_paren(&ec.func) {
                    ep.path
                        .segments
                        .iter()
                        .any(|s| ident_in_stripped_string_set(&s.ident, &self.shadow_types))
                } else {
                    false
                }
            }
            Expr::MethodCall(mc) => self.expr_is_shadow_receiver(&mc.receiver),
            _ => false,
        }
    }

    fn extract_str_list(&self, expr: &Expr) -> Vec<String> {
        let cur = unwrap_ref_paren(expr);
        if let Some(s) = extract_str_lit(cur) {
            return vec![s];
        }
        match cur {
            Expr::Array(arr) => arr
                .elems
                .iter()
                .flat_map(|e| self.extract_str_list(e))
                .collect(),
            Expr::Tuple(tup) => tup.elems.iter().filter_map(extract_str_lit).collect(),
            Expr::Path(ep) if ep.qself.is_none() => ep
                .path
                .get_ident()
                .and_then(|id| with_stripped_ident(id, |name| self.lookup_env(name)))
                .map(<[String]>::to_vec)
                .unwrap_or_default(),
            Expr::MethodCall(mc)
                if ident_in_raw(&mc.method, &["iter", "into_iter", "copied", "cloned"]) =>
            {
                self.extract_str_list(&mc.receiver)
            }
            _ => Vec::new(),
        }
    }

    fn extract_pending_bool_guards(&self, expr: &Expr, inverted: bool) -> Vec<PendingBoolGuard> {
        match unwrap_ref_paren(expr) {
            Expr::Unary(eu) if matches!(eu.op, syn::UnOp::Not(_)) => {
                self.extract_pending_bool_guards(&eu.expr, !inverted)
            }
            Expr::MethodCall(mc) => with_stripped_ident(&mc.method, |mname| {
                if self.shadow_methods.contains(mname) || self.expr_is_shadow_receiver(&mc.receiver)
                {
                    return Vec::new();
                }
                let line = mc.method.span().start().line.max(1);
                if mname == "type_has_non_exhaustive"
                    && let Some(arg0) = mc.args.first()
                {
                    let names = self.extract_str_list(arg0);
                    if !names.is_empty() {
                        return vec![PendingBoolGuard {
                            kind: "non_exhaustive",
                            names: Rc::from(names),
                            line,
                            inverted,
                        }];
                    }
                } else if mname == "struct_all_fields_private"
                    && let Some(arg0) = mc.args.first()
                {
                    let names = self.extract_str_list(arg0);
                    if !names.is_empty() {
                        return vec![PendingBoolGuard {
                            kind: "newtype_private",
                            names: Rc::from(names),
                            line,
                            inverted,
                        }];
                    }
                }
                Vec::new()
            }),
            Expr::Binary(eb) if matches!(eb.op, BinOp::And(_)) && !inverted => {
                let mut out = self.extract_pending_bool_guards(&eb.left, false);
                out.extend(self.extract_pending_bool_guards(&eb.right, false));
                out
            }
            Expr::Binary(eb) if matches!(eb.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
                let is_eq = matches!(eb.op, BinOp::Eq(_));
                if expr_bool_lit(&eb.left) == Some(false) || expr_bool_lit(&eb.right) == Some(false)
                {
                    let flip = is_eq;
                    let mut out = self.extract_pending_bool_guards(&eb.left, inverted ^ flip);
                    out.extend(self.extract_pending_bool_guards(&eb.right, inverted ^ flip));
                    return out;
                }
                if expr_bool_lit(&eb.left) == Some(true) || expr_bool_lit(&eb.right) == Some(true) {
                    let flip = !is_eq;
                    let mut out = self.extract_pending_bool_guards(&eb.left, inverted ^ flip);
                    out.extend(self.extract_pending_bool_guards(&eb.right, inverted ^ flip));
                    return out;
                }
                Vec::new()
            }
            Expr::Path(ep) if ep.qself.is_none() => {
                if let Some(id) = ep.path.get_ident() {
                    return with_stripped_ident(id, |name| {
                        if let Some(list) = self
                            .pending_bools
                            .iter()
                            .rev()
                            .find_map(|(k, v)| (k.as_ref() == name).then_some(v))
                        {
                            return list
                                .iter()
                                .map(|g| PendingBoolGuard {
                                    kind: g.kind,
                                    names: Rc::clone(&g.names),
                                    line: g.line,
                                    inverted: g.inverted ^ inverted,
                                })
                                .collect();
                        }
                        Vec::new()
                    });
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn bind_local(&mut self, ident: &syn::Ident, expr: &Expr) {
        let vals = self.extract_str_list(expr);
        if !vals.is_empty() {
            self.locals.push((ident_to_owned_stripped(ident), vals));
        }
    }

    fn bind_for_pat(&mut self, pat: &Pat, iter_expr: &Expr) {
        match unwrap_pat_transparent(pat) {
            Pat::Ident(pi) => self.bind_local(&pi.ident, iter_expr),
            Pat::Tuple(pt) => {
                if let Expr::Array(arr) = unwrap_iter_receiver(iter_expr) {
                    for (idx, sub_pat) in pt.elems.iter().enumerate() {
                        let Pat::Ident(pi) = unwrap_pat_transparent(sub_pat) else {
                            continue;
                        };
                        let vals: Vec<String> = arr
                            .elems
                            .iter()
                            .filter_map(|elem| match unwrap_ref_paren(elem) {
                                Expr::Tuple(t) => t.elems.iter().nth(idx).and_then(extract_str_lit),
                                _ => None,
                            })
                            .collect();
                        if !vals.is_empty() {
                            self.locals.push((ident_to_owned_stripped(&pi.ident), vals));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn record(&mut self, kind: &'static str, name: String, line: usize) {
        record_finding(&mut self.findings, kind, name, line);
    }
}

pub(super) fn record_finding(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    name: String,
    line: usize,
) {
    if name.is_empty()
        || findings
            .iter()
            .any(|f| f.kind == kind && f.item_name == name)
    {
        return;
    }
    let detail = format!("api-guard-call: {kind}({name})");
    super::FindingSink::new("api_guard_calls", findings).push(kind, line, name, detail);
}

pub(super) fn record_finding_str(
    findings: &mut Vec<SecurityAuditFinding>,
    kind: &'static str,
    name: &str,
    line: usize,
) {
    if name.is_empty()
        || findings
            .iter()
            .any(|f| f.kind == kind && f.item_name == name)
    {
        return;
    }
    let detail = format!("api-guard-call: {kind}({name})");
    super::FindingSink::new("api_guard_calls", findings).push(kind, line, name, detail);
}

fn attrs_have_ignore_attr(attrs: &[syn::Attribute]) -> bool {
    super::attrs_have_effective_ident(attrs, "ignore", ex_ast_core::ast::cfg::CfgPolarity::MayHold)
}

/// Extracts all positive `assert_non_exhaustive`, `assert_newtype_private`, and
/// `struct_all_fields_private` guard target type names from a Rust source/test file.
#[must_use]
pub fn audit_api_guard_calls(ctx: &crate::AuditContext<'_>) -> Vec<SecurityAuditFinding> {
    let parsed = ctx.parsed;
    let skip_cfg_test = ctx.skip_cfg_test();
    let mut collector = GuardCallCollector {
        consts: HashMap::new(),
        locals: Vec::new(),
        pending_bools: Vec::new(),
        shadow_types: HashSet::new(),
        shadow_methods: HashSet::new(),
        shadow_vars: Vec::new(),
        findings: Vec::new(),
    };
    let mut test_roots: HashSet<Rc<str>> = HashSet::new();
    let mut saw_any_test_fn = false;
    let mut call_graph: HashMap<Rc<str>, HashSet<String>> = HashMap::new();
    let opts = ItemWalkOptions::default()
        .with_skip_cfg_test(skip_cfg_test)
        .with_fn_blocks(false);

    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Const(c) => {
            let vals = collector.extract_str_list(&c.expr);
            if !vals.is_empty() {
                collector
                    .consts
                    .insert(ident_to_owned_stripped(&c.ident), vals);
            }
        }
        Item::Static(s) => {
            let vals = collector.extract_str_list(&s.expr);
            if !vals.is_empty() {
                collector
                    .consts
                    .insert(ident_to_owned_stripped(&s.ident), vals);
            }
        }
        Item::Fn(f) => {
            let fn_id: Rc<str> = with_stripped_ident(&f.sig.ident, |s| Rc::from(s));
            if attrs_have_test_fn_attr(&f.attrs) {
                saw_any_test_fn = true;
                if !attrs_have_ignore_attr(&f.attrs) {
                    test_roots.insert(Rc::clone(&fn_id));
                }
            }
            let entry = call_graph.entry(fn_id).or_default();
            collect_direct_callees_in_block(&f.block, entry);
        }
        Item::Impl(imp) => {
            let mut self_name = last_type_ident(&imp.self_ty).map(ident_to_owned_stripped);
            let is_parsed_source = self_name.as_deref() == Some("ParsedSource");
            let is_trait_impl = imp.trait_.is_some();
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    let method_id: Rc<str> = with_stripped_ident(&m.sig.ident, |s| Rc::from(s));
                    if let Some(&guard_method) =
                        GUARD_METHODS.iter().find(|&&g| g == method_id.as_ref())
                    {
                        if let Some(ty) = self_name.take() {
                            collector.shadow_types.insert(ty);
                        }
                        if is_parsed_source || is_trait_impl {
                            collector.shadow_methods.insert(guard_method);
                        }
                    }
                    let entry = call_graph.entry(method_id).or_default();
                    collect_direct_callees_in_block(&m.block, entry);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti {
                    let method_id: Rc<str> = with_stripped_ident(&m.sig.ident, |s| Rc::from(s));
                    if let Some(&guard_method) =
                        GUARD_METHODS.iter().find(|&&g| g == method_id.as_ref())
                    {
                        collector.shadow_methods.insert(guard_method);
                    }
                    if let Some(block) = &m.default {
                        let entry = call_graph.entry(method_id).or_default();
                        collect_direct_callees_in_block(block, entry);
                    }
                }
            }
        }
        _ => {}
    });

    if saw_any_test_fn && test_roots.is_empty() {
        return Vec::new();
    }
    let reachable: HashSet<String> = if test_roots.is_empty() {
        call_graph.keys().map(|k| k.to_string()).collect()
    } else {
        collect_reachable_fns(&test_roots, &call_graph)
    };

    walk_expanded_items(parsed, opts, &mut |item, _| match item {
        Item::Fn(f) => {
            if ident_in_stripped_string_set(&f.sig.ident, &reachable) {
                collector.visit_block(&f.block);
            }
        }
        Item::Impl(imp) => {
            let is_shadow_impl = last_type_ident(&imp.self_ty)
                .is_some_and(|id| ident_in_stripped_string_set(id, &collector.shadow_types));
            if is_shadow_impl {
                return;
            }
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii
                    && ident_in_stripped_string_set(&m.sig.ident, &reachable)
                {
                    collector.visit_block(&m.block);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                    && !ident_in_raw(&m.sig.ident, GUARD_METHODS)
                    && ident_in_stripped_string_set(&m.sig.ident, &reachable)
                {
                    collector.visit_block(block);
                }
            }
        }
        _ => {}
    });
    collector.findings
}

/// قاعدة تمرير سياقيّة موحّدة لاستخراج استدعاءات حرّاس الواجهة البنيوية (`ex-guard-kit`).
#[cfg(feature = "cli")]
pub const API_GUARD_CALLS_RULE: crate::audit_context::ContextPassRule =
    crate::audit_context::ContextPassRule {
        run_fn: audit_api_guard_calls,
        crate_context: crate::audit_context::AstPassCrateContext::None,
    };
