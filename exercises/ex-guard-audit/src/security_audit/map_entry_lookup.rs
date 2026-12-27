//! AST audit for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`
//! on the same map receiver and key within a production function body.

use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::{
    ItemWalkOptions, MacroTokenItem, MacroWalkOptions, ParsedSource, alias_resolves_to,
    walk_expanded_items, walk_macro_tokens,
};
use ex_ast_core::shared::{LocalTypeResolver, attrs_is_skipped_in_prod, strip_raw_ident};
use quote::ToTokens;
use syn::{Block, Expr, ImplItem, Item, Member, Stmt, TraitItem, Type, UnOp};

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

const MAP_TYPE_NAMES: &[&str] = &["HashMap", "BTreeMap", "IndexMap", "FxHashMap", "AHashMap"];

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

fn is_map_type_name(name: &str, single_seg: bool, aliases: &HashMap<String, Vec<String>>) -> bool {
    MAP_TYPE_NAMES.contains(&name)
        || (single_seg
            && MAP_TYPE_NAMES
                .iter()
                .any(|&target| alias_resolves_to(name, target, aliases)))
}

fn type_is_map(
    ty: &Type,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    local_map_aliases: &[(String, bool)],
) -> bool {
    let unwrapped = ex_ast_core::shared::unwrap_type_parens_groups(ty);
    if let Type::Path(tp) = unwrapped
        && tp.qself.is_none()
        && tp.path.segments.len() == 1
    {
        let name = strip_raw_ident(&tp.path.segments[0].ident);
        if let Some((_, is_map)) = local_map_aliases.iter().rev().find(|(k, _)| k == &name) {
            return *is_map;
        }
    }
    let mut visiting = HashSet::new();
    resolver.type_matches_resolved(unwrapped, &mut visiting, &mut |resolved, _| {
        let Type::Path(tp) = resolved else {
            return false;
        };
        let single_seg = tp.qself.is_none() && tp.path.segments.len() == 1;
        tp.path
            .segments
            .last()
            .is_some_and(|s| is_map_type_name(&strip_raw_ident(&s.ident), single_seg, aliases))
    })
}

fn ident_resolves_to_map(
    name: &str,
    single_seg: bool,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    local_map_aliases: &[(String, bool)],
) -> bool {
    if single_seg && let Some((_, is_map)) = local_map_aliases.iter().rev().find(|(k, _)| k == name)
    {
        return *is_map;
    }
    if is_map_type_name(name, single_seg, aliases) {
        return true;
    }
    if single_seg && let Some(target) = resolver.resolve_alias(name) {
        return type_is_map(target, aliases, resolver, local_map_aliases);
    }
    false
}

fn ufcs_map_method(
    ep: &syn::ExprPath,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'_>,
    local_map_aliases: &[(String, bool)],
) -> Option<String> {
    let last = ep.path.segments.last()?;
    let method = strip_raw_ident(&last.ident);
    if method != "contains_key" && method != "insert" {
        return None;
    }
    if let Some(qself) = &ep.qself {
        if type_is_map(&qself.ty, aliases, resolver, local_map_aliases) {
            return Some(method);
        }
        return None;
    }
    let segs: Vec<_> = ep.path.segments.iter().collect();
    if segs.len() >= 2
        && ident_resolves_to_map(
            &strip_raw_ident(&segs[segs.len() - 2].ident),
            segs.len() == 2,
            aliases,
            resolver,
            local_map_aliases,
        )
    {
        return Some(method);
    }
    None
}

enum UndoEntry {
    Inserted((String, String)),
    Removed((String, String), usize),
}

struct BranchDelta {
    removed_base_keys: HashSet<(String, String)>,
    live_entries: Vec<((String, String), usize)>,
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

struct FnProbeState<'a> {
    aliases: &'a HashMap<String, Vec<String>>,
    resolver: &'a LocalTypeResolver<'static>,
    local_map_aliases: Vec<(String, bool)>,
    seen_contains_key: HashMap<(String, String), usize>,
    undo_log: Vec<UndoEntry>,
    recording_depth: usize,
    findings: Vec<SecurityAuditFinding>,
}

impl<'a> FnProbeState<'a> {
    fn insert_seen_key(&mut self, key: (String, String), line: usize) {
        if let Some(existing) = self.seen_contains_key.get_mut(&key) {
            if line < *existing {
                let old = *existing;
                *existing = line;
                if self.recording_depth > 0 {
                    self.undo_log.push(UndoEntry::Removed(key, old));
                }
            }
            return;
        }
        if self.recording_depth > 0 {
            self.undo_log.push(UndoEntry::Inserted(key.clone()));
        }
        self.seen_contains_key.insert(key, line);
    }

    fn remove_seen_key(&mut self, key: &(String, String)) -> Option<((String, String), usize)> {
        let (removed_key, line) = self.seen_contains_key.remove_entry(key)?;
        if self.recording_depth > 0 {
            self.undo_log
                .push(UndoEntry::Removed(removed_key.clone(), line));
        }
        Some((removed_key, line))
    }

    fn rollback_branch(&mut self, mark: usize) -> BranchDelta {
        let mut removed_base_keys = HashSet::new();
        let mut touched_keys = HashSet::new();
        for entry in &self.undo_log[mark..] {
            match entry {
                UndoEntry::Inserted(k) => {
                    touched_keys.insert(k.clone());
                }
                UndoEntry::Removed(k, _) => {
                    removed_base_keys.insert(k.clone());
                    touched_keys.insert(k.clone());
                }
            }
        }
        let mut live_entries = Vec::new();
        for k in touched_keys {
            if let Some(&line) = self.seen_contains_key.get(&k) {
                live_entries.push((k, line));
            }
        }
        for entry in self.undo_log.drain(mark..).rev() {
            match entry {
                UndoEntry::Inserted(k) => {
                    self.seen_contains_key.remove(&k);
                }
                UndoEntry::Removed(k, line) => {
                    self.seen_contains_key.insert(k, line);
                }
            }
        }
        BranchDelta {
            removed_base_keys,
            live_entries,
        }
    }

    fn apply_branch_deltas(&mut self, deltas: Vec<BranchDelta>, total_branches: usize) {
        if total_branches == 0 {
            return;
        }
        let mut removed_counts: HashMap<(String, String), usize> = HashMap::new();
        for delta in &deltas {
            for k in &delta.removed_base_keys {
                *removed_counts.entry(k.clone()).or_insert(0) += 1;
            }
        }
        for (k, count) in removed_counts {
            if count == total_branches {
                let _ = self.remove_seen_key(&k);
            }
        }
        for delta in deltas {
            for (k, line) in delta.live_entries {
                self.insert_seen_key(k, line);
            }
        }
    }

    fn record_contains_key(&mut self, recv_expr: &Expr, key_expr: &Expr, line: usize) {
        if let Some(recv) = normalize_receiver(recv_expr) {
            let key = normalize_key(key_expr);
            if !key.is_empty()
                && !self
                    .seen_contains_key
                    .contains_key(&(recv.clone(), key.clone()))
            {
                self.insert_seen_key((recv, key), line);
            }
        }
    }

    fn record_insert(&mut self, recv_expr: &Expr, key_expr: &Expr) {
        if let Some(recv) = normalize_receiver(recv_expr) {
            let key = normalize_key(key_expr);
            if let Some(((recv, key), seen_line)) = self.remove_seen_key(&(recv, key)) {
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

    fn visit_macro(&mut self, mac: &syn::Macro) {
        let _ = walk_macro_tokens(mac, MacroWalkOptions::EXPRS_AND_STMTS, &mut |item| {
            match item {
                MacroTokenItem::Expr(expr) => self.visit_expr(expr),
                MacroTokenItem::Block(block) => self.visit_block(&block),
                MacroTokenItem::Stmt(stmt) => self.visit_stmt(&stmt),
                MacroTokenItem::File(_) | MacroTokenItem::TokenTrees(_) => {}
            }
            std::ops::ControlFlow::Continue(())
        });
    }

    fn visit_stmt(&mut self, stmt: &Stmt) {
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
            Stmt::Item(Item::Fn(f)) => check_fn_body(
                &f.attrs,
                &f.block,
                self.aliases,
                self.resolver,
                &mut self.findings,
            ),
            Stmt::Item(Item::Impl(imp)) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        check_fn_body(
                            &m.attrs,
                            &m.block,
                            self.aliases,
                            self.resolver,
                            &mut self.findings,
                        );
                    }
                }
            }
            Stmt::Item(Item::Type(ty_item)) => {
                let is_map = type_is_map(
                    &ty_item.ty,
                    self.aliases,
                    self.resolver,
                    &self.local_map_aliases,
                );
                self.local_map_aliases
                    .push((strip_raw_ident(&ty_item.ident), is_map));
            }
            Stmt::Macro(sm) => self.visit_macro(&sm.mac),
            Stmt::Item(_) => {}
        }
    }

    fn visit_block(&mut self, block: &Block) {
        let alias_mark = self.local_map_aliases.len();
        for stmt in &block.stmts {
            self.visit_stmt(stmt);
        }
        self.local_map_aliases.truncate(alias_mark);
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
                self.recording_depth += 1;
                let then_mark = self.undo_log.len();
                self.visit_block(&ei.then_branch);
                let then_delta = self.rollback_branch(then_mark);
                let mut deltas = vec![then_delta];
                if let Some((_, eb)) = &ei.else_branch {
                    let else_mark = self.undo_log.len();
                    self.visit_expr(eb);
                    deltas.push(self.rollback_branch(else_mark));
                }
                self.recording_depth -= 1;
                self.apply_branch_deltas(deltas, 2);
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr);
                if em.arms.is_empty() {
                    return;
                }
                let mut deltas = Vec::with_capacity(em.arms.len());
                self.recording_depth += 1;
                for arm in &em.arms {
                    let arm_mark = self.undo_log.len();
                    if let Some((_, g)) = &arm.guard {
                        self.visit_expr(g);
                    }
                    self.visit_expr(&arm.body);
                    deltas.push(self.rollback_branch(arm_mark));
                }
                self.recording_depth -= 1;
                self.apply_branch_deltas(deltas, em.arms.len());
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
                    && let Some(method) =
                        ufcs_map_method(ep, self.aliases, self.resolver, &self.local_map_aliases)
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
            Expr::Macro(em) => self.visit_macro(&em.mac),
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

fn check_fn_body(
    attrs: &[syn::Attribute],
    block: &Block,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'static>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    if attrs_is_skipped_in_prod(attrs) {
        return;
    }
    let mut state = FnProbeState {
        aliases,
        resolver,
        local_map_aliases: Vec::new(),
        seen_contains_key: HashMap::new(),
        undo_log: Vec::new(),
        recording_depth: 0,
        findings: Vec::new(),
    };
    state.visit_block(block);
    out.extend(state.findings);
}

/// Audits production functions for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`.
#[must_use]
pub fn audit_contains_key_before_insert(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut out = Vec::new();
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Fn(f) => check_fn_body(&f.attrs, &f.block, ctx.aliases, resolver, &mut out),
        Item::Impl(imp) => {
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    check_fn_body(&m.attrs, &m.block, ctx.aliases, resolver, &mut out);
                }
            }
        }
        Item::Trait(tr) => {
            for ti in &tr.items {
                if let TraitItem::Fn(m) = ti
                    && let Some(block) = &m.default
                {
                    check_fn_body(&m.attrs, block, ctx.aliases, resolver, &mut out);
                }
            }
        }
        _ => {}
    });
    out
}
