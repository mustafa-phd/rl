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

#[derive(Copy, Clone, Eq, PartialEq, Hash)]
struct KeyId(u32);

#[derive(Copy, Clone)]
enum UndoEntry {
    Inserted(KeyId),
    Removed(KeyId, usize),
}

struct BranchDelta {
    removed_base_keys: HashSet<KeyId>,
    live_entries: Vec<(KeyId, usize)>,
}

fn compact_tokens(expr: &Expr) -> String {
    expr.to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn join_path_idents(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect::<Vec<_>>()
        .join("::")
}

fn format_member(member: &Member) -> String {
    match member {
        Member::Named(id) => strip_raw_ident(id),
        Member::Unnamed(idx) => idx.index.to_string(),
    }
}

fn normalize_receiver(expr: &Expr) -> Option<String> {
    match unwrap_transparent(expr) {
        Expr::Path(ep) if ep.qself.is_none() => {
            (!ep.path.segments.is_empty()).then(|| join_path_idents(&ep.path))
        }
        Expr::Field(ef) => Some(format!(
            "{}.{}",
            normalize_receiver(&ef.base)?,
            format_member(&ef.member)
        )),
        Expr::Index(ei) => Some(format!(
            "{}[{}]",
            normalize_receiver(&ei.expr)?,
            compact_tokens(&ei.index)
        )),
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
            Expr::Path(ep) if ep.qself.is_none() => join_path_idents(&ep.path),
            Expr::Field(ef) => format!("{}.{}", normalize_key(&ef.base), format_member(&ef.member)),
            other => compact_tokens(other),
        };
    }
}

struct FnProbeState<'a> {
    aliases: &'a HashMap<String, Vec<String>>,
    resolver: &'a LocalTypeResolver<'static>,
    local_map_aliases: Vec<(String, bool)>,
    key_to_id: HashMap<(String, String), KeyId>,
    seen_contains_key: HashMap<KeyId, usize>,
    undo_log: Vec<UndoEntry>,
    recording_depth: usize,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl<'a> FnProbeState<'a> {
    fn type_is_map(&self, ty: &Type) -> bool {
        let unwrapped = ex_ast_core::shared::unwrap_type_parens_groups(ty);
        if let Type::Path(tp) = unwrapped
            && tp.qself.is_none()
            && tp.path.segments.len() == 1
        {
            let name = strip_raw_ident(&tp.path.segments[0].ident);
            if let Some((_, is_map)) = self
                .local_map_aliases
                .iter()
                .rev()
                .find(|(k, _)| k == &name)
            {
                return *is_map;
            }
        }
        let mut visiting = HashSet::new();
        self.resolver
            .type_matches_resolved(unwrapped, &mut visiting, &mut |resolved, _| {
                let Type::Path(tp) = resolved else {
                    return false;
                };
                let single_seg = tp.qself.is_none() && tp.path.segments.len() == 1;
                tp.path.segments.last().is_some_and(|s| {
                    is_map_type_name(&strip_raw_ident(&s.ident), single_seg, self.aliases)
                })
            })
    }

    fn ident_resolves_to_map(&self, name: &str, single_seg: bool) -> bool {
        if single_seg
            && let Some((_, is_map)) = self.local_map_aliases.iter().rev().find(|(k, _)| k == name)
        {
            return *is_map;
        }
        if is_map_type_name(name, single_seg, self.aliases) {
            return true;
        }
        single_seg
            && self
                .resolver
                .resolve_alias(name)
                .is_some_and(|target| self.type_is_map(target))
    }

    fn ufcs_map_method(&self, ep: &syn::ExprPath) -> Option<String> {
        let method = strip_raw_ident(&ep.path.segments.last()?.ident);
        if method != "contains_key" && method != "insert" {
            return None;
        }
        if let Some(qself) = &ep.qself {
            return self.type_is_map(&qself.ty).then_some(method);
        }
        let n = ep.path.segments.len();
        (n >= 2
            && self.ident_resolves_to_map(&strip_raw_ident(&ep.path.segments[n - 2].ident), n == 2))
        .then_some(method)
    }

    fn intern_key(&mut self, pair: (String, String)) -> KeyId {
        let next = KeyId(u32::try_from(self.key_to_id.len()).unwrap_or(u32::MAX));
        *self.key_to_id.entry(pair).or_insert(next)
    }

    fn insert_seen_key(&mut self, key: KeyId, line: usize) {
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
            self.undo_log.push(UndoEntry::Inserted(key));
        }
        self.seen_contains_key.insert(key, line);
    }

    fn remove_seen_key(&mut self, key: KeyId) -> Option<usize> {
        let line = self.seen_contains_key.remove(&key)?;
        if self.recording_depth > 0 {
            self.undo_log.push(UndoEntry::Removed(key, line));
        }
        Some(line)
    }

    fn rollback_branch(&mut self, mark: usize) -> BranchDelta {
        let mut removed_base_keys = HashSet::new();
        let mut touched_keys = HashSet::new();
        for &entry in &self.undo_log[mark..] {
            match entry {
                UndoEntry::Inserted(k) => {
                    touched_keys.insert(k);
                }
                UndoEntry::Removed(k, _) => {
                    removed_base_keys.insert(k);
                    touched_keys.insert(k);
                }
            }
        }
        let live_entries = touched_keys
            .into_iter()
            .filter_map(|k| self.seen_contains_key.get(&k).map(|&line| (k, line)))
            .collect();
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

    fn record_branch(&mut self, f: impl FnOnce(&mut Self)) -> BranchDelta {
        let mark = self.undo_log.len();
        f(self);
        self.rollback_branch(mark)
    }

    fn apply_branch_deltas(&mut self, deltas: Vec<BranchDelta>, total_branches: usize) {
        if total_branches == 0 {
            return;
        }
        let mut removed_counts: HashMap<KeyId, usize> = HashMap::new();
        for delta in &deltas {
            for &k in &delta.removed_base_keys {
                *removed_counts.entry(k).or_insert(0) += 1;
            }
        }
        for (k, count) in removed_counts {
            if count == total_branches {
                let _ = self.remove_seen_key(k);
            }
        }
        for delta in deltas {
            for (k, line) in delta.live_entries {
                self.insert_seen_key(k, line);
            }
        }
    }

    fn record_contains_key(&mut self, recv_expr: &Expr, key_expr: &Expr, line: usize) {
        let Some(recv) = normalize_receiver(recv_expr) else {
            return;
        };
        let key = normalize_key(key_expr);
        if key.is_empty() {
            return;
        }
        let id = self.intern_key((recv, key));
        if !self.seen_contains_key.contains_key(&id) {
            self.insert_seen_key(id, line);
        }
    }

    fn record_insert(&mut self, recv_expr: &Expr, key_expr: &Expr) {
        let Some(recv) = normalize_receiver(recv_expr) else {
            return;
        };
        let pair = (recv, normalize_key(key_expr));
        if let Some(&id) = self.key_to_id.get(&pair)
            && let Some(seen_line) = self.remove_seen_key(id)
        {
            let (recv, key) = pair;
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
            Stmt::Item(Item::Fn(f)) => {
                check_fn_body(
                    &f.attrs,
                    &f.block,
                    self.aliases,
                    self.resolver,
                    self.findings,
                );
            }
            Stmt::Item(Item::Impl(imp)) => {
                check_impl_fns(imp, self.aliases, self.resolver, self.findings);
            }
            Stmt::Item(Item::Type(ty_item)) => {
                let is_map = self.type_is_map(&ty_item.ty);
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
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Async(syn::ExprAsync { block, .. })
            | Expr::Loop(syn::ExprLoop { body: block, .. }) => self.visit_block(block),
            Expr::If(ei) => {
                self.visit_expr(&ei.cond);
                self.recording_depth += 1;
                let mut deltas = vec![self.record_branch(|s| s.visit_block(&ei.then_branch))];
                if let Some((_, eb)) = &ei.else_branch {
                    deltas.push(self.record_branch(|s| s.visit_expr(eb)));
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
                    deltas.push(self.record_branch(|s| {
                        if let Some((_, g)) = &arm.guard {
                            s.visit_expr(g);
                        }
                        s.visit_expr(&arm.body);
                    }));
                }
                self.recording_depth -= 1;
                self.apply_branch_deltas(deltas, em.arms.len());
            }
            Expr::While(syn::ExprWhile { cond: e, body, .. })
            | Expr::ForLoop(syn::ExprForLoop { expr: e, body, .. }) => {
                self.visit_expr(e);
                self.visit_block(body);
            }
            Expr::Call(ec) => {
                self.visit_expr(&ec.func);
                for arg in &ec.args {
                    self.visit_expr(arg);
                }
                if let Expr::Path(ep) = unwrap_transparent(&ec.func)
                    && let Some(method) = self.ufcs_map_method(ep)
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
            Expr::Paren(syn::ExprParen { expr: e, .. })
            | Expr::Group(syn::ExprGroup { expr: e, .. })
            | Expr::Unary(syn::ExprUnary { expr: e, .. })
            | Expr::Reference(syn::ExprReference { expr: e, .. })
            | Expr::Cast(syn::ExprCast { expr: e, .. })
            | Expr::Try(syn::ExprTry { expr: e, .. })
            | Expr::Let(syn::ExprLet { expr: e, .. })
            | Expr::Await(syn::ExprAwait { base: e, .. })
            | Expr::Field(syn::ExprField { base: e, .. })
            | Expr::Closure(syn::ExprClosure { body: e, .. })
            | Expr::Return(syn::ExprReturn { expr: Some(e), .. })
            | Expr::Break(syn::ExprBreak { expr: Some(e), .. }) => self.visit_expr(e),
            Expr::Binary(syn::ExprBinary {
                left: a, right: b, ..
            })
            | Expr::Assign(syn::ExprAssign {
                left: a, right: b, ..
            })
            | Expr::Index(syn::ExprIndex {
                expr: a, index: b, ..
            })
            | Expr::Repeat(syn::ExprRepeat {
                expr: a, len: b, ..
            }) => {
                self.visit_expr(a);
                self.visit_expr(b);
            }
            Expr::Tuple(syn::ExprTuple { elems, .. })
            | Expr::Array(syn::ExprArray { elems, .. }) => {
                for e in elems {
                    self.visit_expr(e);
                }
            }
            Expr::Struct(es) => {
                for f in &es.fields {
                    self.visit_expr(&f.expr);
                }
                if let Some(rest) = &es.rest {
                    self.visit_expr(rest);
                }
            }
            _ => {}
        }
    }
}

fn check_impl_fns(
    imp: &syn::ItemImpl,
    aliases: &HashMap<String, Vec<String>>,
    resolver: &LocalTypeResolver<'static>,
    out: &mut Vec<SecurityAuditFinding>,
) {
    for ii in &imp.items {
        if let ImplItem::Fn(m) = ii {
            check_fn_body(&m.attrs, &m.block, aliases, resolver, out);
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
        key_to_id: HashMap::new(),
        seen_contains_key: HashMap::new(),
        undo_log: Vec::new(),
        recording_depth: 0,
        findings: out,
    };
    state.visit_block(block);
}

/// Audits production functions for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`.
#[must_use]
pub fn audit_contains_key_before_insert(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut out = Vec::new();
    let resolver = parsed.local_type_resolver();
    let opts = ItemWalkOptions::default().with_skip_cfg_test(true);
    walk_expanded_items(parsed, opts, &mut |item, ctx| match item {
        Item::Fn(f) => check_fn_body(&f.attrs, &f.block, ctx.aliases, resolver, &mut out),
        Item::Impl(imp) => check_impl_fns(imp, ctx.aliases, resolver, &mut out),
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
