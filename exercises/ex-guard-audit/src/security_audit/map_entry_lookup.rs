//! AST audit for `<map>.contains_key(<k>)` followed by `<map>.insert(<k>, ...)`
//! on the same map receiver and key within a production function body.

mod entry;
mod normalize;
pub use entry::{CONTAINS_KEY_BEFORE_INSERT_RULE, audit_contains_key_before_insert};
use entry::{check_fn_body, check_impl_fns};

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use ex_ast_core::ast::{MacroTokenItem, MacroWalkOptions, walk_macro_tokens};
use ex_ast_core::shared::{
    LocalTypeResolver, ident_eq_raw, ident_to_owned_stripped, unwrap_expr, with_stripped_ident,
};
use syn::{Block, Expr, Item, Stmt, Type};

use self::normalize::{is_map_type_name, normalize_key, normalize_receiver};
use crate::security_audit::SecurityAuditFinding;

#[derive(Copy, Clone, Eq, PartialEq)]
enum MapMethod {
    ContainsKey,
    Insert,
    Get(&'static str),
}

fn is_split_whitespace_collect_chain(expr: &Expr) -> bool {
    let Expr::MethodCall(collect_mc) = unwrap_expr(expr) else {
        return false;
    };
    if !collect_mc.args.is_empty() || !ident_eq_raw(&collect_mc.method, "collect") {
        return false;
    }
    let Expr::MethodCall(split_mc) = unwrap_expr(&collect_mc.receiver) else {
        return false;
    };
    split_mc.args.is_empty() && ident_eq_raw(&split_mc.method, "split_whitespace")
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

impl BranchDelta {
    fn empty() -> Self {
        Self {
            removed_base_keys: HashSet::new(),
            live_entries: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.removed_base_keys.is_empty() && self.live_entries.is_empty()
    }
}

struct FnProbeState<'a> {
    aliases: &'a HashMap<String, Vec<String>>,
    resolver: &'a LocalTypeResolver<'static>,
    skip_cfg_test: bool,
    local_map_aliases: Vec<(String, bool)>,
    visiting: HashSet<usize>,
    key_to_id: HashMap<(String, String), KeyId>,
    seen_contains_key: HashMap<KeyId, usize>,
    undo_log: Vec<UndoEntry>,
    recording_depth: usize,
    findings: &'a mut Vec<SecurityAuditFinding>,
}

impl<'a> FnProbeState<'a> {
    fn type_is_map(&mut self, ty: &Type) -> bool {
        let unwrapped = ex_ast_core::shared::unwrap_type_parens_groups(ty);
        if let Type::Path(tp) = unwrapped
            && tp.qself.is_none()
            && tp.path.segments.len() == 1
            && let Some(first_seg) = tp.path.segments.first()
        {
            let local_hit = with_stripped_ident(&first_seg.ident, |name| {
                self.local_map_aliases
                    .iter()
                    .rev()
                    .find(|(k, _)| k == name)
                    .map(|(_, is_map)| *is_map)
            });
            if let Some(is_map) = local_hit {
                return is_map;
            }
        }
        let aliases = self.aliases;
        let resolver = self.resolver;
        self.visiting.clear();
        resolver.type_matches_resolved(unwrapped, &mut self.visiting, &mut |resolved, _| {
            let Type::Path(tp) = resolved else {
                return false;
            };
            let single_seg = tp.qself.is_none() && tp.path.segments.len() == 1;
            tp.path.segments.last().is_some_and(|s| {
                with_stripped_ident(&s.ident, |name| is_map_type_name(name, single_seg, aliases))
            })
        })
    }

    fn ident_resolves_to_map(&mut self, name: &str, single_seg: bool) -> bool {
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

    fn ufcs_map_method(&mut self, ep: &syn::ExprPath) -> Option<MapMethod> {
        let last = &ep.path.segments.last()?.ident;
        let method = if ident_eq_raw(last, "contains_key") {
            MapMethod::ContainsKey
        } else if ident_eq_raw(last, "insert") {
            MapMethod::Insert
        } else if ident_eq_raw(last, "get") {
            MapMethod::Get("get")
        } else if ident_eq_raw(last, "get_mut") {
            MapMethod::Get("get_mut")
        } else if ident_eq_raw(last, "get_key_value") {
            MapMethod::Get("get_key_value")
        } else {
            return None;
        };
        if let Some(qself) = &ep.qself {
            return self.type_is_map(&qself.ty).then_some(method);
        }
        let n = ep.path.segments.len();
        (n.checked_sub(2)
            .and_then(|idx| ep.path.segments.get(idx))
            .is_some_and(|seg| {
                with_stripped_ident(&seg.ident, |ty_name| {
                    self.ident_resolves_to_map(ty_name, n == 2)
                })
            }))
        .then_some(method)
    }

    fn intern_key(&mut self, pair: (String, String)) -> KeyId {
        let next = KeyId(u32::try_from(self.key_to_id.len()).unwrap_or(u32::MAX));
        *self.key_to_id.entry(pair).or_insert(next)
    }

    fn insert_seen_key(&mut self, key: KeyId, line: usize) {
        match self.seen_contains_key.entry(key) {
            Entry::Occupied(mut occ) => {
                let existing = occ.get_mut();
                if line < *existing {
                    let old = *existing;
                    *existing = line;
                    if self.recording_depth > 0 {
                        self.undo_log.push(UndoEntry::Removed(key, old));
                    }
                }
            }
            Entry::Vacant(vac) => {
                if self.recording_depth > 0 {
                    self.undo_log.push(UndoEntry::Inserted(key));
                }
                vac.insert(line);
            }
        }
    }

    fn remove_seen_key(&mut self, key: KeyId) -> Option<usize> {
        let line = self.seen_contains_key.remove(&key)?;
        if self.recording_depth > 0 {
            self.undo_log.push(UndoEntry::Removed(key, line));
        }
        Some(line)
    }

    fn rollback_branch(&mut self, mark: usize) -> BranchDelta {
        if mark == self.undo_log.len() {
            return BranchDelta::empty();
        }
        let mut removed_base_keys = HashSet::new();
        let mut touched_keys = HashSet::new();
        for &entry in self.undo_log.get(mark..).unwrap_or_default() {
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

    fn apply_branch_deltas(&mut self, deltas: &[BranchDelta], total_branches: usize) {
        if total_branches == 0 || deltas.is_empty() {
            return;
        }
        if deltas.iter().any(|d| !d.removed_base_keys.is_empty()) {
            let mut removed_counts: HashMap<KeyId, usize> = HashMap::new();
            for delta in deltas {
                for &k in &delta.removed_base_keys {
                    *removed_counts.entry(k).or_insert(0) += 1;
                }
            }
            for (k, count) in removed_counts {
                if count == total_branches {
                    let _ = self.remove_seen_key(k);
                }
            }
        }
        for delta in deltas {
            for &(k, line) in &delta.live_entries {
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
        if let Entry::Vacant(vac) = self.seen_contains_key.entry(id) {
            if self.recording_depth > 0 {
                self.undo_log.push(UndoEntry::Inserted(id));
            }
            vac.insert(line);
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
            super::FindingSink::new("contains_key_before_insert", self.findings).push(
                "contains_key_before_insert",
                seen_line,
                recv,
                detail,
            );
        }
    }

    fn record_get(&mut self, recv_expr: &Expr, key_expr: &Expr, method: &str) {
        let Some(recv) = normalize_receiver(recv_expr) else {
            return;
        };
        let pair = (recv, normalize_key(key_expr));
        if let Some(&id) = self.key_to_id.get(&pair)
            && let Some(seen_line) = self.remove_seen_key(id)
        {
            let (recv, key) = pair;
            let detail = format!(
                "map-entry-lookup lint: `{recv}.contains_key(...)` followed by `{recv}.{method}(...)` on the same key `{key}`; resolve the lookup in a single probe"
            );
            super::FindingSink::new("contains_key_before_insert", self.findings).push(
                "contains_key_before_get",
                seen_line,
                recv,
                detail,
            );
        }
    }

    fn record_split_whitespace_collect_join(&mut self, line: usize) {
        super::FindingSink::new("contains_key_before_insert", self.findings).push(
            "split_whitespace_collect_join",
            line,
            "split_whitespace_collect_join",
            "hot-path allocation lint: `split_whitespace().collect::<Vec<_>>().join(...)` allocates a temporary `Vec`; use a streaming whitespace-insensitive matcher instead",
        );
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
                    self.skip_cfg_test,
                    self.findings,
                );
            }
            Stmt::Item(Item::Impl(imp)) => {
                check_impl_fns(
                    imp,
                    self.aliases,
                    self.resolver,
                    self.skip_cfg_test,
                    self.findings,
                );
            }
            Stmt::Item(Item::Type(ty_item)) => {
                let is_map = self.type_is_map(&ty_item.ty);
                self.local_map_aliases
                    .push((ident_to_owned_stripped(&ty_item.ident), is_map));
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

    fn visit_method_call(&mut self, mc: &syn::ExprMethodCall) {
        self.visit_expr(&mc.receiver);
        for arg in &mc.args {
            self.visit_expr(arg);
        }
        if mc.args.len() == 1
            && ident_eq_raw(&mc.method, "contains_key")
            && let Some(arg0) = mc.args.first()
        {
            let line = mc.method.span().start().line.max(1);
            self.record_contains_key(&mc.receiver, arg0, line);
        } else if mc.args.len() == 2
            && ident_eq_raw(&mc.method, "insert")
            && let Some(arg0) = mc.args.first()
        {
            self.record_insert(&mc.receiver, arg0);
        } else if mc.args.len() == 1
            && ident_eq_raw(&mc.method, "get")
            && let Some(arg0) = mc.args.first()
        {
            self.record_get(&mc.receiver, arg0, "get");
        } else if mc.args.len() == 1
            && ident_eq_raw(&mc.method, "get_ref")
            && let Some(arg0) = mc.args.first()
        {
            self.record_get(&mc.receiver, arg0, "get_ref");
        } else if mc.args.len() == 1
            && ident_eq_raw(&mc.method, "get_mut")
            && let Some(arg0) = mc.args.first()
        {
            self.record_get(&mc.receiver, arg0, "get_mut");
        } else if mc.args.len() == 1
            && ident_eq_raw(&mc.method, "get_key_value")
            && let Some(arg0) = mc.args.first()
        {
            self.record_get(&mc.receiver, arg0, "get_key_value");
        } else if mc.args.len() == 1
            && ident_eq_raw(&mc.method, "join")
            && is_split_whitespace_collect_chain(&mc.receiver)
        {
            let line = mc.method.span().start().line.max(1);
            self.record_split_whitespace_collect_join(line);
        }
    }

    fn visit_call(&mut self, ec: &syn::ExprCall) {
        self.visit_expr(&ec.func);
        for arg in &ec.args {
            self.visit_expr(arg);
        }
        if let Expr::Path(ep) = unwrap_expr(&ec.func)
            && let Some(method) = self.ufcs_map_method(ep)
            && let (Some(arg0), Some(arg1)) = (ec.args.first(), ec.args.iter().nth(1))
        {
            if method == MapMethod::ContainsKey && ec.args.len() == 2 {
                let line = ep
                    .path
                    .segments
                    .last()
                    .map_or(1, |s| s.ident.span().start().line.max(1));
                self.record_contains_key(arg0, arg1, line);
            } else if method == MapMethod::Insert && ec.args.len() == 3 {
                self.record_insert(arg0, arg1);
            } else if let MapMethod::Get(name) = method
                && ec.args.len() == 2
            {
                self.record_get(arg0, arg1, name);
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::MethodCall(mc) => self.visit_method_call(mc),
            Expr::Block(syn::ExprBlock { block, .. })
            | Expr::Unsafe(syn::ExprUnsafe { block, .. })
            | Expr::Async(syn::ExprAsync { block, .. })
            | Expr::Loop(syn::ExprLoop { body: block, .. }) => self.visit_block(block),
            Expr::If(ei) => {
                self.visit_expr(&ei.cond);
                self.recording_depth += 1;
                let then_delta = self.record_branch(|s| s.visit_block(&ei.then_branch));
                let else_delta = ei
                    .else_branch
                    .as_ref()
                    .map(|(_, eb)| self.record_branch(|s| s.visit_expr(eb)));
                self.recording_depth -= 1;
                match else_delta {
                    Some(ed) => {
                        if !then_delta.is_empty() || !ed.is_empty() {
                            self.apply_branch_deltas(&[then_delta, ed], 2);
                        }
                    }
                    None => {
                        if !then_delta.is_empty() {
                            self.apply_branch_deltas(&[then_delta], 2);
                        }
                    }
                }
            }
            Expr::Match(em) => {
                self.visit_expr(&em.expr);
                if em.arms.is_empty() {
                    return;
                }
                let mut deltas = Vec::new();
                self.recording_depth += 1;
                for arm in &em.arms {
                    let delta = self.record_branch(|s| {
                        if let Some((_, g)) = &arm.guard {
                            s.visit_expr(g);
                        }
                        s.visit_expr(&arm.body);
                    });
                    if !delta.is_empty() {
                        deltas.push(delta);
                    }
                }
                self.recording_depth -= 1;
                if !deltas.is_empty() {
                    self.apply_branch_deltas(&deltas, em.arms.len());
                }
            }
            Expr::While(syn::ExprWhile { cond: e, body, .. })
            | Expr::ForLoop(syn::ExprForLoop { expr: e, body, .. }) => {
                self.visit_expr(e);
                self.visit_block(body);
            }
            Expr::Call(ec) => self.visit_call(ec),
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
