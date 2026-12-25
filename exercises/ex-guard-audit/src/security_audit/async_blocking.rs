//! مدقّقات الأمان البنيوية عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر استدعاءات I/O أو النوم المحجوبة (`std::fs::*`, `std::thread::sleep`, `std::net::Tcp*`) داخل `async fn`.
//! - حظر نمط `Option<...>` + `.unwrap_or_default()` داخل `fn build` في بناة آلات الحالة العامة `*Builder<...>`.

mod scanner;
pub use scanner::*;

use std::collections::{HashMap, HashSet};

use syn::{
    Attribute, Block, Expr, Fields, GenericParam, ImplItem, Item, ItemImpl, Path, PathArguments,
    Stmt, Type, UseTree,
};

use super::SecurityAuditFinding;
use ex_guard_kit::ast::ParsedSource;
use ex_guard_kit::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_guard_kit::shared::last_type_ident;

// ---------------------------------------------------------------------------
// Shared `#[cfg(test)]` predicates for AST passes
// ---------------------------------------------------------------------------

pub(super) fn attrs_have_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut is_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                is_test = true;
            } else if meta.path.is_ident("all") {
                let _ = meta.parse_nested_meta(|inner| {
                    if inner.path.is_ident("test") {
                        is_test = true;
                    }
                    Ok(())
                });
            }
            Ok(())
        });
        is_test
    })
}

pub(super) fn item_has_cfg_test(item: &Item) -> bool {
    attrs_have_cfg_test(ex_guard_kit::shared::item_attrs(item))
}

// ---------------------------------------------------------------------------
// 7. Blocking calls inside `async fn` (`blocking_in_async`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockingModTarget {
    StdFs,
    StdThread,
    StdNet,
    NonBlocking,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockingLeafTarget {
    StdFs,
    StdThreadSleep,
    StdNetTcp,
    NonBlocking,
}

#[derive(Default)]
struct AsyncBlockingScope<'a> {
    parent: Option<&'a AsyncBlockingScope<'a>>,
    mod_bindings: HashMap<String, BlockingModTarget>,
    leaf_bindings: HashMap<String, BlockingLeafTarget>,
    tokio_root_aliases: HashMap<String, bool>,
    tokio_task_aliases: HashMap<String, bool>,
    spawn_blocking_aliases: HashMap<String, bool>,
    glob_std_fs: bool,
    glob_std_thread: bool,
    glob_std_net: bool,
    glob_tokio_task: bool,
}

impl<'a> AsyncBlockingScope<'a> {
    fn with_parent(parent: &'a AsyncBlockingScope<'a>) -> Self {
        Self {
            parent: Some(parent),
            ..Self::default()
        }
    }

    fn lookup_mod(&self, name: &str) -> Option<BlockingModTarget> {
        self.mod_bindings
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|p| p.lookup_mod(name)))
    }

    fn lookup_leaf(&self, name: &str) -> Option<BlockingLeafTarget> {
        self.leaf_bindings
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|p| p.lookup_leaf(name)))
    }

    fn lookup_tokio_root(&self, name: &str) -> Option<bool> {
        self.tokio_root_aliases
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|p| p.lookup_tokio_root(name)))
    }

    fn lookup_tokio_task(&self, name: &str) -> Option<bool> {
        self.tokio_task_aliases
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|p| p.lookup_tokio_task(name)))
    }

    fn lookup_spawn_blocking(&self, name: &str) -> Option<bool> {
        self.spawn_blocking_aliases
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|p| p.lookup_spawn_blocking(name)))
    }

    fn any_in_chain(&self, pred: fn(&Self) -> bool) -> bool {
        pred(self) || self.parent.is_some_and(|p| p.any_in_chain(pred))
    }
}

fn block_has_local_use(block: &Block) -> bool {
    block
        .stmts
        .iter()
        .any(|s| matches!(s, Stmt::Item(Item::Use(_) | Item::Fn(_))))
}

const STD_FS_GLOB_SYMBOLS: &[&str] = &[
    "File",
    "OpenOptions",
    "canonicalize",
    "copy",
    "create_dir",
    "create_dir_all",
    "exists",
    "hard_link",
    "metadata",
    "read",
    "read_dir",
    "read_link",
    "read_to_string",
    "remove_dir",
    "remove_dir_all",
    "remove_file",
    "rename",
    "set_permissions",
    "symlink_metadata",
    "write",
];

fn bind_async_blocking_import(full_path: &[String], alias: &str, out: &mut AsyncBlockingScope<'_>) {
    let is_tokio_root = full_path.len() == 1 && full_path[0] == "tokio";
    let is_tokio_task = full_path.len() == 2 && full_path[0] == "tokio" && full_path[1] == "task";
    let is_tokio_spawn_blocking = (full_path.len() == 3
        && full_path[0] == "tokio"
        && full_path[1] == "task"
        && full_path[2] == "spawn_blocking")
        || (full_path.len() == 2 && full_path[0] == "tokio" && full_path[1] == "spawn_blocking");

    if is_tokio_root {
        out.tokio_root_aliases.insert(alias.to_owned(), true);
    } else if alias == "tokio" {
        out.tokio_root_aliases.insert(alias.to_owned(), false);
    }
    if is_tokio_task {
        out.tokio_task_aliases.insert(alias.to_owned(), true);
    } else if alias == "task" {
        out.tokio_task_aliases.insert(alias.to_owned(), false);
    }
    if is_tokio_spawn_blocking {
        out.spawn_blocking_aliases.insert(alias.to_owned(), true);
    } else if alias == "spawn_blocking" {
        out.spawn_blocking_aliases.insert(alias.to_owned(), false);
    }

    if full_path.len() == 2 {
        if full_path[0] == "std" {
            match full_path[1].as_str() {
                "fs" => {
                    out.mod_bindings
                        .insert(alias.to_owned(), BlockingModTarget::StdFs);
                }
                "thread" => {
                    out.mod_bindings
                        .insert(alias.to_owned(), BlockingModTarget::StdThread);
                }
                "net" => {
                    out.mod_bindings
                        .insert(alias.to_owned(), BlockingModTarget::StdNet);
                }
                _ => {}
            }
        } else if full_path[0] == "tokio"
            && matches!(full_path[1].as_str(), "fs" | "net" | "time" | "task")
        {
            out.mod_bindings
                .insert(alias.to_owned(), BlockingModTarget::NonBlocking);
        }
    } else if full_path.len() == 3 {
        if full_path[0] == "std" {
            if full_path[1] == "fs" {
                out.leaf_bindings
                    .insert(alias.to_owned(), BlockingLeafTarget::StdFs);
            } else if full_path[1] == "thread" && full_path[2] == "sleep" {
                out.leaf_bindings
                    .insert(alias.to_owned(), BlockingLeafTarget::StdThreadSleep);
            } else if full_path[1] == "net" && full_path[2].starts_with("Tcp") {
                out.leaf_bindings
                    .insert(alias.to_owned(), BlockingLeafTarget::StdNetTcp);
            }
        } else if full_path[0] == "tokio" {
            out.leaf_bindings
                .insert(alias.to_owned(), BlockingLeafTarget::NonBlocking);
        }
    }
}

fn walk_async_blocking_use(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    out: &mut AsyncBlockingScope<'_>,
) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            walk_async_blocking_use(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_async_blocking_use(item, prefix, out);
            }
        }
        UseTree::Name(n) => {
            let leaf = n.ident.to_string();
            if leaf == "self" {
                if let Some(alias) = prefix.last() {
                    bind_async_blocking_import(prefix, alias, out);
                }
            } else {
                prefix.push(leaf);
                if let Some(alias) = prefix.last() {
                    bind_async_blocking_import(prefix, alias, out);
                }
                prefix.pop();
            }
        }
        UseTree::Rename(r) => {
            if r.rename == "_" {
                return;
            }
            let orig = r.ident.to_string();
            let alias = r.rename.to_string();
            if orig == "self" {
                bind_async_blocking_import(prefix, &alias, out);
            } else {
                prefix.push(orig);
                bind_async_blocking_import(prefix, &alias, out);
                prefix.pop();
            }
        }
        UseTree::Glob(_) => {
            if prefix.len() == 2 && prefix[0] == "std" {
                match prefix[1].as_str() {
                    "fs" => out.glob_std_fs = true,
                    "thread" => out.glob_std_thread = true,
                    "net" => out.glob_std_net = true,
                    _ => {}
                }
            } else if prefix.len() == 2 && prefix[0] == "tokio" && prefix[1] == "task" {
                out.glob_tokio_task = true;
            }
        }
    }
}

fn scope_for_items<'a>(
    items: &[Item],
    skip_cfg_test: bool,
    parent_scope: &'a AsyncBlockingScope<'a>,
) -> AsyncBlockingScope<'a> {
    let mut scope = AsyncBlockingScope::with_parent(parent_scope);
    let mut prefix = Vec::new();
    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Use(u) => walk_async_blocking_use(&u.tree, &mut prefix, &mut scope),
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                if name == "spawn_blocking" || scope.lookup_spawn_blocking(&name) == Some(true) {
                    scope.spawn_blocking_aliases.insert(name, false);
                }
            }
            _ => {}
        }
    }
    scope
}

fn scope_for_block<'a>(block: &Block, outer: &'a AsyncBlockingScope<'a>) -> AsyncBlockingScope<'a> {
    let mut local = AsyncBlockingScope::with_parent(outer);
    let mut prefix = Vec::new();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Item(Item::Use(u)) => walk_async_blocking_use(&u.tree, &mut prefix, &mut local),
            Stmt::Item(Item::Fn(f)) => {
                let name = f.sig.ident.to_string();
                if name == "spawn_blocking" || local.lookup_spawn_blocking(&name) == Some(true) {
                    local.spawn_blocking_aliases.insert(name, false);
                }
            }
            _ => {}
        }
    }
    local
}

#[derive(Default)]
struct BlockingSignals {
    std_fs: bool,
    std_thread_sleep: bool,
    std_net_tcp: bool,
}

fn check_blocking_path(
    path: &Path,
    is_call_callee: bool,
    scope: &AsyncBlockingScope<'_>,
    sig: &mut BlockingSignals,
) {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if segs.is_empty() {
        return;
    }
    if segs.len() >= 3 && segs[0] == "std" {
        if segs[1] == "fs" {
            sig.std_fs = true;
            return;
        }
        if segs[1] == "thread" && segs[2] == "sleep" {
            sig.std_thread_sleep = true;
            return;
        }
        if segs[1] == "net" && segs[2].starts_with("Tcp") {
            sig.std_net_tcp = true;
            return;
        }
    }

    if segs.len() >= 2
        && let Some(mod_target) = scope.lookup_mod(&segs[0])
    {
        match mod_target {
            BlockingModTarget::StdFs => {
                if is_call_callee || segs.len() >= 3 {
                    sig.std_fs = true;
                }
            }
            BlockingModTarget::StdThread => {
                if segs[1] == "sleep" {
                    sig.std_thread_sleep = true;
                }
            }
            BlockingModTarget::StdNet => {
                if segs[1].starts_with("Tcp") {
                    sig.std_net_tcp = true;
                }
            }
            BlockingModTarget::NonBlocking => {}
        }
        return;
    }

    if let Some(leaf_target) = scope.lookup_leaf(&segs[0]) {
        match leaf_target {
            BlockingLeafTarget::StdFs => {
                if is_call_callee || segs.len() >= 2 {
                    sig.std_fs = true;
                }
            }
            BlockingLeafTarget::StdThreadSleep => {
                if is_call_callee {
                    sig.std_thread_sleep = true;
                }
            }
            BlockingLeafTarget::StdNetTcp => {
                if is_call_callee || segs.len() >= 2 {
                    sig.std_net_tcp = true;
                }
            }
            BlockingLeafTarget::NonBlocking => {}
        }
        return;
    }

    if scope.any_in_chain(|s| s.glob_std_thread)
        && is_call_callee
        && segs.len() == 1
        && segs[0] == "sleep"
    {
        sig.std_thread_sleep = true;
    } else if scope.any_in_chain(|s| s.glob_std_net)
        && (is_call_callee || segs.len() >= 2)
        && segs[0].starts_with("Tcp")
    {
        sig.std_net_tcp = true;
    } else if scope.any_in_chain(|s| s.glob_std_fs)
        && (is_call_callee || segs.len() >= 2)
        && STD_FS_GLOB_SYMBOLS.contains(&segs[0].as_str())
    {
        sig.std_fs = true;
    }
}

fn expr_is_spawn_blocking_callee(expr: &Expr, scope: &AsyncBlockingScope<'_>) -> bool {
    match expr {
        Expr::Path(ep) => {
            if ep.qself.is_some() {
                return false;
            }
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            match segs.as_slice() {
                [root, mid, leaf] if mid == "task" && leaf == "spawn_blocking" => {
                    (root == "tokio" && scope.lookup_tokio_root("tokio") != Some(false))
                        || scope.lookup_tokio_root(root) == Some(true)
                }
                [first, leaf] if leaf == "spawn_blocking" => {
                    scope.lookup_tokio_task(first) == Some(true)
                        || (first == "tokio" && scope.lookup_tokio_root("tokio") != Some(false))
                        || scope.lookup_tokio_root(first) == Some(true)
                }
                [leaf] => match scope.lookup_spawn_blocking(leaf) {
                    Some(true) => true,
                    Some(false) => false,
                    None => leaf == "spawn_blocking" && scope.any_in_chain(|s| s.glob_tokio_task),
                },
                _ => false,
            }
        }
        Expr::Paren(p) => expr_is_spawn_blocking_callee(&p.expr, scope),
        Expr::Group(g) => expr_is_spawn_blocking_callee(&g.expr, scope),
        _ => false,
    }
}
