//! مدقّقات الأمان البنيوية عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر استدعاءات I/O أو النوم المحجوبة (`std::fs::*`, `std::thread::sleep`, `std::net::Tcp*`) داخل `async fn`.
//! - حظر نمط `Option<...>` + `.unwrap_or_default()` داخل `fn build` في بناة آلات الحالة العامة `*Builder<...>`.

mod builder_option;
mod entry;
mod scanner;
pub use builder_option::{audit_typestate_builder_option, audit_typestate_builder_option_with_cfg};
pub use entry::audit_blocking_in_async;

use syn::{Attribute, Block, Expr, Item, Path, Stmt, UseTree};

use super::SecurityAuditFinding;
use ex_ast_core::ast::ScopeStack;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};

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
    attrs_have_cfg_test(ex_ast_core::shared::item_attrs(item))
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

const GLOB_STD_FS: u8 = 1 << 0;
const GLOB_STD_THREAD: u8 = 1 << 1;
const GLOB_STD_NET: u8 = 1 << 2;
const GLOB_TOKIO_TASK: u8 = 1 << 3;

#[derive(Default)]
struct AsyncBlockingScope {
    mod_bindings: ScopeStack<BlockingModTarget>,
    leaf_bindings: ScopeStack<BlockingLeafTarget>,
    tokio_root_aliases: ScopeStack<bool>,
    tokio_task_aliases: ScopeStack<bool>,
    spawn_blocking_aliases: ScopeStack<bool>,
    glob_flags: u8,
}

impl AsyncBlockingScope {
    fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let mod_mark = self.mod_bindings.enter_scope();
        let leaf_mark = self.leaf_bindings.enter_scope();
        let root_mark = self.tokio_root_aliases.enter_scope();
        let task_mark = self.tokio_task_aliases.enter_scope();
        let spawn_mark = self.spawn_blocking_aliases.enter_scope();
        let prev_globs = self.glob_flags;
        let out = f(self);
        self.mod_bindings.leave_scope(mod_mark);
        self.leaf_bindings.leave_scope(leaf_mark);
        self.tokio_root_aliases.leave_scope(root_mark);
        self.tokio_task_aliases.leave_scope(task_mark);
        self.spawn_blocking_aliases.leave_scope(spawn_mark);
        self.glob_flags = prev_globs;
        out
    }

    fn lookup_mod(&self, name: &str) -> Option<BlockingModTarget> {
        self.mod_bindings.lookup_str(name)
    }

    fn lookup_leaf(&self, name: &str) -> Option<BlockingLeafTarget> {
        self.leaf_bindings.lookup_str(name)
    }

    fn lookup_tokio_root(&self, name: &str) -> Option<bool> {
        self.tokio_root_aliases.lookup_str(name)
    }

    fn lookup_tokio_task(&self, name: &str) -> Option<bool> {
        self.tokio_task_aliases.lookup_str(name)
    }

    fn lookup_spawn_blocking(&self, name: &str) -> Option<bool> {
        self.spawn_blocking_aliases.lookup_str(name)
    }

    fn has_glob(&self, flag: u8) -> bool {
        self.glob_flags & flag != 0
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

fn bind_async_blocking_import(full_path: &[String], alias: &str, out: &mut AsyncBlockingScope) {
    let is_tokio_root = full_path.len() == 1 && full_path[0] == "tokio";
    let is_tokio_task = full_path.len() == 2 && full_path[0] == "tokio" && full_path[1] == "task";
    let is_tokio_spawn_blocking = (full_path.len() == 3
        && full_path[0] == "tokio"
        && full_path[1] == "task"
        && full_path[2] == "spawn_blocking")
        || (full_path.len() == 2 && full_path[0] == "tokio" && full_path[1] == "spawn_blocking");

    if is_tokio_root {
        out.tokio_root_aliases.bind(alias.to_owned(), true);
    } else if alias == "tokio" {
        out.tokio_root_aliases.bind(alias.to_owned(), false);
    }
    if is_tokio_task {
        out.tokio_task_aliases.bind(alias.to_owned(), true);
    } else if alias == "task" {
        out.tokio_task_aliases.bind(alias.to_owned(), false);
    }
    if is_tokio_spawn_blocking {
        out.spawn_blocking_aliases.bind(alias.to_owned(), true);
    } else if alias == "spawn_blocking" {
        out.spawn_blocking_aliases.bind(alias.to_owned(), false);
    }

    if full_path.len() == 2 {
        if full_path[0] == "std" {
            match full_path[1].as_str() {
                "fs" => out
                    .mod_bindings
                    .bind(alias.to_owned(), BlockingModTarget::StdFs),
                "thread" => out
                    .mod_bindings
                    .bind(alias.to_owned(), BlockingModTarget::StdThread),
                "net" => out
                    .mod_bindings
                    .bind(alias.to_owned(), BlockingModTarget::StdNet),
                _ => {}
            }
        } else if full_path[0] == "tokio"
            && matches!(full_path[1].as_str(), "fs" | "net" | "time" | "task")
        {
            out.mod_bindings
                .bind(alias.to_owned(), BlockingModTarget::NonBlocking);
        }
    } else if full_path.len() == 3 {
        if full_path[0] == "std" {
            if full_path[1] == "fs" {
                out.leaf_bindings
                    .bind(alias.to_owned(), BlockingLeafTarget::StdFs);
            } else if full_path[1] == "thread" && full_path[2] == "sleep" {
                out.leaf_bindings
                    .bind(alias.to_owned(), BlockingLeafTarget::StdThreadSleep);
            } else if full_path[1] == "net" && full_path[2].starts_with("Tcp") {
                out.leaf_bindings
                    .bind(alias.to_owned(), BlockingLeafTarget::StdNetTcp);
            }
        } else if full_path[0] == "tokio" {
            out.leaf_bindings
                .bind(alias.to_owned(), BlockingLeafTarget::NonBlocking);
        }
    }
}

fn walk_async_blocking_use(tree: &UseTree, prefix: &mut Vec<String>, out: &mut AsyncBlockingScope) {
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
                    "fs" => out.glob_flags |= GLOB_STD_FS,
                    "thread" => out.glob_flags |= GLOB_STD_THREAD,
                    "net" => out.glob_flags |= GLOB_STD_NET,
                    _ => {}
                }
            } else if prefix.len() == 2 && prefix[0] == "tokio" && prefix[1] == "task" {
                out.glob_flags |= GLOB_TOKIO_TASK;
            }
        }
    }
}

fn populate_scope_for_items(items: &[Item], skip_cfg_test: bool, scope: &mut AsyncBlockingScope) {
    let mut prefix = Vec::new();
    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Use(u) => walk_async_blocking_use(&u.tree, &mut prefix, scope),
            Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                if name == "spawn_blocking" || scope.lookup_spawn_blocking(&name) == Some(true) {
                    scope.spawn_blocking_aliases.bind(name, false);
                }
            }
            _ => {}
        }
    }
}

fn populate_scope_for_block(block: &Block, local: &mut AsyncBlockingScope) {
    let mut prefix = Vec::new();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Item(Item::Use(u)) => walk_async_blocking_use(&u.tree, &mut prefix, local),
            Stmt::Item(Item::Fn(f)) => {
                let name = f.sig.ident.to_string();
                if name == "spawn_blocking" || local.lookup_spawn_blocking(&name) == Some(true) {
                    local.spawn_blocking_aliases.bind(name, false);
                }
            }
            _ => {}
        }
    }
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
    scope: &AsyncBlockingScope,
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
                if is_call_callee || segs.len() >= 3 || segs[1] == "OpenOptions" {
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

    if scope.has_glob(GLOB_STD_THREAD) && is_call_callee && segs.len() == 1 && segs[0] == "sleep" {
        sig.std_thread_sleep = true;
    } else if scope.has_glob(GLOB_STD_NET)
        && (is_call_callee || segs.len() >= 2)
        && segs[0].starts_with("Tcp")
    {
        sig.std_net_tcp = true;
    } else if scope.has_glob(GLOB_STD_FS)
        && (is_call_callee || segs.len() >= 2)
        && STD_FS_GLOB_SYMBOLS.contains(&segs[0].as_str())
    {
        sig.std_fs = true;
    }
}
