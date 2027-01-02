//! مدقّقات الأمان البنيوية عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر استدعاءات I/O أو النوم المحجوبة (`std::fs::*`, `std::thread::sleep`, `std::net::Tcp*`) داخل `async fn`.
//! - حظر نمط `Option<...>` + `.unwrap_or_default()` داخل `fn build` في بناة آلات الحالة العامة `*Builder<...>`.

mod builder_option;
mod entry;
mod scanner;
pub use builder_option::{TypestateBuilderOptionRule, audit_typestate_builder_option};
pub use entry::{BLOCKING_IN_ASYNC_RULE, audit_blocking_in_async};

use syn::{Attribute, Block, Expr, Item, Path, Stmt, UseTree};

use super::SecurityAuditFinding;
use ex_ast_core::ast::LexicalScopeStack;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::{ident_eq_raw, ident_to_owned, path_is_ident_raw, with_raw_ident};

// ---------------------------------------------------------------------------
// Shared `#[cfg(test)]` predicates for AST passes
// ---------------------------------------------------------------------------

pub(super) fn attrs_have_cfg_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !path_is_ident_raw(attr.path(), "cfg") {
            return false;
        }
        let mut is_test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if path_is_ident_raw(&meta.path, "test") {
                is_test = true;
            } else if path_is_ident_raw(&meta.path, "all") {
                let _ = meta.parse_nested_meta(|inner| {
                    if path_is_ident_raw(&inner.path, "test") {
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

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct AsyncNameFlags {
    mod_target: Option<BlockingModTarget>,
    leaf_target: Option<BlockingLeafTarget>,
    tokio_root: Option<bool>,
    tokio_task: Option<bool>,
    spawn_blocking: Option<bool>,
}

#[derive(Default)]
struct AsyncBlockingScope {
    bindings: LexicalScopeStack<AsyncNameFlags>,
    glob_flags: u8,
}

impl AsyncBlockingScope {
    fn in_scope<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        ex_ast_core::ast::with_owner_scope_and_saved(
            self,
            |s| &mut s.bindings,
            |s| &mut s.glob_flags,
            f,
        )
    }

    fn update_binding(&mut self, alias: &str, f: impl FnOnce(&mut AsyncNameFlags)) {
        let mut flags = self.bindings.lookup_str(alias).unwrap_or_default();
        f(&mut flags);
        self.bindings.bind(alias.to_owned(), flags);
    }

    fn lookup_mod(&self, name: &str) -> Option<BlockingModTarget> {
        self.bindings.lookup_str(name).and_then(|f| f.mod_target)
    }

    fn lookup_leaf(&self, name: &str) -> Option<BlockingLeafTarget> {
        self.bindings.lookup_str(name).and_then(|f| f.leaf_target)
    }

    fn lookup_tokio_root(&self, name: &str) -> Option<bool> {
        self.bindings.lookup_str(name).and_then(|f| f.tokio_root)
    }

    fn lookup_tokio_task(&self, name: &str) -> Option<bool> {
        self.bindings.lookup_str(name).and_then(|f| f.tokio_task)
    }

    fn lookup_spawn_blocking(&self, name: &str) -> Option<bool> {
        self.bindings
            .lookup_str(name)
            .and_then(|f| f.spawn_blocking)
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

    let mut flags = out.bindings.lookup_str(alias).unwrap_or_default();
    let mut changed = false;
    if is_tokio_root {
        flags.tokio_root = Some(true);
        changed = true;
    } else if alias == "tokio" {
        flags.tokio_root = Some(false);
        changed = true;
    }
    if is_tokio_task {
        flags.tokio_task = Some(true);
        changed = true;
    } else if alias == "task" {
        flags.tokio_task = Some(false);
        changed = true;
    }
    if is_tokio_spawn_blocking {
        flags.spawn_blocking = Some(true);
        changed = true;
    } else if alias == "spawn_blocking" {
        flags.spawn_blocking = Some(false);
        changed = true;
    }

    if full_path.len() == 2 {
        if full_path[0] == "std" {
            match full_path[1].as_str() {
                "fs" => {
                    flags.mod_target = Some(BlockingModTarget::StdFs);
                    changed = true;
                }
                "thread" => {
                    flags.mod_target = Some(BlockingModTarget::StdThread);
                    changed = true;
                }
                "net" => {
                    flags.mod_target = Some(BlockingModTarget::StdNet);
                    changed = true;
                }
                _ => {}
            }
        } else if full_path[0] == "tokio"
            && matches!(full_path[1].as_str(), "fs" | "net" | "time" | "task")
        {
            flags.mod_target = Some(BlockingModTarget::NonBlocking);
            changed = true;
        }
    } else if full_path.len() == 3 {
        if full_path[0] == "std" {
            if full_path[1] == "fs" {
                flags.leaf_target = Some(BlockingLeafTarget::StdFs);
                changed = true;
            } else if full_path[1] == "thread" && full_path[2] == "sleep" {
                flags.leaf_target = Some(BlockingLeafTarget::StdThreadSleep);
                changed = true;
            } else if full_path[1] == "net" && full_path[2].starts_with("Tcp") {
                flags.leaf_target = Some(BlockingLeafTarget::StdNetTcp);
                changed = true;
            }
        } else if full_path[0] == "tokio" {
            flags.leaf_target = Some(BlockingLeafTarget::NonBlocking);
            changed = true;
        }
    }
    if changed {
        out.bindings.bind(alias.to_owned(), flags);
    }
}

fn walk_async_blocking_use(tree: &UseTree, prefix: &mut Vec<String>, out: &mut AsyncBlockingScope) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(ident_to_owned(&p.ident));
            walk_async_blocking_use(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_async_blocking_use(item, prefix, out);
            }
        }
        UseTree::Name(n) => {
            if ident_eq_raw(&n.ident, "self") {
                if let Some(alias) = prefix.last() {
                    bind_async_blocking_import(prefix, alias, out);
                }
            } else {
                prefix.push(ident_to_owned(&n.ident));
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
            if ident_eq_raw(&r.ident, "self") {
                with_raw_ident(&r.rename, |alias| {
                    bind_async_blocking_import(prefix, alias, out);
                });
            } else {
                prefix.push(ident_to_owned(&r.ident));
                with_raw_ident(&r.rename, |alias| {
                    bind_async_blocking_import(prefix, alias, out);
                });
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
                with_raw_ident(&f.sig.ident, |name| {
                    if name == "spawn_blocking" || scope.lookup_spawn_blocking(name) == Some(true) {
                        scope.update_binding(name, |flags| flags.spawn_blocking = Some(false));
                    }
                });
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
                with_raw_ident(&f.sig.ident, |name| {
                    if name == "spawn_blocking" || local.lookup_spawn_blocking(name) == Some(true) {
                        local.update_binding(name, |flags| flags.spawn_blocking = Some(false));
                    }
                });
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
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| ident_to_owned(&s.ident))
        .collect();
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
