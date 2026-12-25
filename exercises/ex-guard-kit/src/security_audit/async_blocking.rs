//! مدقّقات الأمان البنيوية عبر `syn` 2 AST (بصفر تطبيقات `syn::visit::Visit` إضافية):
//! - حظر استدعاءات I/O أو النوم المحجوبة (`std::fs::*`, `std::thread::sleep`, `std::net::Tcp*`) داخل `async fn`.
//! - حظر نمط `Option<...>` + `.unwrap_or_default()` داخل `fn build` في بناة آلات الحالة العامة `*Builder<...>`.

use std::collections::{HashMap, HashSet};

use syn::{
    Attribute, Block, Expr, Fields, GenericParam, ImplItem, Item, ItemImpl, Path, PathArguments,
    Stmt, Type, UseTree,
};

use super::{SecurityAuditFinding, last_type_ident};
use crate::ast::ParsedSource;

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
    let attrs = match item {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => return false,
    };
    attrs_have_cfg_test(attrs)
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
    glob_std_fs: bool,
    glob_std_thread: bool,
    glob_std_net: bool,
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

    fn any_in_chain(&self, pred: fn(&Self) -> bool) -> bool {
        pred(self) || self.parent.is_some_and(|p| p.any_in_chain(pred))
    }
}

fn block_has_local_use(block: &Block) -> bool {
    block
        .stmts
        .iter()
        .any(|s| matches!(s, Stmt::Item(Item::Use(_))))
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
        if let Item::Use(u) = item {
            walk_async_blocking_use(&u.tree, &mut prefix, &mut scope);
        }
    }
    scope
}

fn scope_for_block<'a>(block: &Block, outer: &'a AsyncBlockingScope<'a>) -> AsyncBlockingScope<'a> {
    let mut local = AsyncBlockingScope::with_parent(outer);
    let mut prefix = Vec::new();
    for stmt in &block.stmts {
        if let Stmt::Item(Item::Use(u)) = stmt {
            walk_async_blocking_use(&u.tree, &mut prefix, &mut local);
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

fn expr_is_spawn_blocking_callee(expr: &Expr) -> bool {
    match expr {
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "spawn_blocking"),
        Expr::Paren(p) => expr_is_spawn_blocking_callee(&p.expr),
        Expr::Group(g) => expr_is_spawn_blocking_callee(&g.expr),
        _ => false,
    }
}

fn scan_block_blocking(
    block: &Block,
    in_async: bool,
    fn_name: &str,
    scope: &AsyncBlockingScope<'_>,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let active = if block_has_local_use(block) {
        local_scope = scope_for_block(block, scope);
        &local_scope
    } else {
        scope
    };
    scan_block_stmts_blocking(block, in_async, fn_name, active, sig, findings);
}

fn scan_block_stmts_blocking(
    block: &Block,
    in_async: bool,
    fn_name: &str,
    active: &AsyncBlockingScope<'_>,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    scan_expr_blocking(&init.expr, in_async, fn_name, active, sig, findings);
                    if let Some((_, div)) = &init.diverge {
                        scan_expr_blocking(div, in_async, fn_name, active, sig, findings);
                    }
                }
            }
            Stmt::Expr(e, _) => scan_expr_blocking(e, in_async, fn_name, active, sig, findings),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn scan_expr_blocking(
    expr: &Expr,
    in_async: bool,
    fn_name: &str,
    scope: &AsyncBlockingScope<'_>,
    sig: &mut BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    match expr {
        Expr::Async(a) => {
            if in_async {
                scan_block_blocking(&a.block, true, fn_name, scope, sig, findings);
            } else {
                let mut inner_sig = BlockingSignals::default();
                scan_block_blocking(&a.block, true, fn_name, scope, &mut inner_sig, findings);
                emit_blocking_findings(
                    fn_name,
                    a.async_token.span.start().line,
                    &inner_sig,
                    findings,
                );
            }
        }
        Expr::Call(c) => {
            if in_async {
                if expr_is_spawn_blocking_callee(&c.func) {
                    return;
                }
                if let Expr::Path(ep) = c.func.as_ref() {
                    check_blocking_path(&ep.path, true, scope, sig);
                }
            }
            scan_expr_blocking(&c.func, in_async, fn_name, scope, sig, findings);
            for arg in &c.args {
                scan_expr_blocking(arg, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::MethodCall(mc) => {
            scan_expr_blocking(&mc.receiver, in_async, fn_name, scope, sig, findings);
            if in_async && mc.method == "spawn_blocking" {
                return;
            }
            for arg in &mc.args {
                scan_expr_blocking(arg, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Path(ep) if in_async => check_blocking_path(&ep.path, false, scope, sig),
        Expr::Block(b) => scan_block_blocking(&b.block, in_async, fn_name, scope, sig, findings),
        Expr::Unsafe(u) => scan_block_blocking(&u.block, in_async, fn_name, scope, sig, findings),
        Expr::If(i) => {
            scan_expr_blocking(&i.cond, in_async, fn_name, scope, sig, findings);
            scan_block_blocking(&i.then_branch, in_async, fn_name, scope, sig, findings);
            if let Some((_, eb)) = &i.else_branch {
                scan_expr_blocking(eb, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Match(m) => {
            scan_expr_blocking(&m.expr, in_async, fn_name, scope, sig, findings);
            for arm in &m.arms {
                if let Some((_, g)) = &arm.guard {
                    scan_expr_blocking(g, in_async, fn_name, scope, sig, findings);
                }
                scan_expr_blocking(&arm.body, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Loop(l) => scan_block_blocking(&l.body, in_async, fn_name, scope, sig, findings),
        Expr::While(w) => {
            scan_expr_blocking(&w.cond, in_async, fn_name, scope, sig, findings);
            scan_block_blocking(&w.body, in_async, fn_name, scope, sig, findings);
        }
        Expr::ForLoop(f) => {
            scan_expr_blocking(&f.expr, in_async, fn_name, scope, sig, findings);
            scan_block_blocking(&f.body, in_async, fn_name, scope, sig, findings);
        }
        Expr::Closure(cl) => scan_expr_blocking(&cl.body, in_async, fn_name, scope, sig, findings),
        Expr::Binary(b) => {
            scan_expr_blocking(&b.left, in_async, fn_name, scope, sig, findings);
            scan_expr_blocking(&b.right, in_async, fn_name, scope, sig, findings);
        }
        Expr::Unary(u) => scan_expr_blocking(&u.expr, in_async, fn_name, scope, sig, findings),
        Expr::Reference(r) => scan_expr_blocking(&r.expr, in_async, fn_name, scope, sig, findings),
        Expr::Paren(p) => scan_expr_blocking(&p.expr, in_async, fn_name, scope, sig, findings),
        Expr::Group(g) => scan_expr_blocking(&g.expr, in_async, fn_name, scope, sig, findings),
        Expr::Cast(c) => scan_expr_blocking(&c.expr, in_async, fn_name, scope, sig, findings),
        Expr::Try(t) => scan_expr_blocking(&t.expr, in_async, fn_name, scope, sig, findings),
        Expr::Await(a) => scan_expr_blocking(&a.base, in_async, fn_name, scope, sig, findings),
        Expr::Field(f) => scan_expr_blocking(&f.base, in_async, fn_name, scope, sig, findings),
        Expr::Index(ix) => {
            scan_expr_blocking(&ix.expr, in_async, fn_name, scope, sig, findings);
            scan_expr_blocking(&ix.index, in_async, fn_name, scope, sig, findings);
        }
        Expr::Assign(a) => {
            scan_expr_blocking(&a.left, in_async, fn_name, scope, sig, findings);
            scan_expr_blocking(&a.right, in_async, fn_name, scope, sig, findings);
        }
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                scan_expr_blocking(e, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Break(b) => {
            if let Some(e) = &b.expr {
                scan_expr_blocking(e, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elems {
                scan_expr_blocking(e, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Array(a) => {
            for e in &a.elems {
                scan_expr_blocking(e, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Repeat(r) => {
            scan_expr_blocking(&r.expr, in_async, fn_name, scope, sig, findings);
            scan_expr_blocking(&r.len, in_async, fn_name, scope, sig, findings);
        }
        Expr::Struct(s) => {
            for f in &s.fields {
                scan_expr_blocking(&f.expr, in_async, fn_name, scope, sig, findings);
            }
            if let Some(rest) = &s.rest {
                scan_expr_blocking(rest, in_async, fn_name, scope, sig, findings);
            }
        }
        Expr::Let(l) => scan_expr_blocking(&l.expr, in_async, fn_name, scope, sig, findings),
        Expr::Range(r) => {
            if let Some(s) = &r.start {
                scan_expr_blocking(s, in_async, fn_name, scope, sig, findings);
            }
            if let Some(e) = &r.end {
                scan_expr_blocking(e, in_async, fn_name, scope, sig, findings);
            }
        }
        _ => {}
    }
}

fn emit_blocking_findings(
    name: &str,
    line: usize,
    sig: &BlockingSignals,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    for (hit, label) in [
        (sig.std_fs, "std::fs::*"),
        (sig.std_thread_sleep, "std::thread::sleep"),
        (sig.std_net_tcp, "std::net::Tcp*"),
    ] {
        if hit {
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "blocking_in_async",
                line,
                item_name: name.to_owned(),
                detail: format!(
                    "security-drift lint: positive `async fn {name}` calls blocking `{label}` directly on the async runtime; use async Tokio I/O (`tokio::fs` / `tokio::time::sleep` / `tokio::net`) or offload via `tokio::task::spawn_blocking`"
                ),
            });
        }
    }
}

fn audit_fn_body_blocking(
    sig: &syn::Signature,
    block: &Block,
    enclosing_scope: &AsyncBlockingScope<'_>,
    skip_cfg_test: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let fn_scope = if block_has_local_use(block) {
        local_scope = scope_for_block(block, enclosing_scope);
        &local_scope
    } else {
        enclosing_scope
    };
    let name = sig.ident.to_string();
    let is_async = sig.asyncness.is_some();
    let mut signals = BlockingSignals::default();
    scan_block_stmts_blocking(block, is_async, &name, fn_scope, &mut signals, findings);
    if is_async {
        emit_blocking_findings(&name, sig.ident.span().start().line, &signals, findings);
    }
    for stmt in &block.stmts {
        if let Stmt::Item(it) = stmt {
            audit_items_blocking_in_async(
                std::slice::from_ref(it),
                skip_cfg_test,
                fn_scope,
                true,
                findings,
            );
        }
    }
}

fn audit_items_blocking_in_async(
    items: &[Item],
    skip_cfg_test: bool,
    enclosing_scope: &AsyncBlockingScope<'_>,
    inherit_enclosing: bool,
    findings: &mut Vec<SecurityAuditFinding>,
) {
    let local_scope;
    let scope = if inherit_enclosing
        || !items
            .iter()
            .any(|it| !(skip_cfg_test && item_has_cfg_test(it)) && matches!(it, Item::Use(_)))
    {
        enclosing_scope
    } else {
        local_scope = scope_for_items(items, skip_cfg_test, enclosing_scope);
        &local_scope
    };

    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Fn(f) => {
                audit_fn_body_blocking(&f.sig, &f.block, scope, skip_cfg_test, findings);
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        audit_fn_body_blocking(&m.sig, &m.block, scope, skip_cfg_test, findings);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let syn::TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        audit_fn_body_blocking(&m.sig, blk, scope, skip_cfg_test, findings);
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    audit_items_blocking_in_async(inner, skip_cfg_test, scope, false, findings);
                }
            }
            _ => {}
        }
    }
}

/// يرصد استدعاءات `std::fs::*` و`std::thread::sleep` و`std::net::Tcp*` المحجوبة داخل `async fn` وكتل `async`.
#[must_use]
pub fn audit_blocking_in_async(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut findings = Vec::new();
    let root_scope = AsyncBlockingScope::default();
    audit_items_blocking_in_async(
        &parsed.file().items,
        skip_cfg_test,
        &root_scope,
        false,
        &mut findings,
    );
    findings
}

// ---------------------------------------------------------------------------
// 8. Generic `*Builder<...>` with `Option<...>` + `fn build` `.unwrap_or_default()`
// ---------------------------------------------------------------------------

fn type_is_option(ty: &Type) -> bool {
    match ty {
        Type::Group(g) => type_is_option(&g.elem),
        Type::Paren(p) => type_is_option(&p.elem),
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            seg.ident == "Option" && matches!(seg.arguments, PathArguments::AngleBracketed(_))
        }),
        _ => false,
    }
}

fn find_unwrap_or_default_line_in_block(block: &Block) -> Option<usize> {
    for stmt in &block.stmts {
        let hit = match stmt {
            Stmt::Local(l) => l.init.as_ref().and_then(|init| {
                find_unwrap_or_default_line_in_expr(&init.expr).or_else(|| {
                    init.diverge
                        .as_ref()
                        .and_then(|(_, d)| find_unwrap_or_default_line_in_expr(d))
                })
            }),
            Stmt::Expr(e, _) => find_unwrap_or_default_line_in_expr(e),
            Stmt::Item(_) | Stmt::Macro(_) => None,
        };
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn find_unwrap_or_default_line_in_expr(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::MethodCall(mc) => {
            if mc.method == "unwrap_or_default" && mc.args.is_empty() {
                return Some(mc.method.span().start().line);
            }
            find_unwrap_or_default_line_in_expr(&mc.receiver)
                .or_else(|| mc.args.iter().find_map(find_unwrap_or_default_line_in_expr))
        }
        Expr::Call(c) => find_unwrap_or_default_line_in_expr(&c.func)
            .or_else(|| c.args.iter().find_map(find_unwrap_or_default_line_in_expr)),
        Expr::Block(b) => find_unwrap_or_default_line_in_block(&b.block),
        Expr::Async(a) => find_unwrap_or_default_line_in_block(&a.block),
        Expr::Unsafe(u) => find_unwrap_or_default_line_in_block(&u.block),
        Expr::If(i) => find_unwrap_or_default_line_in_expr(&i.cond)
            .or_else(|| find_unwrap_or_default_line_in_block(&i.then_branch))
            .or_else(|| {
                i.else_branch
                    .as_ref()
                    .and_then(|(_, eb)| find_unwrap_or_default_line_in_expr(eb))
            }),
        Expr::Match(m) => find_unwrap_or_default_line_in_expr(&m.expr).or_else(|| {
            m.arms.iter().find_map(|arm| {
                arm.guard
                    .as_ref()
                    .and_then(|(_, g)| find_unwrap_or_default_line_in_expr(g))
                    .or_else(|| find_unwrap_or_default_line_in_expr(&arm.body))
            })
        }),
        Expr::Loop(l) => find_unwrap_or_default_line_in_block(&l.body),
        Expr::While(w) => find_unwrap_or_default_line_in_expr(&w.cond)
            .or_else(|| find_unwrap_or_default_line_in_block(&w.body)),
        Expr::ForLoop(f) => find_unwrap_or_default_line_in_expr(&f.expr)
            .or_else(|| find_unwrap_or_default_line_in_block(&f.body)),
        Expr::Closure(cl) => find_unwrap_or_default_line_in_expr(&cl.body),
        Expr::Binary(b) => find_unwrap_or_default_line_in_expr(&b.left)
            .or_else(|| find_unwrap_or_default_line_in_expr(&b.right)),
        Expr::Unary(u) => find_unwrap_or_default_line_in_expr(&u.expr),
        Expr::Reference(r) => find_unwrap_or_default_line_in_expr(&r.expr),
        Expr::Paren(p) => find_unwrap_or_default_line_in_expr(&p.expr),
        Expr::Group(g) => find_unwrap_or_default_line_in_expr(&g.expr),
        Expr::Cast(c) => find_unwrap_or_default_line_in_expr(&c.expr),
        Expr::Try(t) => find_unwrap_or_default_line_in_expr(&t.expr),
        Expr::Await(a) => find_unwrap_or_default_line_in_expr(&a.base),
        Expr::Field(f) => find_unwrap_or_default_line_in_expr(&f.base),
        Expr::Index(ix) => find_unwrap_or_default_line_in_expr(&ix.expr)
            .or_else(|| find_unwrap_or_default_line_in_expr(&ix.index)),
        Expr::Assign(a) => find_unwrap_or_default_line_in_expr(&a.left)
            .or_else(|| find_unwrap_or_default_line_in_expr(&a.right)),
        Expr::Return(r) => r
            .expr
            .as_ref()
            .and_then(|e| find_unwrap_or_default_line_in_expr(e)),
        Expr::Break(b) => b
            .expr
            .as_ref()
            .and_then(|e| find_unwrap_or_default_line_in_expr(e)),
        Expr::Tuple(t) => t.elems.iter().find_map(find_unwrap_or_default_line_in_expr),
        Expr::Array(a) => a.elems.iter().find_map(find_unwrap_or_default_line_in_expr),
        Expr::Repeat(r) => find_unwrap_or_default_line_in_expr(&r.expr)
            .or_else(|| find_unwrap_or_default_line_in_expr(&r.len)),
        Expr::Struct(s) => s
            .fields
            .iter()
            .find_map(|f| find_unwrap_or_default_line_in_expr(&f.expr))
            .or_else(|| {
                s.rest
                    .as_ref()
                    .and_then(|r| find_unwrap_or_default_line_in_expr(r))
            }),
        Expr::Let(l) => find_unwrap_or_default_line_in_expr(&l.expr),
        _ => None,
    }
}

fn collect_option_builders(items: &[Item], out: &mut HashMap<String, usize>) {
    for item in items {
        match item {
            Item::Struct(st) => {
                let name = st.ident.to_string();
                let has_type_param = st
                    .generics
                    .params
                    .iter()
                    .any(|p| matches!(p, GenericParam::Type(_)));
                if name.ends_with("Builder")
                    && has_type_param
                    && let Fields::Named(named) = &st.fields
                    && named.named.iter().any(|f| type_is_option(&f.ty))
                {
                    out.insert(name, st.ident.span().start().line);
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_option_builders(inner, out);
                }
            }
            Item::Fn(f) => {
                for stmt in &f.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        collect_option_builders(std::slice::from_ref(it), out);
                    }
                }
            }
            _ => {}
        }
    }
}

/// يرصد بناة آلات الحالة العامة `*Builder<...>` التي تخزّن حقولًا في `Option<...>`
/// وتستدعي `.unwrap_or_default()` داخل `fn build`.
#[must_use]
pub fn audit_typestate_builder_option(parsed: &ParsedSource) -> Vec<SecurityAuditFinding> {
    let mut option_builders: HashMap<String, usize> = HashMap::new();
    collect_option_builders(&parsed.file().items, &mut option_builders);
    if option_builders.is_empty() {
        return Vec::new();
    }

    let mut reported: HashSet<&str> = HashSet::new();
    let mut findings = Vec::new();

    super::visit_impls_in_items(&parsed.file().items, &mut |imp: &ItemImpl| {
        let Some(builder_name) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let Some((builder_key, &struct_line)) = option_builders.get_key_value(&builder_name) else {
            return;
        };
        if reported.contains(builder_key.as_str()) {
            return;
        }
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii
                && m.sig.ident == "build"
                && let Some(uod_line) = find_unwrap_or_default_line_in_block(&m.block)
            {
                reported.insert(builder_key.as_str());
                let detail = format!(
                    "typestate-builder-option lint: generic typestate builder `{builder_name}` (defined at line {struct_line}) stores fields in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; carry field values directly in sealed `Set<T>(T)` state types instead of `Option<T>` + `unwrap_or_default()`"
                );
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "typestate_builder_option",
                    line: uod_line,
                    item_name: builder_name,
                    detail,
                });
                break;
            }
        }
    });

    findings
}
