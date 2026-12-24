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

#[derive(Default)]
struct AsyncBlockingImports {
    std_fs: bool,
    tokio_fs: bool,
    std_thread: bool,
}

fn collect_async_blocking_imports(
    items: &[Item],
    skip_cfg_test: bool,
    out: &mut AsyncBlockingImports,
) {
    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Use(u) => walk_async_blocking_use(&u.tree, &mut Vec::new(), out),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_async_blocking_imports(inner, skip_cfg_test, out);
                }
            }
            Item::Fn(f) => {
                for stmt in &f.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        collect_async_blocking_imports(
                            std::slice::from_ref(it),
                            skip_cfg_test,
                            out,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn walk_async_blocking_use(
    tree: &UseTree,
    prefix: &mut Vec<String>,
    out: &mut AsyncBlockingImports,
) {
    match tree {
        UseTree::Path(p) => {
            let seg = p.ident.to_string();
            if prefix.len() == 1 {
                if prefix[0] == "std" && seg == "fs" {
                    out.std_fs = true;
                } else if prefix[0] == "tokio" && seg == "fs" {
                    out.tokio_fs = true;
                } else if prefix[0] == "std" && seg == "thread" {
                    out.std_thread = true;
                }
            }
            prefix.push(seg);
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
            classify_async_blocking_leaf(prefix, &leaf, out);
        }
        UseTree::Rename(r) => {
            if r.rename != "_" {
                let leaf = r.ident.to_string();
                classify_async_blocking_leaf(prefix, &leaf, out);
            }
        }
        UseTree::Glob(_) => {}
    }
}

fn classify_async_blocking_leaf(prefix: &[String], leaf: &str, out: &mut AsyncBlockingImports) {
    if prefix.len() == 1 {
        if prefix[0] == "std" && leaf == "fs" {
            out.std_fs = true;
        } else if prefix[0] == "tokio" && leaf == "fs" {
            out.tokio_fs = true;
        } else if prefix[0] == "std" && leaf == "thread" {
            out.std_thread = true;
        }
    }
}

struct AsyncFnEntry<'a> {
    name: String,
    line: usize,
    block: &'a Block,
}

fn collect_async_fns<'a>(items: &'a [Item], skip_cfg_test: bool, out: &mut Vec<AsyncFnEntry<'a>>) {
    for item in items {
        if skip_cfg_test && item_has_cfg_test(item) {
            continue;
        }
        match item {
            Item::Fn(f) => {
                if f.sig.asyncness.is_some() {
                    out.push(AsyncFnEntry {
                        name: f.sig.ident.to_string(),
                        line: f.sig.ident.span().start().line,
                        block: &f.block,
                    });
                }
                for stmt in &f.block.stmts {
                    if let Stmt::Item(it) = stmt {
                        collect_async_fns(std::slice::from_ref(it), skip_cfg_test, out);
                    }
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        if skip_cfg_test && attrs_have_cfg_test(&m.attrs) {
                            continue;
                        }
                        if m.sig.asyncness.is_some() {
                            out.push(AsyncFnEntry {
                                name: m.sig.ident.to_string(),
                                line: m.sig.ident.span().start().line,
                                block: &m.block,
                            });
                        }
                        for stmt in &m.block.stmts {
                            if let Stmt::Item(it) = stmt {
                                collect_async_fns(std::slice::from_ref(it), skip_cfg_test, out);
                            }
                        }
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
                        if m.sig.asyncness.is_some() {
                            out.push(AsyncFnEntry {
                                name: m.sig.ident.to_string(),
                                line: m.sig.ident.span().start().line,
                                block: blk,
                            });
                        }
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_async_fns(inner, skip_cfg_test, out);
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
    imported_fs_call: bool,
    imported_thread_sleep: bool,
}

fn check_blocking_path(path: &Path, is_call_callee: bool, sig: &mut BlockingSignals) {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if segs.len() >= 3 && segs[0] == "std" && segs[1] == "fs" {
        sig.std_fs = true;
    } else if segs.len() >= 3 && segs[0] == "std" && segs[1] == "thread" && segs[2] == "sleep" {
        sig.std_thread_sleep = true;
    } else if segs.len() >= 3 && segs[0] == "std" && segs[1] == "net" && segs[2].starts_with("Tcp")
    {
        sig.std_net_tcp = true;
    }

    if is_call_callee && segs.len() == 2 {
        if segs[0] == "fs"
            && segs[1]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        {
            sig.imported_fs_call = true;
        } else if segs[0] == "thread" && segs[1] == "sleep" {
            sig.imported_thread_sleep = true;
        }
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

fn scan_blocking_block(block: &Block, sig: &mut BlockingSignals) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    scan_blocking_expr(&init.expr, sig);
                    if let Some((_, div)) = &init.diverge {
                        scan_blocking_expr(div, sig);
                    }
                }
            }
            Stmt::Expr(e, _) => scan_blocking_expr(e, sig),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
}

fn scan_blocking_expr(expr: &Expr, sig: &mut BlockingSignals) {
    match expr {
        Expr::Call(c) => {
            if expr_is_spawn_blocking_callee(&c.func) {
                return;
            }
            if let Expr::Path(ep) = c.func.as_ref() {
                check_blocking_path(&ep.path, true, sig);
            }
            scan_blocking_expr(&c.func, sig);
            for arg in &c.args {
                scan_blocking_expr(arg, sig);
            }
        }
        Expr::MethodCall(mc) => {
            scan_blocking_expr(&mc.receiver, sig);
            if mc.method == "spawn_blocking" {
                return;
            }
            for arg in &mc.args {
                scan_blocking_expr(arg, sig);
            }
        }
        Expr::Path(ep) => check_blocking_path(&ep.path, false, sig),
        Expr::Block(b) => scan_blocking_block(&b.block, sig),
        Expr::Async(a) => scan_blocking_block(&a.block, sig),
        Expr::Unsafe(u) => scan_blocking_block(&u.block, sig),
        Expr::If(i) => {
            scan_blocking_expr(&i.cond, sig);
            scan_blocking_block(&i.then_branch, sig);
            if let Some((_, eb)) = &i.else_branch {
                scan_blocking_expr(eb, sig);
            }
        }
        Expr::Match(m) => {
            scan_blocking_expr(&m.expr, sig);
            for arm in &m.arms {
                if let Some((_, g)) = &arm.guard {
                    scan_blocking_expr(g, sig);
                }
                scan_blocking_expr(&arm.body, sig);
            }
        }
        Expr::Loop(l) => scan_blocking_block(&l.body, sig),
        Expr::While(w) => {
            scan_blocking_expr(&w.cond, sig);
            scan_blocking_block(&w.body, sig);
        }
        Expr::ForLoop(f) => {
            scan_blocking_expr(&f.expr, sig);
            scan_blocking_block(&f.body, sig);
        }
        Expr::Closure(cl) => scan_blocking_expr(&cl.body, sig),
        Expr::Binary(b) => {
            scan_blocking_expr(&b.left, sig);
            scan_blocking_expr(&b.right, sig);
        }
        Expr::Unary(u) => scan_blocking_expr(&u.expr, sig),
        Expr::Reference(r) => scan_blocking_expr(&r.expr, sig),
        Expr::Paren(p) => scan_blocking_expr(&p.expr, sig),
        Expr::Group(g) => scan_blocking_expr(&g.expr, sig),
        Expr::Cast(c) => scan_blocking_expr(&c.expr, sig),
        Expr::Try(t) => scan_blocking_expr(&t.expr, sig),
        Expr::Await(a) => scan_blocking_expr(&a.base, sig),
        Expr::Field(f) => scan_blocking_expr(&f.base, sig),
        Expr::Index(ix) => {
            scan_blocking_expr(&ix.expr, sig);
            scan_blocking_expr(&ix.index, sig);
        }
        Expr::Assign(a) => {
            scan_blocking_expr(&a.left, sig);
            scan_blocking_expr(&a.right, sig);
        }
        Expr::Return(r) => {
            if let Some(e) = &r.expr {
                scan_blocking_expr(e, sig);
            }
        }
        Expr::Break(b) => {
            if let Some(e) = &b.expr {
                scan_blocking_expr(e, sig);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elems {
                scan_blocking_expr(e, sig);
            }
        }
        Expr::Array(a) => {
            for e in &a.elems {
                scan_blocking_expr(e, sig);
            }
        }
        Expr::Repeat(r) => {
            scan_blocking_expr(&r.expr, sig);
            scan_blocking_expr(&r.len, sig);
        }
        Expr::Struct(s) => {
            for f in &s.fields {
                scan_blocking_expr(&f.expr, sig);
            }
            if let Some(rest) = &s.rest {
                scan_blocking_expr(rest, sig);
            }
        }
        Expr::Let(l) => scan_blocking_expr(&l.expr, sig),
        Expr::Range(r) => {
            if let Some(s) = &r.start {
                scan_blocking_expr(s, sig);
            }
            if let Some(e) = &r.end {
                scan_blocking_expr(e, sig);
            }
        }
        _ => {}
    }
}

/// يرصد استدعاءات `std::fs::*` و`std::thread::sleep` و`std::net::Tcp*` المحجوبة داخل `async fn`.
#[must_use]
pub fn audit_blocking_in_async(
    parsed: &ParsedSource,
    skip_cfg_test: bool,
) -> Vec<SecurityAuditFinding> {
    let mut imports = AsyncBlockingImports::default();
    collect_async_blocking_imports(&parsed.file().items, skip_cfg_test, &mut imports);
    let uses_std_fs = imports.std_fs && !imports.tokio_fs;
    let uses_std_thread = imports.std_thread;

    let mut async_fns = Vec::new();
    collect_async_fns(&parsed.file().items, skip_cfg_test, &mut async_fns);

    let mut findings = Vec::new();
    for entry in async_fns {
        let mut sig = BlockingSignals::default();
        scan_blocking_block(entry.block, &mut sig);

        for (hit, label) in [
            (sig.std_fs, "std::fs::*"),
            (sig.std_thread_sleep, "std::thread::sleep"),
            (sig.std_net_tcp, "std::net::Tcp*"),
        ] {
            if hit {
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "blocking_in_async",
                    line: entry.line,
                    item_name: entry.name.clone(),
                    detail: format!(
                        "security-drift lint: positive `async fn {}` calls blocking `{label}` directly on the async runtime; use async Tokio I/O (`tokio::fs` / `tokio::time::sleep` / `tokio::net`) or offload via `tokio::task::spawn_blocking`",
                        entry.name
                    ),
                });
            }
        }
        if uses_std_fs && !sig.std_fs && sig.imported_fs_call {
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "blocking_in_async",
                line: entry.line,
                item_name: entry.name.clone(),
                detail: format!(
                    "security-drift lint: positive `async fn {}` calls blocking `std::fs::*` (via imported `fs::*`) directly on the async runtime; use `tokio::fs` or offload via `tokio::task::spawn_blocking`",
                    entry.name
                ),
            });
        }
        if uses_std_thread && !sig.std_thread_sleep && sig.imported_thread_sleep {
            findings.push(SecurityAuditFinding {
                audit: "security",
                kind: "blocking_in_async",
                line: entry.line,
                item_name: entry.name.clone(),
                detail: format!(
                    "security-drift lint: positive `async fn {}` calls blocking `std::thread::sleep` (via imported `thread::sleep`) directly on the async runtime; use `tokio::time::sleep` or offload via `tokio::task::spawn_blocking`",
                    entry.name
                ),
            });
        }
    }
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

    let mut reported: HashSet<String> = HashSet::new();
    let mut findings = Vec::new();

    super::visit_impls_in_items(&parsed.file().items, &mut |imp: &ItemImpl| {
        let Some(builder_name) = last_type_ident(&imp.self_ty) else {
            return;
        };
        let Some(&struct_line) = option_builders.get(&builder_name) else {
            return;
        };
        if reported.contains(&builder_name) {
            return;
        }
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii
                && m.sig.ident == "build"
                && let Some(uod_line) = find_unwrap_or_default_line_in_block(&m.block)
            {
                reported.insert(builder_name.clone());
                findings.push(SecurityAuditFinding {
                    audit: "security",
                    kind: "typestate_builder_option",
                    line: uod_line,
                    item_name: builder_name.clone(),
                    detail: format!(
                        "typestate-builder-option lint: generic typestate builder `{builder_name}` (defined at line {struct_line}) stores fields in `Option<...>` and calls `.unwrap_or_default()` inside `fn build`; carry field values directly in sealed `Set<T>(T)` state types instead of `Option<T>` + `unwrap_or_default()`"
                    ),
                });
                break;
            }
        }
    });

    findings
}
