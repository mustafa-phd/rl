//! فحص حراسة `std::panic::catch_unwind` ومنع تظليلها عبر `use` أو `mod std`/`mod panic` أو مسارات مزيفة.

use ex_ast_core::shared::strip_raw_ident;
use syn::{Expr, Item, Stmt, UseTree};

use super::FileFfiContext;

#[derive(Clone, Copy, Default)]
pub(super) struct UnwindShadow {
    pub(super) catch_unwind: bool,
    pub(super) panic: bool,
    pub(super) std_mod: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StdPanicPathState {
    Root,
    Std,
    StdPanic,
    Other,
}

fn use_tree_shadows_catch_unwind_state(tree: &UseTree, state: StdPanicPathState) -> bool {
    match tree {
        UseTree::Path(p) => {
            let id = strip_raw_ident(&p.ident);
            let next = match state {
                StdPanicPathState::Root if id == "std" => StdPanicPathState::Std,
                StdPanicPathState::Std if id == "panic" => StdPanicPathState::StdPanic,
                _ => StdPanicPathState::Other,
            };
            use_tree_shadows_catch_unwind_state(&p.tree, next)
        }
        UseTree::Name(n) => {
            strip_raw_ident(&n.ident) == "catch_unwind" && state != StdPanicPathState::StdPanic
        }
        UseTree::Rename(r) => {
            strip_raw_ident(&r.rename) == "catch_unwind"
                && !(state == StdPanicPathState::StdPanic
                    && strip_raw_ident(&r.ident) == "catch_unwind")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_catch_unwind_state(t, state)),
        UseTree::Glob(_) => state != StdPanicPathState::StdPanic,
    }
}

pub(super) fn use_tree_shadows_catch_unwind(tree: &UseTree) -> bool {
    use_tree_shadows_catch_unwind_state(tree, StdPanicPathState::Root)
}

fn use_tree_shadows_panic_state(tree: &UseTree, state: StdPanicPathState) -> bool {
    match tree {
        UseTree::Path(p) => {
            let id = strip_raw_ident(&p.ident);
            let next = match state {
                StdPanicPathState::Root if id == "std" => StdPanicPathState::Std,
                _ => StdPanicPathState::Other,
            };
            use_tree_shadows_panic_state(&p.tree, next)
        }
        UseTree::Name(n) => strip_raw_ident(&n.ident) == "panic" && state != StdPanicPathState::Std,
        UseTree::Rename(r) => {
            strip_raw_ident(&r.rename) == "panic"
                && !(state == StdPanicPathState::Std && strip_raw_ident(&r.ident) == "panic")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_panic_state(t, state)),
        UseTree::Glob(_) => state != StdPanicPathState::Std,
    }
}

pub(super) fn use_tree_shadows_panic(tree: &UseTree) -> bool {
    use_tree_shadows_panic_state(tree, StdPanicPathState::Root)
}

fn use_tree_shadows_std_state(tree: &UseTree, at_root: bool) -> bool {
    match tree {
        UseTree::Path(p) => use_tree_shadows_std_state(&p.tree, false),
        UseTree::Name(n) => !at_root && strip_raw_ident(&n.ident) == "std",
        UseTree::Rename(r) => {
            strip_raw_ident(&r.rename) == "std" && !(at_root && strip_raw_ident(&r.ident) == "std")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_std_state(t, at_root)),
        UseTree::Glob(_) => !at_root,
    }
}

pub(super) fn use_tree_shadows_std(tree: &UseTree) -> bool {
    use_tree_shadows_std_state(tree, true)
}

pub(super) use ex_ast_core::shared::unwrap_expr_parens_groups as unwrap_pg;

const RESULT_HELPER_PREFIXES: &[&[&str]] = &[
    &[],
    &["Result"],
    &["result", "Result"],
    &["core", "result", "Result"],
    &["std", "result", "Result"],
];
const OPTION_HELPER_PREFIXES: &[&[&str]] = &[
    &[],
    &["Option"],
    &["option", "Option"],
    &["core", "option", "Option"],
    &["std", "option", "Option"],
];
const PANIC_HELPER_PREFIXES: &[&[&str]] = &[&[], &["panic"], &["std", "panic"], &["core", "panic"]];
const PTR_HELPER_PREFIXES: &[&[&str]] = &[&[], &["ptr"], &["core", "ptr"], &["std", "ptr"]];
const MEM_HELPER_PREFIXES: &[&[&str]] = &[&[], &["mem"], &["core", "mem"], &["std", "mem"]];

pub(super) fn call_is_safe_helper(
    ec: &syn::ExprCall,
    ctx: &FileFfiContext<'_>,
    local_shadows: &[String],
) -> bool {
    let Expr::Path(ep) = unwrap_pg(&ec.func) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let n = strip_raw_ident(&last.ident);
    if ep.path.segments.len() == 1
        && !local_shadows.iter().any(|s| s == &n)
        && ctx.local_infallible_fns.contains(&n)
    {
        return true;
    }
    let prefixes = match n.as_str() {
        "Ok" | "Err" => RESULT_HELPER_PREFIXES,
        "Some" => OPTION_HELPER_PREFIXES,
        "AssertUnwindSafe" => PANIC_HELPER_PREFIXES,
        "null" | "null_mut" => PTR_HELPER_PREFIXES,
        "size_of" | "align_of" => MEM_HELPER_PREFIXES,
        _ => return false,
    };
    ex_ast_core::ast::symbol_resolver::path_matches_canonical(
        ep,
        prefixes,
        &n,
        ctx.parsed,
        local_shadows,
    )
}

pub(super) fn is_genuine_catch_unwind(
    ec: &syn::ExprCall,
    ctx: &FileFfiContext<'_>,
    sh: UnwindShadow,
) -> bool {
    let (1, Expr::Path(ep)) = (ec.args.len(), unwrap_pg(&ec.func)) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let std_shadowed = sh.std_mod || ctx.shadowed_std;
    let panic_shadowed = sh.panic || ctx.shadowed_panic;
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| strip_raw_ident(&s.ident))
        .collect();
    let seg_refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match seg_refs.as_slice() {
        ["catch_unwind"] if ep.path.leading_colon.is_none() => {
            !sh.catch_unwind && !ctx.shadowed_catch_unwind && !std_shadowed
        }
        ["panic", "catch_unwind"] if ep.path.leading_colon.is_none() => {
            !panic_shadowed && !std_shadowed
        }
        ["std", "panic", "catch_unwind"] => {
            if ep.path.leading_colon.is_some() {
                !ctx.extern_std_shadowed
            } else {
                !std_shadowed
            }
        }
        _ => false,
    }
}

pub(super) fn stmt_shadow_update(s: &Stmt, sh: &mut UnwindShadow) -> bool {
    let before = (sh.catch_unwind, sh.panic, sh.std_mod);
    match s {
        Stmt::Item(Item::Fn(f)) if strip_raw_ident(&f.sig.ident) == "catch_unwind" => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Const(c)) if strip_raw_ident(&c.ident) == "catch_unwind" => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Static(st)) if strip_raw_ident(&st.ident) == "catch_unwind" => {
            sh.catch_unwind = true;
        }
        Stmt::Item(Item::Mod(m)) => {
            let mn = strip_raw_ident(&m.ident);
            sh.panic |= mn == "panic";
            sh.std_mod |= mn == "std";
        }
        Stmt::Item(Item::ExternCrate(ec)) => {
            if let Some((_, alias)) = &ec.rename {
                let a = strip_raw_ident(alias);
                sh.panic |= a == "panic";
                sh.std_mod |= a == "std";
            }
        }
        Stmt::Item(Item::Use(u)) => {
            sh.catch_unwind |= use_tree_shadows_catch_unwind(&u.tree);
            sh.panic |= use_tree_shadows_panic(&u.tree);
            sh.std_mod |= use_tree_shadows_std(&u.tree);
        }
        _ => {}
    }
    before != (sh.catch_unwind, sh.panic, sh.std_mod)
}

pub(super) fn stmt_adds_any_shadow(s: &Stmt) -> bool {
    let mut probe = UnwindShadow::default();
    stmt_shadow_update(s, &mut probe)
}
