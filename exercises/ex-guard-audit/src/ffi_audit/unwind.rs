//! فحص حراسة `std::panic::catch_unwind` ومنع تظليلها عبر `use` أو `mod std`/`mod panic` أو مسارات مزيفة.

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
            let next = match state {
                StdPanicPathState::Root if p.ident == "std" => StdPanicPathState::Std,
                StdPanicPathState::Std if p.ident == "panic" => StdPanicPathState::StdPanic,
                _ => StdPanicPathState::Other,
            };
            use_tree_shadows_catch_unwind_state(&p.tree, next)
        }
        UseTree::Name(n) => n.ident == "catch_unwind" && state != StdPanicPathState::StdPanic,
        UseTree::Rename(r) => {
            r.rename == "catch_unwind"
                && !(state == StdPanicPathState::StdPanic && r.ident == "catch_unwind")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_catch_unwind_state(t, state)),
        UseTree::Glob(_) => false,
    }
}

pub(super) fn use_tree_shadows_catch_unwind(tree: &UseTree) -> bool {
    use_tree_shadows_catch_unwind_state(tree, StdPanicPathState::Root)
}

fn use_tree_shadows_panic_state(tree: &UseTree, state: StdPanicPathState) -> bool {
    match tree {
        UseTree::Path(p) => {
            let next = match state {
                StdPanicPathState::Root if p.ident == "std" => StdPanicPathState::Std,
                _ => StdPanicPathState::Other,
            };
            use_tree_shadows_panic_state(&p.tree, next)
        }
        UseTree::Name(n) => n.ident == "panic" && state != StdPanicPathState::Std,
        UseTree::Rename(r) => {
            r.rename == "panic" && !(state == StdPanicPathState::Std && r.ident == "panic")
        }
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_panic_state(t, state)),
        UseTree::Glob(_) => false,
    }
}

pub(super) fn use_tree_shadows_panic(tree: &UseTree) -> bool {
    use_tree_shadows_panic_state(tree, StdPanicPathState::Root)
}

fn use_tree_shadows_std_state(tree: &UseTree, at_root: bool) -> bool {
    match tree {
        UseTree::Path(p) => use_tree_shadows_std_state(&p.tree, false),
        UseTree::Name(n) => !at_root && n.ident == "std",
        UseTree::Rename(r) => r.rename == "std" && !(at_root && r.ident == "std"),
        UseTree::Group(g) => g
            .items
            .iter()
            .any(|t| use_tree_shadows_std_state(t, at_root)),
        UseTree::Glob(_) => false,
    }
}

pub(super) fn use_tree_shadows_std(tree: &UseTree) -> bool {
    use_tree_shadows_std_state(tree, true)
}

pub(super) fn unwrap_pg(mut expr: &Expr) -> &Expr {
    while let Expr::Paren(p) = expr {
        expr = &p.expr;
    }
    if let Expr::Group(g) = expr {
        unwrap_pg(&g.expr)
    } else {
        expr
    }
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
    let segs: Vec<&syn::Ident> = ep.path.segments.iter().map(|s| &s.ident).collect();
    match segs.as_slice() {
        [a] if *a == "catch_unwind" && ep.path.leading_colon.is_none() => {
            !sh.catch_unwind && !ctx.shadowed_catch_unwind && !std_shadowed
        }
        [a, b] if *a == "panic" && *b == "catch_unwind" && ep.path.leading_colon.is_none() => {
            !panic_shadowed && !std_shadowed
        }
        [a, b, c] if *a == "std" && *b == "panic" && *c == "catch_unwind" => {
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
        Stmt::Item(Item::Fn(f)) if f.sig.ident == "catch_unwind" => sh.catch_unwind = true,
        Stmt::Item(Item::Const(c)) if c.ident == "catch_unwind" => sh.catch_unwind = true,
        Stmt::Item(Item::Static(st)) if st.ident == "catch_unwind" => sh.catch_unwind = true,
        Stmt::Item(Item::Mod(m)) => {
            sh.panic |= m.ident == "panic";
            sh.std_mod |= m.ident == "std";
        }
        Stmt::Item(Item::ExternCrate(ec)) => {
            if let Some((_, alias)) = &ec.rename {
                sh.panic |= alias == "panic";
                sh.std_mod |= alias == "std";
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
