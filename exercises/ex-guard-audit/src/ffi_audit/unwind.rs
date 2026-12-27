//! فحص حراسة `std::panic::catch_unwind` ومنع تظليلها عبر `use` أو مسارات مزيفة.

use syn::{Expr, Item, Stmt, UseTree};

use super::FileFfiContext;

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
    sh: bool,
) -> bool {
    let (1, Expr::Path(ep)) = (ec.args.len(), unwrap_pg(&ec.func)) else {
        return false;
    };
    if ep.qself.is_some() {
        return false;
    }
    let segs: Vec<&syn::Ident> = ep.path.segments.iter().map(|s| &s.ident).collect();
    match segs.as_slice() {
        [a] if *a == "catch_unwind" && ep.path.leading_colon.is_none() => {
            !sh && !ctx.shadowed_catch_unwind
        }
        [a, b] if *a == "panic" && *b == "catch_unwind" && ep.path.leading_colon.is_none() => {
            !ctx.local_panic_mod
        }
        [a, b, c] if *a == "std" && *b == "panic" && *c == "catch_unwind" => true,
        _ => false,
    }
}

pub(super) fn stmt_shadows_catch_unwind(s: &Stmt) -> bool {
    matches!(s, Stmt::Item(Item::Fn(f)) if f.sig.ident == "catch_unwind")
        || matches!(s, Stmt::Item(Item::Const(c)) if c.ident == "catch_unwind")
        || matches!(s, Stmt::Item(Item::Static(s)) if s.ident == "catch_unwind")
        || matches!(s, Stmt::Item(Item::Use(u)) if use_tree_shadows_catch_unwind(&u.tree))
}
