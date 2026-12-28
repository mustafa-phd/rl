//! كشف تظليل مسارات `std::panic::catch_unwind` عبر `use` و`mod` و`extern crate`.

use ex_ast_core::shared::strip_raw_ident;
use syn::UseTree;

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
