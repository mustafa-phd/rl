//! كشف تظليل مسارات `std::panic::catch_unwind` عبر `use` و`mod` و`extern crate`.

use ex_ast_core::index::{GlobAllowPolicy, use_tree_shadows_ident};
use syn::UseTree;

#[derive(Clone, Copy, Default)]
pub(super) struct UnwindShadow {
    pub(super) catch_unwind: bool,
    pub(super) panic: bool,
    pub(super) std_mod: bool,
}

const STD_PANIC_CATCH_UNWIND: &[&[&str]] = &[&["std", "panic", "catch_unwind"]];
const STD_PANIC_GLOB: &[&[&str]] = &[&["std", "panic"]];
const STD_PANIC_PATH: &[&[&str]] = &[&["std", "panic"]];
const STD_GLOB: &[&[&str]] = &[&["std"]];
const STD_ROOT_PATH: &[&[&str]] = &[&["std"]];
const ROOT_GLOB: &[&[&str]] = &[&[]];

pub(super) fn use_tree_shadows_catch_unwind(tree: &UseTree) -> bool {
    use_tree_shadows_ident(
        tree,
        "catch_unwind",
        STD_PANIC_CATCH_UNWIND,
        GlobAllowPolicy::Exact(STD_PANIC_GLOB),
    )
}

pub(super) fn use_tree_shadows_panic(tree: &UseTree) -> bool {
    use_tree_shadows_ident(
        tree,
        "panic",
        STD_PANIC_PATH,
        GlobAllowPolicy::Exact(STD_GLOB),
    )
}

pub(super) fn use_tree_shadows_std(tree: &UseTree) -> bool {
    use_tree_shadows_ident(
        tree,
        "std",
        STD_ROOT_PATH,
        GlobAllowPolicy::Exact(ROOT_GLOB),
    )
}
