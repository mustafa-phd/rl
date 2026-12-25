//! استعلامات شجرة الصياغة المجردة (`syn` 2 AST) لفحص الثوابت البنيوية في Rust 2024
//! بعروض مستعارة خالية من النسخ (`FnBody<'a>`, `ImplQuery<'a>`) ومشّاء موحّد بوعي السياق (`AstWalker`).

mod aliases;
mod attrs;
mod branchless;
mod cfg;
mod fn_body;
mod generics;
mod impl_query;
#[doc(hidden)]
pub mod item_walker;
mod item_walker_helpers;
pub(crate) mod macros;
mod pat_expr;
mod scope;
mod source;
mod source_types;
mod taint;
#[doc(hidden)]
pub mod walker;
mod walker_queries;

pub(crate) const MAX_ATTR_UNWRAP_DEPTH: usize = 16;

#[doc(hidden)]
pub use aliases::{alias_resolves_to, collect_alias_candidates};
#[doc(hidden)]
pub use attrs::attrs_may_have_derive_with_aliases;
#[doc(hidden)]
pub use cfg::{attrs_is_false_in_prod, attrs_is_test_only, visit_prod_items};
pub use fn_body::FnBody;
pub use impl_query::ImplQuery;
#[doc(hidden)]
pub use item_walker::{ItemWalkContext, ItemWalkOptions, walk_expanded_items};
pub use source::{FilteredAstView, ParsedBlock, ParsedSource};

use pat_expr::{path_ends_with, type_root_ident, unwrap_transparent_expr};

pub(crate) fn ident_matches_with_aliases(
    ident: &proc_macro2::Ident,
    target: &str,
    aliases: &std::collections::HashMap<String, Vec<String>>,
) -> bool {
    aliases::ident_matches_with_aliases(ident, target, aliases)
}

pub(crate) fn collect_pat_idents(pat: &syn::Pat, out: &mut Vec<String>) {
    pat_expr::collect_pat_idents(pat, out);
}
