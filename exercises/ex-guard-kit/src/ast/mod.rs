//! استعلامات شجرة الصياغة المجردة (`syn` 2 AST) لفحص الثوابت البنيوية في Rust 2024
//! بعروض مستعارة خالية من النسخ (`FnBody<'a>`, `ImplQuery<'a>`) ومشّاء موحّد بوعي السياق (`AstWalker`).

mod aliases;
mod attrs;
mod branchless;
mod cfg;
mod fn_body;
mod generics;
mod impl_query;
pub(crate) mod macros;
mod pat_expr;
mod scope;
mod source;
mod source_types;
mod taint;
pub(crate) mod walker;
mod walker_queries;

pub(crate) const MAX_ATTR_UNWRAP_DEPTH: usize = 16;

pub(crate) use aliases::{alias_resolves_to, collect_alias_candidates};
pub(crate) use attrs::attrs_may_have_derive_with_aliases;
pub use fn_body::FnBody;
pub use impl_query::ImplQuery;
pub use source::{ParsedBlock, ParsedSource};

use aliases::ident_matches_with_aliases;
use pat_expr::{collect_pat_idents, path_ends_with, type_root_ident, unwrap_transparent_expr};
