//! استعلامات شجرة الصياغة المجردة (`syn` 2 AST) بعروض مستعارة خالية من النسخ (`FnBody<'a>`, `ImplQuery<'a>`) ومشّاء `AstWalker`.

pub mod aliases;
pub mod attrs;
#[cfg(feature = "taint")]
mod branchless;
pub mod cfg;
mod expr_helpers;
mod fn_body;
mod generics;
mod impl_query;
pub mod item_walker;
pub(crate) mod item_walker_helpers;
mod macro_index;
pub mod macros;
mod pat_expr;
mod scope;
mod source;
mod source_types;
pub mod symbol_resolver;
#[cfg(feature = "taint")]
pub mod taint;
pub mod walker;
mod walker_queries;
pub(crate) const MAX_ATTR_UNWRAP_DEPTH: usize = 16;
#[rustfmt::skip]
pub use aliases::{alias_resolves_to, collect_alias_candidates, ident_eq, ident_matches_with_aliases, ident_name};
pub use attrs::attrs_may_have_derive_with_aliases;
#[rustfmt::skip]
pub use cfg::{attrs_has_cfg_ident, attrs_has_effective_ident_in_prod, attrs_is_false_in_prod, attrs_is_test_only, visit_prod_items};
#[rustfmt::skip]
pub use expr_helpers::{any_expr_child, any_value_expr_child, expr_is_empty_slice_check, visit_value_expr_children, walk_expr_children};
pub use fn_body::FnBody;
pub use generics::walk_fns_with_enclosing_generics;
pub use impl_query::ImplQuery;
pub use item_walker::{ItemWalkContext, ItemWalkOptions, walk_expanded_items};
pub use macro_index::MacroIndex;
#[rustfmt::skip]
pub use macros::{MacroTokenItem, MacroWalkOptions, UnsafeTokenKind, collect_macro_token_trees, parse_macro_body_with, parse_macro_expr_args, parse_macro_first_expr, parse_macro_stmts, walk_cursor_tokens, walk_macro_cursor_tokens, walk_macro_token_trees, walk_macro_tokens, walk_token_stream_cursor, with_macro_cursor};
#[cfg(feature = "taint")]
use pat_expr::path_ends_with;
use pat_expr::unwrap_transparent_expr;
pub use pat_expr::{collect_pat_idents, pat_binds_ident, type_root_ident, unwrap_transparent_type};
#[rustfmt::skip]
pub use scope::{LexicalScopeStack, RefCellScopeGuard, ScopeGuard, ScopeStack, push_refcell_scope, with_dual_owner_scope, with_owner_scope, with_owner_scope_and_saved};
#[rustfmt::skip]
pub use source::{CallableIndex, CallableKind, CallableRef, FilteredAstView, ParsedBlock, ParsedSource};
#[cfg(feature = "taint")]
#[rustfmt::skip]
pub use taint::{ConstBoolScope, ConstVal, ReachableEvent, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool, bind_pat_const_val_in, block_has_non_volatile_write_to_locals, block_has_non_volatile_write_to_locals_in_source, block_has_non_volatile_write_to_locals_in_source_ignoring_fields, block_has_non_volatile_zero_write_to_locals, block_has_non_volatile_zero_write_to_locals_in_source, block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields, expr_const_bool_in, expr_const_val_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in, has_reachable_short_circuit_on_tainted_bindings_with_source, has_short_circuit_on_tainted_bindings_with_source, iter_chain_repeat_with_closure, pat_matches_const_val, walk_reachable_block, walk_reachable_expr};
#[rustfmt::skip]
pub use crate::shared::{CLOSURE_WRAPPER_CALLEES, UnwrapClosureOptions, unwrap_closure_expr, unwrap_closure_expr_with_options};
#[rustfmt::skip]
pub use walker::{MacroExpandConfig, MacroExpandingWalker, ScopedAstWalker, count_calls_in_block, expand_macro_into_walker};
