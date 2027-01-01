#![forbid(unsafe_code)]

#[cfg(feature = "taint")]
#[path = "ast_resolver/ct_eq_bitwise_hardening.rs"]
mod ct_eq_bitwise_hardening;
#[path = "ast_resolver/generic_alias_resolution.rs"]
mod generic_alias_resolution;
#[path = "ast_resolver/macro_walker_and_closure_unwrap.rs"]
mod macro_walker_and_closure_unwrap;
#[path = "ast_resolver/raii_scope_modtable_walker.rs"]
mod raii_scope_modtable_walker;
#[cfg(feature = "quote-display")]
#[path = "ast_resolver/scope_and_generics.rs"]
mod scope_and_generics;
