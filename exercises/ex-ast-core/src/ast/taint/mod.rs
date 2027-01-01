//! فحص المقارنات قصيرة الدائرة وتدفّق الأسرار والكتابات غير المتطايرة فوق محرّك اجتياز
//! نطاقات موحّد (`ScopedExprWalker`) ومكدس نطاقات خالٍ من النسخ (`ScopeStack`).

mod compiler_fence;
mod const_eval;
mod const_eval_mut;
mod const_pat;
mod diverging_preconds;
mod expr_taint;
mod expr_taint_tables;
mod flow;
mod non_volatile_ptr;
mod non_volatile_ptr_receiver;
mod non_volatile_write;
mod provenance;
mod reachability;
mod reachability_closures;
mod reachability_helpers;
mod reachability_loops;
mod reachability_walk;
mod short_circuit;
mod short_circuit_helpers;
mod short_circuit_policy;
mod value_taint;
mod value_taint_control;
mod walker;
mod zeroize_loop;
mod zeroize_return;

pub(super) use compiler_fence::block_has_unconditional_compiler_fence_seq_cst;
pub use const_eval::{
    ConstBoolScope, binary_rhs_is_dead, bind_const_item_bool, bind_local_const_bool,
    expr_const_bool_in, expr_is_statically_empty_range, expr_is_unconditional_terminator_in,
};
pub use const_pat::{ConstVal, bind_pat_const_val_in, expr_const_val_in, pat_matches_const_val};
pub(super) use diverging_preconds::{
    block_has_only_diverging_preconditions, block_has_only_diverging_preconditions_in_source,
};
pub(super) use flow::{
    block_has_call_with_secret_arg, block_has_call_with_tainted_arg_with_len,
    block_has_unsafe_call_with_all_tainted_args,
    block_has_unsafe_call_with_all_tainted_args_in_source_with_sig,
};
pub(super) use non_volatile_write::{
    block_has_non_volatile_write_to_buf, block_has_non_volatile_write_to_buf_in_source,
};
pub use non_volatile_write::{
    block_has_non_volatile_write_to_locals, block_has_non_volatile_write_to_locals_in_source,
    block_has_non_volatile_write_to_locals_in_source_ignoring_fields,
    block_has_non_volatile_zero_write_to_locals,
    block_has_non_volatile_zero_write_to_locals_in_source,
    block_has_non_volatile_zero_write_to_locals_in_source_ignoring_fields,
};
pub(super) use reachability::{
    block_contains_reachable_call, block_contains_reachable_call_with_source,
};
pub(super) use reachability_loops::block_contains_all_reachable_calls_in_same_loop;
pub use reachability_loops::iter_chain_repeat_with_closure;
pub use reachability_walk::{ReachableEvent, walk_reachable_block, walk_reachable_expr};
pub use short_circuit_policy::{
    has_reachable_short_circuit_on_tainted_bindings_with_source,
    has_short_circuit_on_tainted_bindings_with_source,
};
pub(super) use short_circuit_policy::{
    has_short_circuit_on_secret_bindings, has_short_circuit_on_tainted_bindings,
};
pub(super) use zeroize_loop::block_has_unconditional_volatile_zeroize_in_loop;
