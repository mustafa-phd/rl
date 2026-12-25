//! فحص المقارنات قصيرة الدائرة وتدفّق الأسرار والكتابات غير المتطايرة فوق محرّك اجتياز
//! نطاقات موحّد (`ScopedExprWalker`) ومكدس نطاقات خالٍ من النسخ (`ScopeStack`).

mod expr_taint;
mod flow;
mod reachability;
mod reachability_helpers;
mod short_circuit;
mod short_circuit_helpers;
mod value_taint;
mod walker;

pub(super) use flow::{
    block_has_call_with_secret_arg, block_has_call_with_tainted_arg,
    block_has_loop_ptr_call_with_tainted_arg, block_has_non_volatile_write_to_buf,
    block_has_unsafe_call_with_all_tainted_args,
};
pub(super) use reachability::{
    block_contains_reachable_call, block_contains_reachable_call_with_source,
};
pub(super) use short_circuit::{
    has_short_circuit_on_secret_bindings, has_short_circuit_on_tainted_bindings,
    has_short_circuit_on_tainted_bindings_with_source,
};
