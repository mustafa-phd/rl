mod ast_audit;
mod ast_basic;
mod ast_types_and_traits;
mod cfg_and_safety;
mod contracts_and_drills;
mod hardening_regressions;
mod hygiene;
mod lifetime_audit;
mod mmio_guard;
mod symbol_index;
mod taint_and_branchless;
mod unified_walker;

pub fn run_all() {
    ast_audit::run();
    ast_basic::run();
    ast_types_and_traits::run();
    cfg_and_safety::run();
    hardening_regressions::run();
    lifetime_audit::run();
    mmio_guard::run();
    symbol_index::run();
    taint_and_branchless::run();
    unified_walker::run();
    contracts_and_drills::run();
    hygiene::run();
}
