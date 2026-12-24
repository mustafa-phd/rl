mod ast_audit;
mod ast_basic;
mod ast_types_and_traits;
mod cfg_and_safety;
mod contracts_and_drills;
mod hygiene;
mod lifetime_audit;
mod mmio_guard;
mod taint_and_branchless;

pub fn run_all() {
    ast_audit::run();
    ast_basic::run();
    ast_types_and_traits::run();
    cfg_and_safety::run();
    lifetime_audit::run();
    mmio_guard::run();
    taint_and_branchless::run();
    contracts_and_drills::run();
    hygiene::run();
}
