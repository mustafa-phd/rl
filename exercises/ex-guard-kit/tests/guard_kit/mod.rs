mod ast_basic;
mod ast_types_and_traits;
mod bypass_combinators;
mod cfg_and_safety;
mod contracts_and_drills;
mod enum_variant_injection;
mod hardening_regressions;
mod hygiene;
mod lifetime_audit;
mod mmio_guard;
mod positional_secret_ct;
mod rust2024_and_l10_regressions;
mod taint_and_branchless;
mod wave3a_regressions;
mod wave6a_regressions;
mod wave8b_regressions;
mod wave9c_regressions;
mod wave9d_regressions;

pub fn run_all() {
    ast_basic::run();
    ast_types_and_traits::run();
    bypass_combinators::run();
    cfg_and_safety::run();
    hardening_regressions::run();
    lifetime_audit::run();
    mmio_guard::run();
    positional_secret_ct::run();
    rust2024_and_l10_regressions::run();
    taint_and_branchless::run();
    wave3a_regressions::run();
    wave6a_regressions::run();
    wave8b_regressions::run();
    wave9c_regressions::run();
    wave9d_regressions::run();
    contracts_and_drills::run();
    enum_variant_injection::run();
    hygiene::run();
}
