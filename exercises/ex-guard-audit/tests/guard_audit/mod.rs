mod ast_audit;
mod cli_and_regressions;
mod ffi_audit_hardening;
mod hardening_regressions;
mod hygiene;
mod level11_guards;
mod mac_verifier_hardening;
mod symbol_index;
mod unified_walker;
mod wave10c_regressions;
mod wave21_audit_hardening;
mod wave3a_regressions;
mod wave6a_regressions;
mod wave8b_regressions;
mod wave9d_regressions;

pub fn run_all() {
    ast_audit::run();
    cli_and_regressions::run();
    ffi_audit_hardening::run();
    hardening_regressions::run();
    level11_guards::run();
    symbol_index::run();
    unified_walker::run();
    wave3a_regressions::run();
    wave6a_regressions::run();
    wave8b_regressions::run();
    wave9d_regressions::run();
    wave10c_regressions::run();
    wave21_audit_hardening::run();
    mac_verifier_hardening::run();
    hygiene::run();
}
