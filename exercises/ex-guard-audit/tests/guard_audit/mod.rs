mod ast_audit;
mod audit_bypasses_hardening;
mod audit_cfg_and_macro_regressions;
mod audit_core_regressions;
mod audit_ct_and_zeroize_regressions;
mod audit_ffi_and_taint_regressions;
mod audit_shadow_and_alias_regressions;
mod cli_and_regressions;
mod ffi_audit_hardening;
mod hardening_regressions;
mod hygiene;
mod level11_guards;
mod mac_verifier_hardening;
mod symbol_index;
mod unified_walker;

pub fn run_all() {
    ast_audit::run();
    cli_and_regressions::run();
    ffi_audit_hardening::run();
    hardening_regressions::run();
    level11_guards::run();
    symbol_index::run();
    unified_walker::run();
    audit_core_regressions::run();
    audit_shadow_and_alias_regressions::run();
    audit_ffi_and_taint_regressions::run();
    audit_ct_and_zeroize_regressions::run();
    audit_cfg_and_macro_regressions::run();
    audit_bypasses_hardening::run();
    mac_verifier_hardening::run();
    hygiene::run();
}
