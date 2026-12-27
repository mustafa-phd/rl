//! اختبارات ذاتية لحراس `MMIO` (`verify_volatile_read_write_guard` و`verify_volatile_wait_ready_guard`)
//! ولحراس قابلية الوصول (`contains_reachable_call` / `contains_reachable_call_in_loop`).

mod provenance_and_colocated;
mod reachability_and_closures;
mod read_write_bypasses;
mod value_flow_blocks_and_if;
mod value_flow_match_and_iterators;
mod wait_ready_bypasses;
mod wave16_ast_guard_hardening;
mod wave21_cfg_bypasses;
mod wave5_const_eval_and_aliases;
mod wave7_hardening_and_helpers;

use ex_guard_kit::{
    ParsedSource, assert_guard_rejects_bypasses, verify_volatile_read_write_guard,
    verify_volatile_wait_ready_guard,
};

pub(super) fn assert_rw_bypasses_rejected(cases: &[(&str, &str)]) {
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_read_write_guard(file_label, &parsed)
        },
        cases,
    );
}

pub(super) fn assert_wait_ready_bypasses_rejected(cases: &[(&str, &str)]) {
    assert_guard_rejects_bypasses(
        "src/mmio.rs",
        |file_label, src| {
            let parsed = ParsedSource::parse(src)?;
            verify_volatile_wait_ready_guard(file_label, &parsed)
        },
        cases,
    );
}

pub fn run() {
    read_write_bypasses::run();
    wait_ready_bypasses::run();
    reachability_and_closures::run();
    value_flow_blocks_and_if::run();
    value_flow_match_and_iterators::run();
    provenance_and_colocated::run();
    wave5_const_eval_and_aliases::run();
    wave7_hardening_and_helpers::run();
    wave16_ast_guard_hardening::run();
    wave21_cfg_bypasses::run();
}
