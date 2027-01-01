//! الاختبارات الذاتية لعقود ومسابر تدريبات المستوى 20 (`ex-20-network-edge`).

mod ast_bypasses;
mod behavioral_bypasses;
pub(crate) mod fixtures;
mod probe_checks;
pub(crate) mod probes;

use std::borrow::Cow;

use ex_guard_kit::BypassCase;

pub(crate) fn negative_ast_cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    ast_bypasses::negative_ast_cases()
}

pub(crate) fn mutator_bypass_cases() -> Vec<BypassCase> {
    ast_bypasses::mutator_bypass_cases()
}

pub(crate) fn assert_extra_self_checks() {
    ast_bypasses::assert_positive_contract_checks();
    behavioral_bypasses::assert_all();
    probe_checks::assert_all();
}
