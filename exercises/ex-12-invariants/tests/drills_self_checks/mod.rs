//! الاختبارات الذاتية لعقود ومسابر تدريبات المستوى 12 (`ex-12-invariants`).

mod ast_bypasses;
mod behavioral_bypasses;
mod probe_checks;

use std::borrow::Cow;

pub(crate) fn negative_ast_cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    ast_bypasses::negative_ast_cases()
}

pub(crate) fn assert_extra_self_checks() {
    ast_bypasses::assert_positive_and_ref_checks();
    behavioral_bypasses::assert_all();
    probe_checks::assert_all();
}
