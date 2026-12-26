//! وحدات الاختبارات الذاتية لعقود تدريبات `ex-10-nostd-mmio`.

mod drill_01_02_05;
mod drill_03_basic;
mod drill_03_provenance;
mod drill_04_typestate;
mod positive_and_lints;

use std::borrow::Cow;

pub(crate) fn negative_cases() -> Vec<(&'static str, &'static str, Cow<'static, str>)> {
    let mut cases = Vec::new();
    cases.extend(
        drill_01_02_05::CASES
            .iter()
            .map(|&(file, desc, src)| (file, desc, Cow::Borrowed(src))),
    );
    cases.extend(
        drill_03_basic::CASES
            .iter()
            .map(|&(file, desc, src)| (file, desc, Cow::Borrowed(src))),
    );
    cases.extend(
        drill_03_provenance::CASES
            .iter()
            .map(|&(file, desc, src)| (file, desc, Cow::Borrowed(src))),
    );
    cases.extend(drill_04_typestate::cases());
    cases
}

pub(crate) fn assert_positive_and_lint_checks() {
    positive_and_lints::run_all();
}
