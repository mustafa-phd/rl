//! اختبارات الأساسيات البنيوية في `ex-guard-kit`.

mod core_primitives;
mod hardened_primitives;
mod structural_and_macros;

pub fn run() {
    core_primitives::run();
    hardened_primitives::run();
    structural_and_macros::run();
}
