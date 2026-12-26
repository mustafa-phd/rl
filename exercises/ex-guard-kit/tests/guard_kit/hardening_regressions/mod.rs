//! اختبارات انحدار شاملة لتشديد `ex-guard-kit`.

mod provenance_and_reachability;
mod shadowing_and_safety;

pub fn run() {
    provenance_and_reachability::run();
    shadowing_and_safety::run();
}
