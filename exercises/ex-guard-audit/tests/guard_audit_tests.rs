//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-audit` (`harness = false`).

#![forbid(unsafe_code)]

mod guard_audit;

fn main() {
    guard_audit::run_all();
    println!("ex-guard-audit self-tests: all groups passed.");
}
