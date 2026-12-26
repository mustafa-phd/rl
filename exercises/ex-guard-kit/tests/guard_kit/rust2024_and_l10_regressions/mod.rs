//! اختبارات انحدار Rust 2024 والمستوى العاشر.

mod l10_provenance_and_reachability;
mod rust2024_and_shared;
mod safety_and_wave5_contracts;

pub fn run() {
    rust2024_and_shared::run();
    l10_provenance_and_reachability::run();
    safety_and_wave5_contracts::run();
}
