//! اختبارات انحدار شاملة لتشديد `ex-guard-kit`.

#[cfg(feature = "mmio-guard")]
mod provenance_and_reachability;
mod shadowing_and_safety;

pub fn run() {
    #[cfg(feature = "mmio-guard")]
    provenance_and_reachability::run();
    shadowing_and_safety::run();
}
