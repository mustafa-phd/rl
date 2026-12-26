//! اختبارات تحليل التلوث (`TaintAnalyzer`) والاختيار عديم التفرع والوسائط الملوثة.

mod hardened_cfg_and_zeroize;
mod part3_and_branchless_allowlist;
mod shadowing_and_unified_taint;
mod structured_and_typed_taint;
mod unsafe_tainted_args;

pub fn run() {
    shadowing_and_unified_taint::run();
    structured_and_typed_taint::run();
    part3_and_branchless_allowlist::run();
    hardened_cfg_and_zeroize::run();
    unsafe_tainted_args::run();
}
