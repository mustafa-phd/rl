//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-kit` (`harness = false`).
//!
//! مقسّمة إلى وحدات فرعية متخصصة تحت `tests/guard_kit/`:
//! - `ast_basic`: التحليل النحوي الأساسي لـ Rust 2024 والماكروز والاستدعاءات
//! - `ast_types_and_traits`: خصوصية الهياكل والسمات المغلقة والقيود العامة و`#![no_std]`
//! - `cfg_and_safety`: تطبيع `#[cfg]` و`#[cfg_attr]` ومنطق Kleene وتعليقات `// SAFETY:`
//! - `taint_and_branchless`: محرك التلوث الموحد واختيار عدم التفرع وتدفق الأسرار
//! - `contracts_and_drills`: `DrillSuite` و`DrillContract` وتدقيق الإغلاق وواجهة `ex-guard-audit`
//! - `hygiene`: قيود النظافة البنيوية (حد الأسطر، عدد `Visit`، منع الاستنساخات الساخنة)

#![forbid(unsafe_code)]

mod guard_kit;

fn main() {
    #[cfg(feature = "verifier-audit")]
    {
        let smoke = ex_guard_kit::ParsedSource::parse("pub trait UnsealedSmokeVerifier {}")
            .expect("smoke sample parses");
        assert_eq!(
            ex_guard_kit::audit_parsed_verifiers(&smoke).len(),
            1,
            "audit_parsed_verifiers must flag unsealed *Verifier trait"
        );
    }
    guard_kit::run_all();
    println!("ex-guard-kit self-tests: all groups passed.");
}
