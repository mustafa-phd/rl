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

#[cfg(feature = "taint")]
fn check_reachability_o1_scaling() {
    use std::fmt::Write as _;

    let mut src = String::with_capacity(16384);
    src.push_str("use inner::aliased_step as step_alias;\n");
    src.push_str(
        "mod inner { pub(super) fn aliased_step(x: usize) -> usize { super::tail_a(x) } }\n",
    );
    for i in 0..250 {
        let _ = writeln!(src, "fn dead_helper_{i}(x: usize) -> usize {{ x + {i} }}");
    }
    src.push_str(
        r#"
        struct Worker;
        impl Worker {
            fn work_step(&self, x: usize) -> usize { step_alias(x) }
            fn unused_method(&self, x: usize) -> usize { dead_helper_0(x) }
            pub fn public_method(&self, x: usize) -> usize { dead_helper_1(x) }
        }
        fn tail_a(x: usize) -> usize { tail_b(x) }
        fn tail_b(x: usize) -> usize { tail_a(x) }
        fn h1(w: &Worker, x: usize) -> usize {
            if false {
                return dead_helper_2(x);
            }
            w.work_step(x)
        }
        pub fn entry(w: &Worker, x: usize) -> usize {
            let _unused = || dead_helper_3(x);
            let _ = w.public_method(x);
            h1(w, x)
        }
        "#,
    );

    let parsed = ex_guard_kit::ParsedSource::parse(&src).expect("parse scaling sample");
    let entry = parsed.fn_body("entry").expect("entry body");
    let helpers = ex_guard_kit::reachable_private_helper_bodies(&parsed, &entry);
    let names: Vec<&str> = helpers.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "h1",
            "Worker::work_step",
            "aliased_step",
            "tail_a",
            "tail_b"
        ],
        "O(1) reachability must preserve deterministic BFS order, resolve use aliases, skip dead branches/public methods, and terminate on mutual recursion"
    );
}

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
    #[cfg(feature = "taint")]
    check_reachability_o1_scaling();
    guard_kit::run_all();
    println!("ex-guard-kit self-tests: all groups passed.");
}
