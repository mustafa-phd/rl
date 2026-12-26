#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::path::PathBuf;

fn test_recursive_cfg_combinators_and_unique_method_body() {
    // 1) Recursive cfg(...) combinators
    let cfg_test_stripped_cases = [
        "#[cfg(any(test))] fn helper_only_in_test() {}",
        "#[cfg(all(any(test)))] fn helper_only_in_test() {}",
        "#[cfg(not(not(test)))] fn helper_only_in_test() {}",
    ];
    for src in cfg_test_stripped_cases {
        let parsed = ParsedSource::parse(src).expect("valid cfg(test)-equivalent item");
        assert!(
            parsed.fn_body("helper_only_in_test").is_none(),
            "cfg(test)-equivalent item must be stripped: {src}"
        );
    }

    let cfg_not_test_rejected_cases = [
        "#[cfg(not(any(test)))] fn prod_only() {}",
        "#[cfg(not(any(test, unix)))] fn prod_only() {}",
        "#[cfg(not(all(test)))] fn prod_only() {}",
        "#[cfg(not(not(not(test))))] fn prod_only() {}",
    ];
    for src in cfg_not_test_rejected_cases {
        assert!(
            ParsedSource::parse(src).is_err(),
            "cfg(not(test))-equivalent combinator must be rejected: {src}"
        );
    }

    // Legitimate loom shim `cfg(not(all(loom, test)))` must remain allowed
    let loom_shim = ParsedSource::parse("#[cfg(not(all(loom, test)))] fn std_shim() {}").unwrap();
    assert!(loom_shim.fn_body("std_shim").is_some());

    // 2) unique_method_body
    let dup_method_src = ParsedSource::parse(
        r#"
        struct S;
        impl S { fn run(&self) {} }
        impl S { fn run(&self) {} }
        "#,
    )
    .unwrap();
    assert!(
        dup_method_src
            .unique_method_body("test.rs", "S", "run")
            .is_err()
    );
    assert!(
        dup_method_src
            .unique_method_body("test.rs", "S", "missing")
            .is_err()
    );

    let unique_method_src = ParsedSource::parse(
        r#"
        struct S;
        impl S { fn run(&self) {} }
        "#,
    )
    .unwrap();
    assert!(
        unique_method_src
            .unique_method_body("test.rs", "S", "run")
            .is_ok()
    );
}

fn test_verifier_audit_aliases_and_fail_closed_drill_suite() {
    // 3) verifier_audit: alias-aware derives + private sealed mod enforcement
    let aliased_derive_src = r#"
        use std::fmt::Debug as Dbg;
        #[derive(Dbg)]
        pub struct LeakyVerifier {
            secret_key: Vec<u8>,
        }
    "#;
    let alias_findings = audit_verifier_sealing(aliased_derive_src).unwrap();
    assert!(
        alias_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "aliased #[derive(Dbg)] on raw secret struct must be flagged"
    );

    let unsealed_mod_cases = [
        (
            "pub mod sealed",
            r#"
            pub mod sealed { pub trait Sealed {} }
            pub trait TokenVerifier: sealed::Sealed {}
            "#,
        ),
        (
            "pub(crate) mod sealed",
            r#"
            pub(crate) mod sealed { pub trait Sealed {} }
            pub trait TokenVerifier: sealed::Sealed {}
            "#,
        ),
        (
            "bare top-level pub trait Sealed",
            r#"
            pub trait Sealed {}
            pub trait TokenVerifier: Sealed {}
            "#,
        ),
    ];
    for (label, src) in unsealed_mod_cases {
        let findings = audit_verifier_sealing(src).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
            "verifier_audit must reject `{label}`"
        );
    }

    let valid_bare_sealed = r#"
        mod sealed { pub trait Sealed {} }
        use sealed::Sealed;
        pub trait TokenVerifier: Sealed {}
    "#;
    assert!(
        audit_verifier_sealing(valid_bare_sealed)
            .unwrap()
            .is_empty(),
        "private mod sealed + use sealed::Sealed must pass verifier_audit"
    );

    // 4) DrillSuite fails closed on #[cfg(not(test))] even without contracts or parsed_guard
    let tmp_root =
        std::env::temp_dir().join(format!("ex_guard_kit_fail_closed_{}", std::process::id()));
    let drills_dir = tmp_root.join("drills");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&drills_dir).unwrap();
    fs::write(
        drills_dir.join("01_cfg_not_test.rs"),
        "#[cfg(not(test))] pub fn sneaky() {}\npub fn ok() { #[cfg(not(test))] sneaky(); }\n",
    )
    .unwrap();

    let strict_errs = DrillSuite::new("fail_closed_strict", &tmp_root)
        .add_lib_with_driver(
            "01_cfg_not_test.rs",
            "cfg_not_test_strict",
            false,
            "fn main() { cfg_not_test_strict::ok(); }\n",
        )
        .run_collecting_errors();
    assert!(
        !strict_errs.is_empty(),
        "DrillSuite must fail closed on #[cfg(not(test))] even without contracts"
    );

    let opted_in_errs = DrillSuite::new("fail_closed_opt_in", &tmp_root)
        .allow_cfg_not_test_drills()
        .add_lib_with_driver(
            "01_cfg_not_test.rs",
            "cfg_not_test_opt_in",
            false,
            "fn main() { cfg_not_test_opt_in::ok(); }\n",
        )
        .run_collecting_errors();
    assert!(
        opted_in_errs.is_empty(),
        "DrillSuite with allow_cfg_not_test_drills() must allow #[cfg(not(test))]: {opted_in_errs:?}"
    );

    let _ = fs::remove_dir_all(&tmp_root);
}

fn test_non_exhaustive_and_newtype_privacy_guards() {
    // 1) #[non_exhaustive] AST guard (positive, negative, spoofs, decoys)
    let valid_ne = r#"
#[non_exhaustive]
#[derive(Debug)]
pub enum ApiError {
    NotFound,
}

pub mod nested {
    #[non_exhaustive]
    pub struct Config {
        pub retries: u32,
    }
}
"#;
    let parsed = ParsedSource::parse(valid_ne).expect("valid non_exhaustive source");
    assert!(parsed.type_has_non_exhaustive("ApiError"));
    assert!(parsed.type_has_non_exhaustive("Config"));
    assert!(!parsed.type_has_non_exhaustive("MissingType"));
    assert!(
        parsed
            .assert_non_exhaustive("sample.rs", &["ApiError", "Config"])
            .is_ok()
    );

    let ne_bypasses = [
        (
            "removed #[non_exhaustive]",
            "pub enum ApiError { NotFound } pub struct Config { pub retries: u32 }",
        ),
        (
            "commented out #[non_exhaustive]",
            "// #[non_exhaustive]\npub enum ApiError { NotFound } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
        (
            "string literal spoof",
            "const S: &str = \"#[non_exhaustive]\"; pub enum ApiError { NotFound } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
        (
            "cfg_attr(any(), non_exhaustive) spoof",
            "#[cfg_attr(any(), non_exhaustive)] pub enum ApiError { NotFound } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
        (
            "decoy duplicate without #[non_exhaustive]",
            "#[non_exhaustive] pub enum ApiError { NotFound } mod decoy { pub enum ApiError { Bad } } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
    ];
    assert_guard_rejects_bypasses(
        "non_exhaustive",
        |_, src| ParsedSource::parse(src)?.assert_non_exhaustive("ne.rs", &["ApiError", "Config"]),
        &ne_bypasses,
    );

    // 2) Newtype field privacy AST guard
    let valid_newtype = r#"
pub mod tenant_registry {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TenantId(String);
}
"#;
    let parsed_nt = ParsedSource::parse(valid_newtype).expect("valid newtype");
    assert!(parsed_nt.newtype_field_is_private("TenantId"));
    assert!(
        parsed_nt
            .assert_newtype_private("lib.rs", "TenantId")
            .is_ok()
    );

    assert_guard_rejects_bypasses(
        "newtype_private",
        |_, src| ParsedSource::parse(src)?.assert_newtype_private("nt.rs", "TenantId"),
        &[
            ("pub inner field", "pub struct TenantId(pub String);"),
            (
                "pub(crate) inner field",
                "pub struct TenantId(pub(crate) String);",
            ),
            (
                "pub(super) inner field",
                "mod m { pub struct TenantId(pub(super) String); }",
            ),
            ("multi-field tuple", "pub struct TenantId(String, u32);"),
            ("named struct", "pub struct TenantId { inner: String }"),
            ("unit struct", "pub struct TenantId;"),
            (
                "decoy duplicate with pub field",
                "mod a { pub struct TenantId(String); } mod b { pub struct TenantId(pub String); }",
            ),
        ],
    );
}

fn test_streaming_budget_reader_guards() {
    use ex_guard_kit::{
        ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress, StreamingViolation,
    };
    use std::io::{self, BufRead, Read, Write};
    // 3) StreamingBudgetReader: compliant O(1) streaming passes
    let progress = StreamingProgress::new();
    let mut reader = StreamingBudgetReader::from_record_generator(400, 128, |i| {
        format!("ALERT: record-{i:04}-payload-0123456789abcdef\n")
    })
    .with_max_lead_bytes(1024, progress.clone());
    let mut writer = ProgressTrackingWriter::new(Vec::<u8>::new(), progress);

    let mut line = String::new();
    let mut count = 0usize;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("streaming read_line ok");
        if n == 0 {
            break;
        }
        writer.write_all(line.as_bytes()).expect("write ok");
        count += 1;
    }
    writer.flush().expect("flush ok");
    assert_eq!(count, 400);
    assert!(writer.is_flushed());
    assert!(reader.check_streaming_compliant().is_ok());
    let stats = reader.stats();
    assert!(stats.total_bytes_read > 10_000);
    assert!(stats.peak_lead_bytes <= 1024);
    assert!(!stats.read_to_end_called);

    // 4) StreamingBudgetReader: read_to_string fails
    let mut reader_rts = StreamingBudgetReader::from_bytes(b"ALERT: one\nALERT: two\n", 64);
    let mut all = String::new();
    assert!(reader_rts.read_to_string(&mut all).is_err());
    assert_eq!(
        reader_rts.stats().violation,
        Some(StreamingViolation::ReadToEndCalled {
            method: "read_to_string"
        })
    );
    assert!(reader_rts.check_streaming_compliant().is_err());

    // 5) StreamingBudgetReader: read_to_end fails
    let mut reader_rte = StreamingBudgetReader::from_bytes(b"ALERT: one\n", 64);
    let mut raw = Vec::new();
    assert!(reader_rte.read_to_end(&mut raw).is_err());
    assert_eq!(
        reader_rte.stats().violation,
        Some(StreamingViolation::ReadToEndCalled {
            method: "read_to_end"
        })
    );
    assert!(reader_rte.check_streaming_compliant().is_err());

    // 6) StreamingBudgetReader: buffering all lines via lines().collect() before writing fails
    let bad_progress = StreamingProgress::new();
    let reader_collect = StreamingBudgetReader::from_record_generator(200, 128, |i| {
        format!("ALERT: record-{i:04}-payload-0123456789abcdef\n")
    })
    .with_max_lead_bytes(1024, bad_progress);
    let collected: io::Result<Vec<String>> = reader_collect.lines().collect();
    assert!(
        collected.is_err(),
        "collecting entire stream into Vec before producing output must exceed lead budget"
    );
}

fn test_parsed_source_thread_local_cache_hits() {
    // 1) اختبار ذاكرة التخبئة المحلية للخيط في ParsedSource:
    //    استدعاء parse_cached / parse_cached_or_panic مرات متعددة لنفس المصدر يزيد العداد مرة واحدة فقط.
    let unique_src = r#"
pub struct CacheProbe {
    value: u32,
}
pub fn cache_probe_fn(p: &CacheProbe) -> u32 {
    p.value.wrapping_add(7)
}
"#;
    let before = ParsedSource::__parse_call_count();
    let p1 = ParsedSource::parse_cached(unique_src).expect("cached parse #1");
    let after_first = ParsedSource::__parse_call_count();
    assert_eq!(
        after_first - before,
        1,
        "first parse_cached miss must increment __parse_call_count by exactly 1"
    );

    let p2 = ParsedSource::parse_cached(unique_src).expect("cached parse #2");
    let p3 = ParsedSource::parse_cached_or_panic(unique_src);
    let after_hits = ParsedSource::__parse_call_count();
    assert_eq!(
        after_hits, after_first,
        "repeated parse_cached / parse_cached_or_panic hits on same thread must not re-parse"
    );
    assert!(std::ptr::eq(p1.file(), p2.file()));
    assert!(std::ptr::eq(p1.file(), p3.file()));
    assert!(p2.fn_body("cache_probe_fn").is_some());

    // اختبار parse_for_test_harness_drill مع #[cfg(not(test))] مقابل رفض parse_cached لها
    let harness_drill_src = r#"
#[cfg(not(test))]
mod stub_dep {
    pub fn helper() -> u8 { 1 }
}
pub fn harness_probe() -> u8 { 7 }
"#;
    assert!(
        ParsedSource::parse_cached(harness_drill_src).is_err(),
        "standard parse_cached must reject #[cfg(not(test))]"
    );
    let harness_before = ParsedSource::__parse_call_count();
    let h1 = ParsedSource::parse_for_test_harness_drill(harness_drill_src)
        .expect("parse_for_test_harness_drill must accept #[cfg(not(test))]");
    assert_eq!(
        ParsedSource::__parse_call_count() - harness_before,
        1,
        "parse_for_test_harness_drill must parse once without touching standard cache"
    );
    assert!(h1.fn_body("harness_probe").is_some());

    // مصدر مختلف يخطئ الذاكرة المخبأة مرة واحدة
    let other_src = "pub fn other_cache_probe() -> u8 { 1 }\n";
    let other_before = ParsedSource::__parse_call_count();
    let _o1 = ParsedSource::parse_cached_or_panic(other_src);
    let _o2 = ParsedSource::parse_cached_or_panic(other_src);
    assert_eq!(
        ParsedSource::__parse_call_count() - other_before,
        1,
        "distinct source must parse exactly once on same thread"
    );
}

fn test_parsed_source_cache_eviction_and_cyclic_aliases() {
    // اختبار الإخلاء الحتمي المحدود لـ PARSED_SOURCE_CACHE عند تجاوز MAX_CACHED_SOURCES (64)
    ParsedSource::__clear_cache();
    assert_eq!(ParsedSource::__cache_len(), 0);
    let cap = ParsedSource::MAX_CACHED_SOURCES;
    assert_eq!(cap, 64);
    let sources: Vec<String> = (0..=cap)
        .map(|i| format!("pub fn bounded_cache_probe_{i}() -> usize {{ {i} }}\n"))
        .collect();

    let fill_before = ParsedSource::__parse_call_count();
    for src in &sources[..cap] {
        let _ = ParsedSource::parse_cached(src).expect("cache fill parse");
    }
    assert_eq!(
        ParsedSource::__cache_len(),
        cap,
        "cache must hold exactly MAX_CACHED_SOURCES entries when filled"
    );
    assert_eq!(
        ParsedSource::__parse_call_count() - fill_before,
        cap as u64,
        "filling cache with distinct sources must parse each once"
    );

    // ضربة على العنصر الأول قبل تجاوز السعة لا تزيد عدّاد التحليل
    let hit_before = ParsedSource::__parse_call_count();
    let _ = ParsedSource::parse_cached(&sources[0]).expect("hit before eviction");
    assert_eq!(
        ParsedSource::__parse_call_count(),
        hit_before,
        "entry 0 must still be cached before capacity overflow"
    );

    // إدراج العنصر رقم 64 يُخلي العنصر الأقدم (0) ويحافظ على الحد الأعلى 64
    let overflow_before = ParsedSource::__parse_call_count();
    let _ = ParsedSource::parse_cached(&sources[cap]).expect("overflow parse");
    assert_eq!(
        ParsedSource::__cache_len(),
        cap,
        "cache size must remain strictly bounded at MAX_CACHED_SOURCES after overflow"
    );
    assert_eq!(
        ParsedSource::__parse_call_count() - overflow_before,
        1,
        "overflow source must parse exactly once"
    );

    // العنصر 1 ما يزال مخبّأً، بينما العنصر 0 أُخليَ ويعيد التحليل
    let check_1_before = ParsedSource::__parse_call_count();
    let _ = ParsedSource::parse_cached(&sources[1]).expect("entry 1 still cached");
    assert_eq!(
        ParsedSource::__parse_call_count(),
        check_1_before,
        "entry 1 must remain cached after only 1 eviction"
    );
    let check_0_before = ParsedSource::__parse_call_count();
    let _ = ParsedSource::parse_cached(&sources[0]).expect("entry 0 re-parse after eviction");
    assert_eq!(
        ParsedSource::__parse_call_count() - check_0_before,
        1,
        "oldest entry 0 must have been evicted and require re-parsing"
    );
    assert_eq!(ParsedSource::__cache_len(), cap);

    // اختبار إنهاء حلقات الأسماء المستعارة الدورية دون تراجع أو دوران لا نهائي
    let cyclic_alias_src = r#"
use crate::b as a;
use crate::c as b;
use crate::a as c;
use core::marker::PhantomData as Pd1;
use Pd1 as Pd2;
use Pd2 as Pd1;

mod m {
    pub struct CyclicMachine<S> {
        _marker: Pd2<S>,
    }
}

pub fn cyclic_ct(x: &[u8], y: &[u8]) -> bool {
    a(x, y)
}
"#;
    let cyclic_parsed = ParsedSource::parse(cyclic_alias_src).expect("cyclic aliases parse");
    assert!(
        !cyclic_parsed.struct_has_derive("CyclicMachine", "NonExistentDerive"),
        "cyclic aliases must terminate cleanly in derive checks"
    );
    let cyclic_body = cyclic_parsed.fn_body("cyclic_ct").expect("cyclic_ct body");
    assert!(
        !cyclic_parsed.fn_has_short_circuit_with_helpers(&cyclic_body, &["x", "y"], &[], &[], &[],),
        "taint short-circuit helper must terminate on cyclic use aliases"
    );
}

fn test_drill_contract_and_suite_baseline_self_checks() {
    // 2) الاختبار الإيجابي والسلبي لـ DrillContract::assert_baseline_bypasses و assert_self_checks
    let strong_contract = DrillContract::new("strong_drill.rs")
        .require_unique_fn("compute")
        .require_fn_calls("compute", &["wrapping_add"]);
    strong_contract.assert_baseline_bypasses();
    strong_contract.assert_self_checks(&[(
        "missing wrapping_add call",
        "pub fn compute(x: u32) -> u32 { x + 1 }",
    )]);

    // عقد ضعيف بلا قواعد موجبة يجب أن يفشل في assert_baseline_bypasses (يقبل fn main() {})
    let weak_contract = DrillContract::new("weak_drill.rs").forbid_call("unwrap");
    let weak_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        weak_contract.assert_baseline_bypasses();
    }));
    assert!(
        weak_panic.is_err(),
        "assert_baseline_bypasses must panic when a weak contract accepts empty/main stubs"
    );

    // 3) الاختبار الإيجابي والسلبي لـ DrillSuite::assert_contract_self_checks
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_suite_self_checks");
    let strong_suite = DrillSuite::new("strong_suite", scratch.path())
        .add_lib_with_driver_contract(
            DrillContract::new("01_sample.rs")
                .require_unique_fn("compute")
                .require_fn_calls("compute", &["wrapping_add"]),
            "sample_01",
            true,
            "fn main() {}\n",
        );
    strong_suite.assert_contract_self_checks(&[(
        "01_sample.rs",
        "missing wrapping_add",
        "pub fn compute(x: u32) -> u32 { x + 1 }",
    )]);

    // مجموعة فارغة بلا عقود يجب أن تذعر
    let empty_suite = DrillSuite::new("empty_suite", scratch.path());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            empty_suite.assert_contract_self_checks(&[]);
        }))
        .is_err(),
        "assert_contract_self_checks must panic when DrillSuite has no registered contracts"
    );

    // اسم ملف غير مسجّل في extra_bypasses يجب أن يذعر
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            strong_suite.assert_contract_self_checks(&[(
                "99_unknown.rs",
                "unknown drill",
                "fn main() {}",
            )]);
        }))
        .is_err(),
        "assert_contract_self_checks must panic on unregistered drill file name"
    );

    // طفرة لا يرفضها العقد يجب أن تذعر
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            strong_suite.assert_contract_self_checks(&[(
                "01_sample.rs",
                "valid source accidentally passed as bypass",
                "pub fn compute(x: u32) -> u32 { x.wrapping_add(1) }",
            )]);
        }))
        .is_err(),
        "assert_contract_self_checks must panic when an extra bypass is not rejected"
    );
}

pub(super) fn run() {
    test_recursive_cfg_combinators_and_unique_method_body();
    test_verifier_audit_aliases_and_fail_closed_drill_suite();
    test_non_exhaustive_and_newtype_privacy_guards();
    test_streaming_budget_reader_guards();
    test_parsed_source_thread_local_cache_hits();
    test_parsed_source_cache_eviction_and_cyclic_aliases();
    test_drill_contract_and_suite_baseline_self_checks();
}
