use ex_guard_kit::CompileErrorInFnSpec;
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

fn test_drill_suite_runner_and_raii_cleanup() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_self_test");
    let drills_dir: PathBuf = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    fs::write(
        drills_dir.join("ok_lib.rs"),
        "pub fn add_two(x: u32) -> u32 { x + 2 }\n",
    )
    .unwrap();
    fs::write(
        drills_dir.join("ok_nostd.rs"),
        "#![no_std]\npub fn add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n",
    )
    .unwrap();

    let suite = DrillSuite::new("self_test", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "ok_lib.rs",
            "ok_lib_crate",
            false,
            "fn main() { assert_eq!(ok_lib_crate::add_two(2), 4); }\n",
        )
        .add_custom_contract(DrillContract::new("ok_nostd.rs"), |_, _| Ok(()))
        .with_source_guard(|file, raw| {
            let parsed = ParsedSource::parse(raw)?;
            if file == "ok_nostd.rs" && !parsed.has_inner_attr("#![no_std]") {
                return Err("missing #![no_std]".to_string());
            }
            Ok(())
        });

    let failures = suite.run_collecting_errors();
    assert!(
        failures.is_empty(),
        "DrillSuite self-test failed unexpectedly: {failures:?}"
    );
}

fn test_drill_suite_rejects_empty_main_stub_with_guard_and_driver() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_empty_stub_test");
    let drills_dir: PathBuf = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    fs::write(drills_dir.join("stub_guarded.rs"), "fn main() {}\n").unwrap();
    fs::write(drills_dir.join("stub_driver.rs"), "fn main() {}\n").unwrap();

    // 1) رفض القالب الفارغ `fn main() {}` عبر `with_source_guard`
    let guarded_suite = DrillSuite::new("empty_stub_guard", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "stub_guarded.rs",
            "stub_guarded_crate",
            false,
            "fn main() {}\n",
        )
        .with_source_guard(|file, raw| {
            let parsed = ParsedSource::parse(raw)?;
            if file == "stub_guarded.rs" && !parsed.contains_ident("RequiredContract") {
                return Err("missing RequiredContract".to_string());
            }
            Ok(())
        });
    let guarded_failures = guarded_suite.run_collecting_errors();
    assert_eq!(
        guarded_failures.len(),
        1,
        "DrillSuite with with_source_guard must reject empty fn main() {{}} stub"
    );
    assert!(guarded_failures[0].contains("missing RequiredContract"));

    // 2) رفض القالب الفارغ `fn main() {}` عبر `add_lib_with_driver`
    let driver_suite = DrillSuite::new("empty_stub_driver", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "stub_driver.rs",
            "stub_driver_crate",
            true,
            "fn main() { assert_eq!(stub_driver_crate::required_fn(), 42); }\n",
        );
    let driver_failures = driver_suite.run_collecting_errors();
    assert_eq!(
        driver_failures.len(),
        1,
        "DrillSuite with add_lib_with_driver must reject empty fn main() {{}} stub"
    );
}

fn test_has_allow_lint_variants() {
    // 1) has_allow_lint مع allow/expect/cfg_attr المتداخلة وعدم الخلط مع السمات الضيّقة أو reason
    let cfg_attr_samples = [
        ("#![allow(warnings)]\nfn main() {}", "warnings"),
        (
            "#![expect(warnings, reason = \"bypass\")]\nfn main() {}",
            "warnings",
        ),
        (
            "#![allow(rust_2024_compatibility)]\nfn main() {}",
            "rust_2024_compatibility",
        ),
        (
            "#![allow(future_incompatible)]\nfn main() {}",
            "future_incompatible",
        ),
        (
            "#[cfg_attr(all(), allow(warnings))]\nfn main() {}",
            "warnings",
        ),
        (
            "#[cfg_attr(all(), expect(warnings, reason = \"bypass\"))]\nfn main() {}",
            "warnings",
        ),
        (
            "#[cfg_attr(all(), cfg_attr(not(test), allow(unsafe_op_in_unsafe_fn)))]\nunsafe fn f() {}",
            "unsafe_op_in_unsafe_fn",
        ),
        (
            "#[cfg_attr(all(), inline, allow(warnings))]\nfn main() {}",
            "warnings",
        ),
    ];
    for (src, lint) in cfg_attr_samples {
        let parsed = ParsedSource::parse(src).expect("valid lint attr sample");
        assert!(
            parsed.has_allow_lint(lint),
            "has_allow_lint({lint}) must detect: {src}"
        );
    }

    let narrow_and_reason = r#"
#[expect(dead_code, reason = "warnings should not match inside reason string")]
struct TeachingHelper {
    unused: u8,
}
fn main() {}
"#;
    let parsed_narrow = ParsedSource::parse(narrow_and_reason).unwrap();
    assert!(parsed_narrow.has_allow_lint("dead_code"));
    assert!(!parsed_narrow.has_allow_lint("warnings"));
    assert!(!parsed_narrow.has_allow_lint("rust_2024_compatibility"));
    assert!(!parsed_narrow.has_allow_lint("unsafe_op_in_unsafe_fn"));
}

fn test_fn_body_contains_call_in_unsafe_block() {
    // 2) FnBody::contains_call_in_unsafe_block
    let scoped_unsafe_src = r#"
unsafe fn empty_unsafe_then_bare(ptr: *const u16) -> u16 {
    unsafe {}
    ptr.read()
}

unsafe fn valid_method_in_unsafe(ptr: *const u16) -> u16 {
    unsafe { ptr.read() }
}

unsafe fn valid_path_in_unsafe(ptr: *const u16) -> u16 {
    unsafe { core::ptr::read(ptr) }
}

unsafe fn macro_inside_unsafe(ptr: *const u16) -> u16 {
    unsafe {
        let v = dbg!(ptr.read());
        v
    }
}

unsafe fn unsafe_inside_macro(ptr: *const u16) {
    assert_eq!(unsafe { ptr.read() }, 8);
}

unsafe fn bare_call_inside_macro(ptr: *const u16) {
    assert_eq!(ptr.read(), 8);
}

unsafe fn closure_resets_unsafe_scope(ptr: *const u16) {
    unsafe {
        let _f = || ptr.read();
    }
}

unsafe fn nested_fn_resets_unsafe_scope(ptr: *const u16) {
    unsafe {
        fn inner(p: *const u16) -> u16 {
            p.read()
        }
        let _ = (ptr, inner as fn(*const u16) -> u16);
    }
}
"#;
    let ps_unsafe = ParsedSource::parse(scoped_unsafe_src).unwrap();
    assert!(
        !ps_unsafe
            .fn_body("empty_unsafe_then_bare")
            .unwrap()
            .contains_call_in_unsafe_block("read"),
        "empty unsafe {{}} followed by bare ptr.read() must be rejected"
    );
    assert!(
        ps_unsafe
            .fn_body("valid_method_in_unsafe")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        ps_unsafe
            .fn_body("valid_path_in_unsafe")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        ps_unsafe
            .fn_body("macro_inside_unsafe")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        ps_unsafe
            .fn_body("unsafe_inside_macro")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        !ps_unsafe
            .fn_body("bare_call_inside_macro")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        !ps_unsafe
            .fn_body("closure_resets_unsafe_scope")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        !ps_unsafe
            .fn_body("nested_fn_resets_unsafe_scope")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
}

fn test_drill_suite_lint_guard_central_and_macro() {
    // 3) DrillSuite: الحارس المركزي قبل source_guard وقبل rustc + أعلام -F + قبول #[expect(dead_code)]
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_lint_guard");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    for (file_name, src) in [
        (
            "allow_warnings.rs",
            "#![allow(warnings)]\nfn main() { let x = 1; }\n",
        ),
        (
            "expect_warnings.rs",
            "#![expect(warnings, reason = \"hide\")]\nfn main() { let x = 1; }\n",
        ),
        (
            "allow_rust2024.rs",
            "#![allow(rust_2024_compatibility)]\nfn main() {}\n",
        ),
        (
            "cfg_attr_allow_warnings.rs",
            "#[cfg_attr(all(), allow(warnings))]\nfn main() { let x = 1; }\n",
        ),
    ] {
        fs::write(drills_dir.join(file_name), src).unwrap();
        let guard_reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard_reached_clone = std::sync::Arc::clone(&guard_reached);

        let failures = DrillSuite::new("lint_guard_test", scratch.path())
            .with_drills_dir(&drills_dir)
            .add_lib_with_driver(file_name, "lint_guard_crate", false, "fn main() {}\n")
            .with_source_guard(move |_, _| {
                guard_reached_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .run_collecting_errors();

        assert_eq!(
            failures.len(),
            1,
            "DrillSuite must reject blanket lint suppression in `{file_name}`"
        );
        assert!(
            failures[0].contains("انتهاك حارس التحذيرات الشامل"),
            "expected Arabic centralized guard message for `{file_name}`, got: {}",
            failures[0]
        );
        assert!(
            !guard_reached.load(std::sync::atomic::Ordering::SeqCst),
            "centralized blanket lint guard must run BEFORE per-crate source_guard for `{file_name}`"
        );
    }

    // طبقة فحص AST داخل `macro_rules!`: حتى لو حقن ماكرو `#[allow(unsafe_op_in_unsafe_fn)]`
    // يكتشفه حارس التحذيرات الشامل قبل استدعاء rustc (وتبقى `-F unsafe_op_in_unsafe_fn` خط دفاع ثانٍ).
    let macro_bypass_src = r#"
macro_rules! hide_lint {
    ($item:item) => {
        #[allow(unsafe_op_in_unsafe_fn)]
        $item
    };
}

hide_lint! {
    unsafe fn raw_read(p: *const u8) -> u8 {
        p.read()
    }
}

fn main() {
    let v = 7u8;
    assert_eq!(unsafe { raw_read(&raw const v) }, 7);
}
"#;
    fs::write(drills_dir.join("macro_bypass.rs"), macro_bypass_src).unwrap();
    let macro_failures = DrillSuite::new("lint_forbid_layer", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "macro_bypass.rs",
            "macro_bypass_crate",
            false,
            "fn main() {}\n",
        )
        .run_collecting_errors();
    assert_eq!(
        macro_failures.len(),
        1,
        "centralized AST guard must reject macro-emitted allow(unsafe_op_in_unsafe_fn)"
    );
    assert!(
        macro_failures[0].contains("انتهاك حارس التحذيرات الشامل"),
        "expected centralized AST guard failure for macro-emitted allow(unsafe_op_in_unsafe_fn), got: {}",
        macro_failures[0]
    );
}

fn test_drill_suite_forbid_warnings_compiler_layer() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_lint_forbid");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();
    // طبقة المترجم (-F warnings -F forbidden_lint_groups): ترفض rustc أي محاولة لكتم التحذيرات حتى عبر `#[expect(dead_code, ...)]`
    let narrow_forbid_src = r#"
#[expect(dead_code, reason = "حقل تعليمي لتوضيح التخطيط")]
struct TeachingMarker {
    id: u64,
}

pub fn touch() {
    let _m = TeachingMarker { id: 1 };
}
"#;
    fs::write(drills_dir.join("narrow_expect.rs"), narrow_forbid_src).unwrap();
    let narrow_failures = DrillSuite::new("narrow_expect_forbid", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "narrow_expect.rs",
            "narrow_expect_crate",
            false,
            "fn main() { narrow_expect_crate::touch(); }\n",
        )
        .run_collecting_errors();
    assert_eq!(
        narrow_failures.len(),
        1,
        "-F warnings -F forbidden_lint_groups must reject #[expect(dead_code, ...)] at compiler level: {narrow_failures:?}"
    );
    assert!(
        narrow_failures[0].contains("فشل ترجمة التدريب")
            && narrow_failures[0].contains("incompatible with previous forbid"),
        "expected compiler failure from -F warnings -F forbidden_lint_groups, got: {}",
        narrow_failures[0]
    );

    // قبول تدريب Rust 2024 سليم بـ #[repr(C)] وكتلة unsafe { ptr.read() } موثّقة بـ // SAFETY:
    let documented_unsafe_ok = r#"
#[repr(C)]
pub struct Header {
    pub version: u8,
    pub align: u16,
}

pub unsafe fn read_align(ptr: *const Header) -> Option<u16> {
    if ptr.is_null() || !ptr.is_aligned() {
        return None;
    }
    // SAFETY: المؤشر غير صفري ومُحاذى ويشير إلى قيمة مهيّأة.
    let hdr = unsafe { ptr.read() };
    Some(hdr.align)
}
"#;
    fs::write(
        drills_dir.join("documented_unsafe.rs"),
        documented_unsafe_ok,
    )
    .unwrap();
    let doc_ok_failures = DrillSuite::new("doc_unsafe_ok", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "documented_unsafe.rs",
            "documented_unsafe_crate",
            false,
            r#"
fn main() {
    let hdr = documented_unsafe_crate::Header { version: 1, align: 8 };
    assert_eq!(hdr.version, 1);
    assert_eq!(unsafe { documented_unsafe_crate::read_align(&raw const hdr) }, Some(8));
}
"#,
        )
        .with_source_guard(|_, raw| {
            let parsed = ParsedSource::parse(raw)?;
            let body = parsed.unique_fn_body("documented_unsafe.rs", "read_align")?;
            if !body.contains_call_in_unsafe_block("read") {
                return Err("missing read inside unsafe block".to_string());
            }
            check_safety_comments_for_unsafe_blocks(raw)
        })
        .run_collecting_errors();
    assert!(
        doc_ok_failures.is_empty(),
        "valid #[repr(C)] + documented unsafe {{ ptr.read() }} must pass: {doc_ok_failures:?}"
    );
}

fn test_compile_expect_error_in_fn_rejects_decoy_bypass() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_span_e0004");
    let decoy_src = r#"
pub enum FetchSite { SameOrigin, CrossSite, __ExhaustivenessCanary }
pub fn decoy(site: FetchSite) -> u8 {
    match site {
        FetchSite::SameOrigin => 1,
        FetchSite::CrossSite => 2,
    }
}
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    matches!(site, FetchSite::SameOrigin)
}
"#;
    let decoy_err = DrillSuite::compile_expect_error_in_fn(
        scratch.path(),
        CompileErrorInFnSpec {
            name: "decoy_case",
            src: decoy_src,
            args: &["--crate-type=lib"],
            target_fn: "evaluate_mutation_policy",
            code: "E0004",
            sym: "__ExhaustivenessCanary",
            ok_msg: "unexpected success",
        },
    );
    assert!(
        decoy_err.is_err(),
        "compile_expect_error_in_fn must reject E0004 emitted only in decoy()"
    );

    let valid_src = r#"
pub enum FetchSite { SameOrigin, CrossSite, __ExhaustivenessCanary }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => true,
        FetchSite::CrossSite => false,
    }
}
"#;
    let valid_res = DrillSuite::compile_expect_error_in_fn(
        scratch.path(),
        CompileErrorInFnSpec {
            name: "valid_case",
            src: valid_src,
            args: &["--crate-type=lib"],
            target_fn: "evaluate_mutation_policy",
            code: "E0004",
            sym: "__ExhaustivenessCanary",
            ok_msg: "unexpected success",
        },
    );
    assert!(
        valid_res.is_ok(),
        "compile_expect_error_in_fn must accept E0004 inside target fn: {valid_res:?}"
    );
}

pub(super) fn run() {
    test_drill_suite_runner_and_raii_cleanup();
    test_drill_suite_rejects_empty_main_stub_with_guard_and_driver();
    test_has_allow_lint_variants();
    test_fn_body_contains_call_in_unsafe_block();
    test_drill_suite_lint_guard_central_and_macro();
    test_drill_suite_forbid_warnings_compiler_layer();
    test_compile_expect_error_in_fn_rejects_decoy_bypass();
}
