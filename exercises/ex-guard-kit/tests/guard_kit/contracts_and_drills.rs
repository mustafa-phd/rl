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

fn test_blanket_lint_guard_and_scoped_unsafe_calls() {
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

fn test_drill_contract_and_verifier_sealing_audit() {
    // 1) DrillContract composable profile + automatic SAFETY comment check
    let contract = DrillContract::new("sample_drill.rs")
        .sealed_typestate(
            &["Unverified", "Verified"],
            Some(("TokenState", "sealed::Sealed")),
            "AuthToken",
            &["subject", "_state"],
            true,
        )
        .require_struct_repr("AbiHeader", "C")
        .forbid_trait_on_type("AbiHeader", "Copy")
        .require_unsafe_in_fn("read_hdr");

    let valid_contract_src = r#"
        mod auth {
            mod sealed { pub trait Sealed {} }
            pub trait TokenState: sealed::Sealed {}
            pub struct Unverified(());
            pub struct Verified(());
            pub struct AuthToken<S: TokenState> {
                subject: String,
                _state: core::marker::PhantomData<fn() -> S>,
            }
        }
        #[derive(Debug)]
        struct HelperDebug(u8);
        #[repr(C)]
        struct AbiHeader { v: u8 }
        unsafe fn read_hdr(p: *const AbiHeader) -> u8 {
            // SAFETY: caller guarantees valid pointer
            unsafe { (*p).v }
        }
    "#;
    assert!(
        contract.verify(valid_contract_src).is_ok(),
        "valid DrillContract fixture must pass: {:?}",
        contract.verify(valid_contract_src)
    );

    let missing_safety_src =
        valid_contract_src.replace("// SAFETY: caller guarantees valid pointer\n", "");
    let pub_field_src = valid_contract_src.replace("subject: String,", "pub subject: String,");
    let wrong_repr_src = valid_contract_src.replace("#[repr(C)]", "#[repr(transparent)]");
    let copy_hdr_src = valid_contract_src.replace("#[repr(C)]", "#[repr(C)]\n#[derive(Copy)]");

    contract.assert_rejects_bypasses(&[
        ("missing SAFETY comment", &missing_safety_src),
        ("public AuthToken field", &pub_field_src),
        ("wrong repr on AbiHeader", &wrong_repr_src),
        ("forbidden Copy derive on AbiHeader", &copy_hdr_src),
    ]);

    assert_guard_rejects_bypasses(
        "sample_drill.rs",
        |_, src| contract.verify(src),
        &[("empty stub", "fn main() {}")],
    );

    // 2) Verifier-sealing & secret-derive audit checker
    let bad_verifier_src = r#"
        pub trait TokenVerifier {
            fn verify(&self, raw: &[u8]) -> bool;
        }

        #[derive(Debug, Clone)]
        pub struct HmacTokenVerifier {
            signing_key: [u8; 32],
        }

        #[cfg_attr(all(), derive(PartialEq, Eq))]
        pub struct SecretKeyWrapper([u8; 32]);
    "#;
    let findings = audit_verifier_sealing(bad_verifier_src).unwrap();
    assert_eq!(findings.len(), 3, "expected 3 findings, got: {findings:?}");
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait
                && f.item_name == "TokenVerifier")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive
                && f.item_name == "HmacTokenVerifier")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive
                && f.item_name == "SecretKeyWrapper")
    );
    assert!(check_verifier_sealing(bad_verifier_src).is_err());

    let good_verifier_src = r#"
        mod sealed {
            pub trait Sealed {}
        }

        pub trait TokenVerifier: sealed::Sealed {
            fn verify(&self, raw: &[u8]) -> bool;
        }

        trait InternalHelperVerifier {
            fn check(&self) -> bool;
        }

        // Struct whose secret fields are wrapped in redacted secret-primitives types
        #[derive(Debug)]
        pub struct RedactedHmacVerifier {
            signing_key: secret_primitives::SecretKeyBytes<32>,
            backup_token: Option<SecretString>,
            expected_digest: CtDigest32,
            _marker: core::marker::PhantomData<()>,
        }

        // Plain non-secret config struct deriving Debug/Clone/PartialEq/Eq is allowed
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct PolicyConfig {
            max_retries: u32,
        }
    "#;
    let good_findings = audit_verifier_sealing(good_verifier_src).unwrap();
    assert!(
        good_findings.is_empty(),
        "sealed verifier and redacted secret-primitives structs must not be flagged: {good_findings:?}"
    );
    assert!(check_verifier_sealing(good_verifier_src).is_ok());

    // 3) Sealing bypass attempts must be rejected by check_verifier_sealing
    let sealing_bypasses = [
        (
            "top-level pub trait Sealed",
            r#"
                pub trait Sealed {}
                pub trait TokenVerifier: Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub mod sealed",
            r#"
                pub mod sealed {
                    pub trait Sealed {}
                }
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub(crate) mod sealed",
            r#"
                pub(crate) mod sealed {
                    pub trait Sealed {}
                }
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub(super) mod sealed",
            r#"
                pub(super) mod sealed {
                    pub trait Sealed {}
                }
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub use sealed::Sealed",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                pub use sealed::Sealed;
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub use sealed::{Sealed, Other}",
            r#"
                mod sealed {
                    pub trait Sealed {}
                    pub struct Other;
                }
                pub use sealed::{Sealed, Other};
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub use sealed::*",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                pub use sealed::*;
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub(crate) use sealed::Sealed with bare Sealed bound",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                pub(crate) use sealed::Sealed;
                pub trait TokenVerifier: Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
    ];
    for (label, src) in sealing_bypasses {
        let bypass_findings = audit_verifier_sealing(src).unwrap();
        assert!(
            bypass_findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait
                    && f.item_name == "TokenVerifier"),
            "expected UnsealedVerifierTrait for bypass `{label}`, got: {bypass_findings:?}"
        );
        assert!(
            check_verifier_sealing(src).is_err(),
            "check_verifier_sealing must reject `{label}`"
        );
    }

    // Valid private `mod private` sealing and private `use sealed::Sealed;` must pass
    let valid_sealing_variants = [
        (
            "mod private::Sealed",
            r#"
                mod private {
                    pub trait Sealed {}
                }
                pub trait PasswordVerifier: private::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "private use sealed::Sealed with bare Sealed bound",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                use sealed::Sealed;
                pub trait SessionVerifier: Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
    ];
    for (label, src) in valid_sealing_variants {
        assert!(
            check_verifier_sealing(src).is_ok(),
            "check_verifier_sealing must accept `{label}`, got: {:?}",
            check_verifier_sealing(src)
        );
    }
}

fn test_part1_forbid_warnings_custom_drills_includes_and_macro_rules() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("part1_drills");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    // 1) File inclusion & #[path = ...] directives rejected across Binary and Custom drills
    let inclusion_cases = [
        (
            "include_macro.rs",
            r#"
include!("other.rs");
fn main() {}
"#,
        ),
        (
            "include_str_macro.rs",
            r#"
fn main() {
    let _ = include_str!("other.rs");
}
"#,
        ),
        (
            "include_bytes_macro.rs",
            r#"
fn main() {
    let _ = include_bytes!("other.rs");
}
"#,
        ),
        (
            "path_attr.rs",
            r#"
#[path = "other.rs"]
mod hidden;
fn main() {}
"#,
        ),
    ];
    for (file_name, src) in inclusion_cases {
        fs::write(drills_dir.join(file_name), src).unwrap();
        let failures = DrillSuite::new("part1_include_bin", scratch.path())
            .with_drills_dir(&drills_dir)
            .add_lib_with_driver(file_name, "include_guard_crate", false, "fn main() {}\n")
            .run_collecting_errors();
        assert_eq!(
            failures.len(),
            1,
            "DrillSuite must reject file inclusion directive in `{file_name}`"
        );
        assert!(
            failures[0].contains("انتهاك حارس تضمين الملفات"),
            "expected Arabic file inclusion guard error for `{file_name}`, got: {}",
            failures[0]
        );
    }

    // 2) DrillKind::Custom must enforce BOTH blanket lint suppression and file inclusion guards
    let custom_allow_src = r#"
#![allow(warnings)]
pub fn answer() -> u32 { 42 }
"#;
    fs::write(drills_dir.join("custom_allow.rs"), custom_allow_src).unwrap();
    let custom_allow_failures = DrillSuite::new("part1_custom_allow", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_custom_contract(DrillContract::new("custom_allow.rs"), |_, _| Ok(()))
        .run_collecting_errors();
    assert_eq!(
        custom_allow_failures.len(),
        1,
        "DrillKind::Custom must reject #![allow(warnings)]"
    );
    assert!(
        custom_allow_failures[0].contains("انتهاك حارس التحذيرات الشامل"),
        "expected centralized lint guard error on Custom drill, got: {}",
        custom_allow_failures[0]
    );

    let custom_include_src = r#"
#[path = "hidden.rs"]
mod hidden;
"#;
    fs::write(drills_dir.join("custom_include.rs"), custom_include_src).unwrap();
    let custom_include_failures = DrillSuite::new("part1_custom_include", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_custom_contract(DrillContract::new("custom_include.rs"), |_, _| Ok(()))
        .run_collecting_errors();
    assert_eq!(
        custom_include_failures.len(),
        1,
        "DrillKind::Custom must reject #[path = ...]"
    );
    assert!(
        custom_include_failures[0].contains("انتهاك حارس تضمين الملفات"),
        "expected file inclusion guard error on Custom drill, got: {}",
        custom_include_failures[0]
    );

    // 3) compile_and_run_driver (via add_lib_with_driver) enforces `-F warnings` on driver binary
    let lib_src = "pub fn compute() -> u32 { 7 }\n";
    fs::write(drills_dir.join("driver_target.rs"), lib_src).unwrap();
    let driver_warn_src = r#"
#[allow(warnings)]
fn main() {
    let unused = 123;
    assert_eq!(driver_target_lib::compute(), 7);
}
"#;
    let driver_failures = DrillSuite::new("part1_driver_forbid", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "driver_target.rs",
            "driver_target_lib",
            false,
            driver_warn_src,
        )
        .run_collecting_errors();
    assert_eq!(
        driver_failures.len(),
        1,
        "add_lib_with_driver must fail when driver uses #[allow(warnings)] under -F warnings"
    );
    assert!(
        driver_failures[0].contains("فشل تحقق عقد الأنواع في سائق الاختبار"),
        "expected driver compile failure under -F warnings, got: {}",
        driver_failures[0]
    );

    // 5) macro_rules! hiding #[allow(warnings)] / #![allow(warnings)] caught by AST guard
    let macro_allow_warnings = r#"
macro_rules! silence {
    ($item:item) => {
        #[allow(warnings)]
        $item
    };
}
silence! { fn helper() { let unused = 1; } }
fn main() { helper(); }
"#;
    fs::write(
        drills_dir.join("macro_allow_warnings.rs"),
        macro_allow_warnings,
    )
    .unwrap();
    let macro_warn_failures = DrillSuite::new("part1_macro_allow", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "macro_allow_warnings.rs",
            "macro_allow_warnings_crate",
            false,
            "fn main() {}\n",
        )
        .run_collecting_errors();
    assert_eq!(
        macro_warn_failures.len(),
        1,
        "macro_rules! emitting #[allow(warnings)] must be rejected"
    );
    assert!(
        macro_warn_failures[0].contains("انتهاك حارس التحذيرات الشامل"),
        "expected centralized lint guard error for macro_rules! allow(warnings), got: {}",
        macro_warn_failures[0]
    );

    // 6) macro_rules! containing undocumented `unsafe { ... }` rejected by check_safety_comments_for_unsafe_blocks
    let macro_undoc_unsafe = r#"
macro_rules! raw_deref {
    ($p:expr) => {
        unsafe { *$p }
    };
}
fn main() {
    let x = 5u8;
    assert_eq!(raw_deref!(&raw const x), 5);
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(macro_undoc_unsafe).is_err(),
        "undocumented unsafe block inside macro_rules! must be rejected"
    );

    let macro_doc_unsafe = r#"
macro_rules! raw_deref {
    ($p:expr) => {
        // SAFETY: caller guarantees `$p` is valid and aligned.
        unsafe { *$p }
    };
}
fn main() {
    let x = 5u8;
    assert_eq!(raw_deref!(&raw const x), 5);
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(macro_doc_unsafe).is_ok(),
        "documented unsafe block inside macro_rules! must pass"
    );
}

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn test_drill_suite_default_verifier_audit_and_workspace_scan() {
    // 1) Verify DrillSuite automatically rejects unsealed *Verifier and forbidden secret derives by default
    let temp = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_verifier_audit_default");
    let drills_dir = temp.path();

    fs::write(
        drills_dir.join("unsealed_verifier.rs"),
        "pub trait CustomVerifier { fn ok(&self) -> bool; }\nfn main() {}\n",
    )
    .unwrap();
    fs::write(
        drills_dir.join("secret_derive.rs"),
        "#[derive(Clone)]\nstruct KeyHolder { secret: [u8; 32] }\nfn main() { let _ = KeyHolder { secret: [0; 32] }; }\n",
    )
    .unwrap();

    let failures = DrillSuite::new("audit_default", drills_dir)
        .with_drills_dir(drills_dir)
        .add_lib_with_driver(
            "unsealed_verifier.rs",
            "unsealed_verifier_crate",
            false,
            "fn main() {}\n",
        )
        .add_lib_with_driver(
            "secret_derive.rs",
            "secret_derive_crate",
            false,
            "fn main() {}\n",
        )
        .run_collecting_errors();

    assert_eq!(
        failures.len(),
        2,
        "DrillSuite must reject both unsealed verifier and forbidden secret derive by default: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|m| m.contains("unsealed_verifier.rs") && m.contains("CustomVerifier")),
        "expected CustomVerifier finding, got: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|m| m.contains("secret_derive.rs") && m.contains("KeyHolder")),
        "expected KeyHolder finding, got: {failures:?}"
    );

    // 2) Automated workspace audit: scan all exercises/*/src/**/*.rs with audit_parsed_verifiers
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exercises_dir = manifest_dir
        .parent()
        .expect("ex-guard-kit must live directly under exercises/");

    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(exercises_dir)
        .expect("read exercises/ dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ex-"))
        })
        .collect();
    crate_dirs.sort();
    assert!(
        crate_dirs.len() >= 12,
        "expected at least 12 exercise crates under exercises/, found {}",
        crate_dirs.len()
    );

    let mut scanned_files = 0usize;
    let mut violations = Vec::new();
    for crate_dir in &crate_dirs {
        let src_dir = crate_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files);
        for rs_file in rs_files {
            let raw = fs::read_to_string(&rs_file)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", rs_file.display()));
            let parsed = ParsedSource::parse(&raw)
                .unwrap_or_else(|e| panic!("failed parsing {}: {e}", rs_file.display()));
            let findings = audit_parsed_verifiers(&parsed);
            for finding in findings {
                violations.push(format!(
                    "{}: [{:?}] {} — {}",
                    rs_file.display(),
                    finding.kind,
                    finding.item_name,
                    finding.detail
                ));
            }
            scanned_files += 1;
        }
    }

    assert!(
        scanned_files >= 12,
        "expected to audit at least 12 source files, scanned {scanned_files}"
    );
    assert!(
        violations.is_empty(),
        "workspace audit_parsed_verifiers found violations:\n{}",
        violations.join("\n")
    );
}

fn test_single_pass_parse_sealed_mod_and_hardened_contracts() {
    // 1) التحقق من التحليل الأحادي (Single-Pass Parse) عبر ParsedSource::__parse_call_count()
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_single_pass");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    let single_pass_src = r#"
pub unsafe fn read_word(ptr: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى لـ u32.
    unsafe { core::ptr::read_volatile(ptr) }
}
"#;
    fs::write(drills_dir.join("single_pass.rs"), single_pass_src).unwrap();

    let contract = DrillContract::new("single_pass.rs")
        .require_unsafe_fn("read_word")
        .require_call_in_unsafe_block("read_word", "read_volatile")
        .require_unsafe_safety_comments();

    let before = ParsedSource::__parse_call_count();
    let failures = DrillSuite::new("single_pass_parse_suite", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver_contract(
            contract,
            "single_pass_crate",
            false,
            "fn main() { let val = 42u32; assert_eq!(unsafe { single_pass_crate::read_word(&raw const val) }, 42); }\n",
        )
        .run_collecting_errors();
    let after = ParsedSource::__parse_call_count();

    assert!(
        failures.is_empty(),
        "single-pass drill must pass cleanly, got: {failures:?}"
    );
    assert_eq!(
        after - before,
        1,
        "DrillSuite must invoke syn::parse_file exactly once per drill file (delta = {})",
        after - before
    );

    // 2) private `mod sealed` و qualified supertrait في has_trait_with_supertrait و sealed_typestate
    let valid_sealed_variants = [
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: self::sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: crate::sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        use sealed::Sealed;
        pub trait State: Sealed {}
        "#,
    ];
    for src in valid_sealed_variants {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "valid private mod sealed must pass: {src}"
        );
        assert!(
            p.has_trait_with_supertrait("State", "sealed::Sealed"),
            "qualified supertrait must match: {src}"
        );
    }

    for bad_mod_src in [
        "pub mod sealed { pub trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "pub(crate) mod sealed { pub trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "mod sealed { trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "pub trait State {}",
    ] {
        let p = ParsedSource::parse(bad_mod_src).unwrap();
        assert!(
            !p.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "public or non-pub-trait mod sealed must be rejected: {bad_mod_src}"
        );
    }

    let ts_contract = DrillContract::new("typestate_drill.rs").sealed_typestate(
        &["Init", "Ready"],
        Some(("Phase", "sealed::Sealed")),
        "Machine",
        &["id", "_state"],
        true,
    );
    let ts_valid = r#"
mod machine {
    mod sealed { pub trait Sealed {} }
    pub struct Init(());
    pub struct Ready(());
    impl sealed::Sealed for Init {}
    impl sealed::Sealed for Ready {}
    pub trait Phase: sealed::Sealed {}
    impl Phase for Init {}
    impl Phase for Ready {}
    pub struct Machine<S: Phase> { id: u64, _state: core::marker::PhantomData<S> }
}
"#;
    assert!(
        ts_contract.verify(ts_valid).is_ok(),
        "valid sealed_typestate must pass: {:?}",
        ts_contract.verify(ts_valid)
    );
    ts_contract.assert_rejects_bypasses(&[
        (
            "pub mod sealed bypass",
            &ts_valid.replace("mod sealed {", "pub mod sealed {"),
        ),
        (
            "pub(crate) mod sealed bypass",
            &ts_valid.replace("mod sealed {", "pub(crate) mod sealed {"),
        ),
        (
            "flattened struct bypass",
            r#"
mod sealed { pub trait Sealed {} }
pub struct Init(());
pub struct Ready(());
impl sealed::Sealed for Init {}
impl sealed::Sealed for Ready {}
pub trait Phase: sealed::Sealed {}
impl Phase for Init {}
impl Phase for Ready {}
pub struct Machine<S: Phase> { id: u64, _state: core::marker::PhantomData<S> }
"#,
        ),
    ]);

    // 3) تجاهل الماكروز المدمجة غير المنفِّذة (stringify!/concat!/env!)
    let stringify_macro_src = r#"
macro_rules! fake_metric {
    ($v:expr) => {
        let _ = stringify!($crate::render_metric($v));
    };
}

unsafe fn spoof_call(ptr: *const u32) -> u32 {
    let _ = stringify!(core::ptr::read_volatile(ptr));
    let _ = concat!("read_volatile", "(ptr)");
    unsafe {
        let _ = stringify!(ptr.read_volatile());
    }
    0
}
"#;
    let p_str = ParsedSource::parse(stringify_macro_src).unwrap();
    assert!(
        !p_str.macro_rules_contains_tokens("fake_metric", &["$", "crate", "::", "render_metric"]),
        "stringify!($crate::render_metric) must NOT satisfy macro_rules_contains_tokens"
    );
    assert!(
        p_str.macro_rules_contains_tokens("fake_metric", &["stringify", "!"]),
        "matching stringify! itself must still succeed"
    );
    let spoof_body = p_str.fn_body("spoof_call").unwrap();
    assert_eq!(
        spoof_body.count_calls("read_volatile"),
        0,
        "stringify!/concat! must not count as read_volatile calls"
    );
    assert!(
        !spoof_body.contains_call_in_unsafe_block("read_volatile"),
        "stringify! inside unsafe block must not satisfy contains_call_in_unsafe_block"
    );

    // 4) DrillContract::require_call_in_unsafe_block يرفض unsafe {} الوهمي
    let unsafe_contract = DrillContract::new("mmio.rs")
        .require_unsafe_fn("mmio_read")
        .require_call_in_unsafe_block("mmio_read", "read_volatile");
    let valid_mmio = r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: العنوان صالح ومُحاذى.
    unsafe { core::ptr::read_volatile(addr) }
}
"#;
    assert!(unsafe_contract.verify(valid_mmio).is_ok());
    unsafe_contract.assert_rejects_bypasses(&[
        (
            "decoy empty unsafe block",
            r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: كتلة فارغة.
    unsafe {}
    core::ptr::read_volatile(addr)
}
"#,
        ),
        (
            "stringify inside unsafe block",
            r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: نص فقط.
    unsafe { let _ = stringify!(core::ptr::read_volatile(addr)); }
    0
}
"#,
        ),
    ]);

    // 5) الدوال الدلالية الجديدة: has_where_self_sized و has_trait_impl_with_type_arg
    //    و has_any_mut_reborrow و has_disjoint_mut_slice_pattern و has_non_wildcard_slice_split
    let sized_src = r#"
trait Factory {
    fn from_env() -> Self where Self: core::marker::Sized { todo!() }
    fn from_std() -> Self where Self: std::marker::Sized { todo!() }
    fn from_bare() -> Self where Self: Sized { todo!() }
    fn no_sized(&self) {}
}
"#;
    let p_sized = ParsedSource::parse(sized_src).unwrap();
    assert!(p_sized.fn_body("from_env").unwrap().has_where_self_sized());
    assert!(p_sized.fn_body("from_std").unwrap().has_where_self_sized());
    assert!(p_sized.fn_body("from_bare").unwrap().has_where_self_sized());
    assert!(!p_sized.fn_body("no_sized").unwrap().has_where_self_sized());

    let from_src = r#"
impl From<std::num::ParseIntError> for PortError {
    fn from(_: std::num::ParseIntError) -> Self { todo!() }
}
impl From<String> for OtherError {
    fn from(_: String) -> Self { todo!() }
}
"#;
    let p_from = ParsedSource::parse(from_src).unwrap();
    assert!(p_from.has_trait_impl_with_type_arg("From", "ParseIntError", "PortError"));
    assert!(!p_from.has_trait_impl_with_type_arg("From", "String", "PortError"));
    assert!(!p_from.has_trait_impl_with_type_arg("From", "ParseIntError", "OtherError"));

    let reborrow_src = r#"
fn renamed_reborrow(log_ref: &mut String) {
    let sub: &mut String = &mut *log_ref;
    sub.push('a');
}
fn shared_only(log_ref: &mut String) {
    let _sub: &String = &*log_ref;
}
"#;
    let p_reb = ParsedSource::parse(reborrow_src).unwrap();
    assert!(
        p_reb
            .fn_body("renamed_reborrow")
            .unwrap()
            .has_any_mut_reborrow()
    );
    assert!(!p_reb.fn_body("shared_only").unwrap().has_any_mut_reborrow());

    let slice_src = r#"
fn ref_mut_pattern(scores: &mut [u32]) {
    if let [ref mut a, ref mut b, ..] = scores {
        *a += *b;
    }
}
fn valid_split(scores: &mut [u32]) {
    let (left, right) = scores.split_at_mut(1);
    left[0] += right[0];
}
fn valid_split_first(scores: &mut [u32]) {
    let Some((first, rest)) = scores.split_first_mut() else { return; };
    *first += rest[0];
}
fn discarded_split(scores: &mut [u32]) {
    let _ = scores.split_at_mut(0);
}
fn wildcard_tuple_split(scores: &mut [u32]) {
    let (_, _) = scores.split_at_mut(0);
}
fn bare_stmt_split(scores: &mut [u32]) {
    scores.split_at_mut(0);
}
"#;
    let p_slice = ParsedSource::parse(slice_src).unwrap();
    assert!(
        p_slice
            .fn_body("ref_mut_pattern")
            .unwrap()
            .has_disjoint_mut_slice_pattern("scores", 2)
    );
    let split_apis = &["split_at_mut", "split_first_mut", "get_disjoint_mut"];
    assert!(
        p_slice
            .fn_body("valid_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        p_slice
            .fn_body("valid_split_first")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("discarded_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("wildcard_tuple_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("bare_stmt_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
}

fn test_fail_closed_drill_suite_recursive_cfg_and_verifier_audit_hardening() {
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

fn test_ex_guard_audit_cli_json_and_inline_cfg_test_regression() {
    use std::io::Write;
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let tmp_root =
        std::env::temp_dir().join(format!("ex_guard_audit_cli_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root).unwrap();

    // 1) Inline #[cfg(test)] block followed by production undocumented unsafe + unsealed FakeVerifier
    let bad_file = tmp_root.join("bad.rs");
    let bad_src = "\
#[cfg(test)]
mod tests {
    pub fn test_only_unsafe(p: *const u8) -> u8 {
        unsafe { *p }
    }
    pub trait TestOnlyVerifier {
        fn ok(&self) -> bool;
    }
}

pub unsafe fn prod_after_cfg_test(p: *const u8) -> u8 {
    unsafe { *p }
}

pub trait FakeVerifier {
    fn verify(&self) -> bool;
}

#[derive(Debug, Clone)]
pub struct BadSecretHolder {
    secret_key: [u8; 32],
}
";
    fs::write(&bad_file, bad_src).unwrap();

    let mut bad_manifest = String::from("{\"requests\":[{\"id\":\"bad.rs\",\"path\":");
    ex_guard_kit::json_mini::push_json_str(&mut bad_manifest, bad_file.to_str().unwrap());
    bad_manifest.push_str(",\"checks\":[\"safety\",\"verifier\"]}]}");

    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("ex-guard-audit must execute");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(bad_manifest.as_bytes())
        .expect("write manifest");
    let output = child.wait_with_output().expect("wait ex-guard-audit");

    assert!(
        output.status.success(),
        "ex-guard-audit --batch-stdin must exit 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("valid utf-8 json");
    assert!(
        stdout.contains("\"schema_version\":1"),
        "expected schema_version in JSON: {stdout}"
    );
    assert!(
        stdout.contains("\"parse_calls\":1"),
        "expected single parse_calls=1 for safety+verifier on bad.rs: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":4,\"kind\":\"missing_safety_comment\""),
        "must report undocumented unsafe block inside #[cfg(test)] at line 4: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":12,\"kind\":\"missing_safety_comment\""),
        "must report undocumented unsafe block after inline #[cfg(test)] at line 12: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":15,\"kind\":\"unsealed_verifier_trait\",\"item_name\":\"FakeVerifier\""),
        "must report unsealed FakeVerifier after inline #[cfg(test)] at line 15: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":20,\"kind\":\"forbidden_secret_derive\",\"item_name\":\"BadSecretHolder\",\"forbidden_derives\":[\"Clone\",\"Debug\"]"),
        "must report forbidden_secret_derive for BadSecretHolder at line 20: {stdout}"
    );
    assert!(
        !stdout.contains("TestOnlyVerifier"),
        "AST-level #[cfg(test)] stripping must exclude TestOnlyVerifier: {stdout}"
    );

    // 2) Clean file must exit 0 with empty findings and parse_calls == 1
    let clean_file = tmp_root.join("clean.rs");
    let clean_src = "\
mod sealed {
    pub trait Sealed {}
}

pub trait GoodVerifier: sealed::Sealed {
    fn verify(&self) -> bool;
}

pub unsafe fn documented(p: *const u8) -> u8 {
    // SAFETY: caller guarantees pointer validity.
    unsafe { *p }
}
";
    fs::write(&clean_file, clean_src).unwrap();

    let mut clean_manifest = String::from("{\"requests\":[{\"id\":\"clean.rs\",\"path\":");
    ex_guard_kit::json_mini::push_json_str(&mut clean_manifest, clean_file.to_str().unwrap());
    clean_manifest.push_str(",\"checks\":[\"safety\",\"verifier\"]}]}");

    let mut ok_child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("ex-guard-audit must execute on clean file");
    ok_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(clean_manifest.as_bytes())
        .expect("write clean manifest");
    let ok_output = ok_child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        ok_output.status.success(),
        "ex-guard-audit must exit 0 on clean file: {}",
        String::from_utf8_lossy(&ok_output.stderr)
    );
    let ok_stdout = String::from_utf8(ok_output.stdout).expect("valid utf-8 json");
    assert_eq!(
        ok_stdout.trim(),
        "{\"schema_version\":1,\"parse_calls\":1,\"results\":[{\"id\":\"clean.rs\",\"findings\":[]}]}",
        "deterministic JSON output expected for clean file"
    );

    let _ = fs::remove_dir_all(&tmp_root);
}

fn test_non_exhaustive_newtype_privacy_and_streaming_budget_guards() {
    use ex_guard_kit::{
        ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress, StreamingViolation,
    };
    use std::io::{self, BufRead, Read, Write};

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

fn test_parsed_source_thread_local_cache_and_baseline_bypass_self_checks() {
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
    let typestate_findings = ex_guard_kit::audit_typestate(&cyclic_parsed, true, true);
    assert!(
        typestate_findings
            .iter()
            .any(|f| f.item_name == "CyclicMachine"),
        "typestate audit must resolve cyclic PhantomData alias and terminate"
    );
    let cyclic_body = cyclic_parsed.fn_body("cyclic_ct").expect("cyclic_ct body");
    assert!(
        !cyclic_parsed.fn_has_short_circuit_with_helpers(&cyclic_body, &["x", "y"], &[], &[], &[],),
        "taint short-circuit helper must terminate on cyclic use aliases"
    );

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

fn test_manual_secret_trait_impl_auditing_and_cli_json() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let kinds_and_traits = |src: &str| -> Vec<(VerifierAuditKind, String, Vec<String>)> {
        ex_guard_kit::audit_verifier_sealing(src)
            .expect("test snippet must parse")
            .into_iter()
            .map(|f| (f.kind, f.item_name, f.forbidden_derives))
            .collect()
    };

    // 1) Manual Copy / Clone on owned raw secret struct and *Verifier struct must be flagged
    let owned_copy_clone = r#"
mod sealed { pub trait Sealed {} }
pub trait TokenVerifier: sealed::Sealed { fn ok(&self) -> bool; }

pub struct RawSecretKey {
    secret_key: [u8; 32],
}
impl Copy for RawSecretKey {}
impl Clone for RawSecretKey {
    fn clone(&self) -> Self { *self }
}

pub struct LiveTokenVerifier {
    key_material: [u8; 32],
}
impl sealed::Sealed for LiveTokenVerifier {}
impl TokenVerifier for LiveTokenVerifier {
    fn ok(&self) -> bool { true }
}
impl Clone for LiveTokenVerifier {
    fn clone(&self) -> Self { Self { key_material: self.key_material } }
}
"#;
    let findings = kinds_and_traits(owned_copy_clone);
    assert_eq!(
        findings,
        vec![
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "RawSecretKey".to_owned(),
                vec!["Copy".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "RawSecretKey".to_owned(),
                vec!["Clone".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "LiveTokenVerifier".to_owned(),
                vec!["Clone".to_owned()],
            ),
        ],
        "manual Copy/Clone on owned secret struct and *Verifier must be flagged"
    );

    // 2) Manual Copy / Clone on borrowed-only secret struct (&[u8] / &str) must be allowed
    let borrowed_copy_clone = r#"
pub struct BorrowedToken<'a> {
    secret: &'a [u8],
    bearer_token: &'a str,
}
impl Copy for BorrowedToken<'_> {}
impl Clone for BorrowedToken<'_> {
    fn clone(&self) -> Self { *self }
}
"#;
    assert!(
        kinds_and_traits(borrowed_copy_clone).is_empty(),
        "manual Copy/Clone on borrowed-only secret struct must be allowed"
    );

    // 3) Unredacted manual Debug (debug_struct, write!, destructuring, tuple .0, self alias)
    let unredacted_debug_cases = [
        (
            "debug_struct field",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApiKey").field("secret_key", &self.secret_key).finish()
    }
}
"#,
        ),
        (
            "write! macro",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.secret_key)
    }
}
"#,
        ),
        (
            "destructuring secret field",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self { secret_key } = self;
        write!(f, "{:?}", secret_key)
    }
}
"#,
        ),
        (
            "tuple struct .0",
            r#"
pub struct SecretToken(pub [u8; 32]);
impl core::fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("SecretToken").field(&self.0).finish()
    }
}
"#,
        ),
        (
            "self alias",
            r#"
pub struct ApiKey { secret_key: [u8; 32] }
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let this = self;
        write!(f, "{:?}", this.secret_key)
    }
}
"#,
        ),
    ];
    for (label, src) in unredacted_debug_cases {
        let f = kinds_and_traits(src);
        assert_eq!(
            f.len(),
            1,
            "unredacted manual Debug ({label}) must produce exactly 1 finding: {f:?}"
        );
        assert_eq!(f[0].0, VerifierAuditKind::ForbiddenSecretTraitImpl);
        assert_eq!(f[0].2, vec!["Debug".to_owned()]);
    }

    // 4) Redacted manual Debug (omitting secret fields / metadata-only .len() / wildcard pat)
    let redacted_debug = r#"
pub struct ApiKey {
    label: String,
    secret_key: [u8; 32],
}
impl core::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self { label, secret_key: _ } = self;
        f.debug_struct("ApiKey")
            .field("label", label)
            .field("len", &self.secret_key.len())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}
"#;
    assert!(
        kinds_and_traits(redacted_debug).is_empty(),
        "properly redacted manual Debug must not be flagged"
    );

    // 5) Short-circuit manual PartialEq variants
    let unsafe_partial_eq_cases = [
        (
            "binary ==",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool { self.secret_key == other.secret_key }
}
"#,
        ),
        (
            "binary !=",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool { !(self.secret_key != other.secret_key) }
}
"#,
        ),
        (
            "method .eq",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool { self.secret_key.eq(&other.secret_key) }
}
"#,
        ),
        (
            "qualified PartialEq::eq",
            r#"
pub struct SecretKey { secret_key: [u8; 32] }
impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        core::cmp::PartialEq::eq(&self.secret_key, &other.secret_key)
    }
}
"#,
        ),
        (
            "as_bytes == and local binding",
            r#"
pub struct ApiPassword { password: String }
impl PartialEq for ApiPassword {
    fn eq(&self, other: &Self) -> bool {
        let a = self.password.as_bytes();
        let b = other.password.as_bytes();
        a == b
    }
}
"#,
        ),
        (
            "tuple destructuring ==",
            r#"
pub struct SecretToken(pub [u8; 32]);
impl PartialEq for SecretToken {
    fn eq(&self, other: &Self) -> bool {
        let (Self(a), Self(b)) = (self, other);
        a == b
    }
}
"#,
        ),
    ];
    for (label, src) in unsafe_partial_eq_cases {
        let f = kinds_and_traits(src);
        assert_eq!(
            f.len(),
            1,
            "short-circuit manual PartialEq ({label}) must produce 1 finding: {f:?}"
        );
        assert_eq!(f[0].0, VerifierAuditKind::ForbiddenSecretTraitImpl);
        assert_eq!(f[0].2, vec!["PartialEq".to_owned()]);
    }

    // 6) Constant-time manual PartialEq + Eq (including Eq declared before PartialEq) must pass
    let safe_ct_eq = r#"
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
pub struct SafeSecretKey { secret_key: [u8; 32] }
impl Eq for SafeSecretKey {}
impl PartialEq for SafeSecretKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.secret_key, &other.secret_key)
    }
}
"#;
    assert!(
        kinds_and_traits(safe_ct_eq).is_empty(),
        "constant-time PartialEq + Eq (even with Eq declared first) must be allowed"
    );

    // 7) Unbacked manual Eq (no PartialEq, unsafe PartialEq, or heterogeneous PartialEq<&[u8]>)
    let unbacked_eq_alone = r#"
pub struct UnbackedSecret { secret_key: [u8; 32] }
impl Eq for UnbackedSecret {}
"#;
    assert_eq!(
        kinds_and_traits(unbacked_eq_alone),
        vec![(
            VerifierAuditKind::ForbiddenSecretTraitImpl,
            "UnbackedSecret".to_owned(),
            vec!["Eq".to_owned()],
        )],
        "manual Eq without safe PartialEq must be flagged"
    );

    let unbacked_eq_heterogeneous = r#"
fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() }
pub struct HeteroSecret { secret_key: [u8; 32] }
impl PartialEq<&[u8]> for HeteroSecret {
    fn eq(&self, other: &&[u8]) -> bool { ct_eq(&self.secret_key, other) }
}
impl Eq for HeteroSecret {}
"#;
    assert_eq!(
        kinds_and_traits(unbacked_eq_heterogeneous),
        vec![(
            VerifierAuditKind::ForbiddenSecretTraitImpl,
            "HeteroSecret".to_owned(),
            vec!["Eq".to_owned()],
        )],
        "manual Eq backed only by PartialEq<&[u8]> (not Self) must be flagged"
    );

    let unbacked_eq_with_unsafe_peq = r#"
pub struct UnsafePair { secret_key: [u8; 32] }
impl PartialEq for UnsafePair {
    fn eq(&self, other: &Self) -> bool { self.secret_key == other.secret_key }
}
impl Eq for UnsafePair {}
"#;
    assert_eq!(
        kinds_and_traits(unbacked_eq_with_unsafe_peq),
        vec![
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "UnsafePair".to_owned(),
                vec!["PartialEq".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "UnsafePair".to_owned(),
                vec!["Eq".to_owned()],
            ),
        ],
        "both unsafe PartialEq and unbacked Eq must be flagged"
    );

    // 8) Edge cases: impl before struct, generics/lifetimes, qualified paths, renamed imports
    let edge_cases = r#"
use core::marker::Copy as SecretCopyAlias;
use core::fmt::Debug as SecretDebugAlias;
use core::cmp::PartialEq as SecretPeqAlias;
use core::cmp::Eq as SecretEqAlias;

impl<'a, const N: usize> SecretCopyAlias for GenericSecret<'a, N> {}
impl<'a, const N: usize> SecretDebugAlias for GenericSecret<'a, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.secret_key)
    }
}
impl<'a, const N: usize> SecretPeqAlias for GenericSecret<'a, N> {
    fn eq(&self, other: &Self) -> bool { self.secret_key == other.secret_key }
}
impl<'a, const N: usize> SecretEqAlias for GenericSecret<'a, N> {}

pub struct GenericSecret<'a, const N: usize> {
    _tag: &'a str,
    secret_key: [u8; N],
}
"#;
    assert_eq!(
        kinds_and_traits(edge_cases),
        vec![
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["Copy".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["Debug".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["PartialEq".to_owned()],
            ),
            (
                VerifierAuditKind::ForbiddenSecretTraitImpl,
                "GenericSecret".to_owned(),
                vec!["Eq".to_owned()],
            ),
        ],
        "impl-before-struct, generics/lifetimes, and renamed trait imports must all be caught"
    );

    // 9) CLI JSON verification via `ex-guard-audit --batch-stdin`
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --batch-stdin");
    let manifest = r#"{"requests":[{"id":"<stdin>","source":"pub struct CliSecret { secret_key: [u8; 32] }\nimpl core::marker::Copy for CliSecret {}\n","checks":["verifier"]}]}"#;
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(manifest.as_bytes())
        .expect("write manifest");
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        out.status.success(),
        "ex-guard-audit --batch-stdin must exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 json");
    assert!(
        stdout.contains("\"kind\":\"forbidden_secret_trait_impl\"")
            && stdout.contains("\"item_name\":\"CliSecret\"")
            && stdout.contains("\"forbidden_derives\":[\"Copy\"]"),
        "expected forbidden_secret_trait_impl JSON output, got: {stdout}"
    );
}

fn test_declarative_drill_contract_builders_and_bypasses() {
    // 1) require_pub_fn
    let pub_fn_contract = DrillContract::new("pub_fn.rs").require_pub_fn("entry_point");
    assert!(
        pub_fn_contract
            .verify("pub fn entry_point() -> u32 { 1 }")
            .is_ok()
    );
    pub_fn_contract.assert_self_checks(&[
        ("private fn", "fn entry_point() -> u32 { 1 }"),
        ("pub(crate) fn", "pub(crate) fn entry_point() -> u32 { 1 }"),
        (
            "duplicate decoy pub fn",
            "mod decoy { pub fn entry_point() -> u32 { 0 } }\npub fn entry_point() -> u32 { 1 }",
        ),
    ]);

    // 2) require_fn_sig_idents
    let sig_idents_contract = DrillContract::new("sig_idents.rs")
        .require_fn_sig_idents("handle", &["AuthToken", "Verified"]);
    assert!(
        sig_idents_contract
            .verify("pub fn handle(_tok: &AuthToken<Verified>) -> u32 { 0 }")
            .is_ok()
    );
    sig_idents_contract.assert_self_checks(&[
        (
            "missing Verified in sig (only in body)",
            "pub fn handle(_tok: &AuthToken<Unverified>) -> u32 { let _ = Verified; 0 }",
        ),
        (
            "missing AuthToken in sig",
            "pub fn handle(_tok: &Verified) -> u32 { 0 }",
        ),
        (
            "string decoy in body",
            "pub fn handle() -> u32 { let _ = \"AuthToken Verified\"; 0 }",
        ),
    ]);

    // 3) require_unsafe_attr & require_extern_abi & forbid_unsafe_in_fn
    let abi_attr_contract = DrillContract::new("abi_attr.rs")
        .require_pub_fn("xdp_entry")
        .require_extern_abi("xdp_entry", "C")
        .require_unsafe_attr("xdp_entry", "no_mangle", None)
        .require_unsafe_attr("xdp_entry", "link_section", Some(".text"))
        .forbid_unsafe_in_fn("xdp_entry");
    assert!(
        abi_attr_contract
            .verify(
                r#"
                #[unsafe(no_mangle)]
                #[unsafe(link_section = ".text")]
                pub extern "C" fn xdp_entry(ok: bool) -> u32 { if ok { 2 } else { 1 } }
                "#,
            )
            .is_ok()
    );
    abi_attr_contract.assert_self_checks(&[
        (
            "missing #[unsafe(no_mangle)]",
            r#"#[unsafe(link_section = ".text")] pub extern "C" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "wrong link_section value",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".data")] pub extern "C" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "decoy unsafe attr on sibling fn",
            r#"
            #[unsafe(no_mangle)]
            #[unsafe(link_section = ".text")]
            pub extern "C" fn decoy() -> u32 { 0 }
            pub extern "C" fn xdp_entry() -> u32 { 0 }
            "#,
        ),
        (
            "wrong extern ABI",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub extern "Rust" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "missing extern ABI",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "unsafe fn rejected by forbid_unsafe_in_fn",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub unsafe extern "C" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "unsafe block rejected by forbid_unsafe_in_fn",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub extern "C" fn xdp_entry() -> u32 { unsafe { 0 } }"#,
        ),
    ]);

    // 4) forbid_allow_lints
    let lint_contract = DrillContract::new("lints.rs")
        .require_pub_fn("clean")
        .forbid_allow_lints(&["dead_code", "unused_variables"]);
    assert!(
        lint_contract
            .verify("pub fn clean(x: u32) -> u32 { x + 1 }")
            .is_ok()
    );
    lint_contract.assert_self_checks(&[
        (
            "outer #[allow(dead_code)]",
            "#[allow(dead_code)]\npub fn clean(x: u32) -> u32 { x }",
        ),
        (
            "inner #![expect(unused_variables)]",
            "#![expect(unused_variables)]\npub fn clean(x: u32) -> u32 { x }",
        ),
        (
            "cfg_attr allow(dead_code)",
            "#[cfg_attr(all(), allow(dead_code))]\npub fn clean(x: u32) -> u32 { x }",
        ),
    ]);

    // 5) require_struct_field_type_any
    let field_any_contract = DrillContract::new("field_any.rs").require_struct_field_type_any(
        "AppState",
        "in_flight",
        &["AtomicUsize", "Mutex", "RwLock"],
    );
    for ok_ty in ["AtomicUsize", "std::sync::Mutex<usize>", "RwLock<usize>"] {
        let src = format!("pub struct AppState {{ in_flight: {ok_ty} }}");
        assert!(
            field_any_contract.verify(&src).is_ok(),
            "expected allowed field type `{ok_ty}` to pass"
        );
    }
    field_any_contract.assert_self_checks(&[
        ("plain usize field", "pub struct AppState { in_flight: usize }"),
        (
            "wrong field name",
            "pub struct AppState { count: AtomicUsize }",
        ),
        (
            "decoy struct with AtomicUsize alongside plain AppState",
            "mod decoy { pub struct AppState { in_flight: AtomicUsize } }\npub struct AppState { in_flight: usize }",
        ),
    ]);

    // 6) require_type_param_bounds
    let bounds_contract =
        DrillContract::new("bounds.rs").require_type_param_bounds("mount", &["Send", "Sync"], true);
    for ok_sig in [
        "pub fn mount<S: Send + Sync + 'static>(s: S) -> S { s }",
        "pub fn mount<S: 'static + Sync + Send>(s: S) -> S { s }",
        "pub fn mount<S>(s: S) -> S where S: Sync + 'static + Send { s }",
    ] {
        assert!(
            bounds_contract.verify(ok_sig).is_ok(),
            "expected order-independent bounds `{ok_sig}` to pass"
        );
    }
    bounds_contract.assert_self_checks(&[
        (
            "missing 'static bound",
            "pub fn mount<S: Send + Sync>(s: S) -> S { s }",
        ),
        (
            "missing Sync bound",
            "pub fn mount<S: Send + 'static>(s: S) -> S { s }",
        ),
        ("no generic bounds", "pub fn mount<S>(s: S) -> S { s }"),
    ]);

    // 7) require_hrtb_bound & require_fn_associated_call & require_ident
    let hrtb_contract = DrillContract::new("hrtb.rs")
        .require_ident("UserRow")
        .require_hrtb_bound("fetch_one", "FromRow")
        .require_fn_associated_call("fetch_one", "T", "from_row");
    for call_expr in ["T::from_row(raw)", "<T as FromRow>::from_row(raw)"] {
        let src = format!(
            "pub struct UserRow;\npub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &str) -> Option<T> {{ {call_expr} }}"
        );
        assert!(
            hrtb_contract.verify(&src).is_ok(),
            "expected valid HRTB + associated call `{call_expr}` to pass"
        );
    }
    hrtb_contract.assert_self_checks(&[
        (
            "non-HRTB lifetime bound",
            "pub struct UserRow;\npub fn fetch_one<'a, T: FromRow<'a>>(raw: &'a str) -> Option<T> { T::from_row(raw) }",
        ),
        (
            "missing UserRow ident",
            "pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &str) -> Option<T> { T::from_row(raw) }",
        ),
        (
            "wrong receiver type in associated call",
            "pub struct UserRow;\npub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &str) -> Option<T> { Other::from_row(raw) }",
        ),
    ]);

    // 8) require_fn_attr_path, require/forbid_use_or_path_prefix, forbid_path, forbid_idents
    let path_and_attr_contract = DrillContract::new("path_attr.rs")
        .require_fn_attr_path("apply", "must_use")
        .require_use_or_path_prefix(&["core", "fmt"])
        .forbid_use_or_path_prefix(&["std", "ptr"])
        .forbid_path(&["Box", "leak"])
        .forbid_idents(&["Copy", "Clone"]);
    assert!(
        path_and_attr_contract
            .verify(
                r#"
                use core::fmt::Write;
                #[must_use = "keep state"]
                pub fn apply() -> u32 { 1 }
                "#,
            )
            .is_ok()
    );
    path_and_attr_contract.assert_self_checks(&[
        (
            "missing #[must_use]",
            "use core::fmt::Write;\npub fn apply() -> u32 { 1 }",
        ),
        (
            "missing core::fmt prefix",
            "#[must_use]\npub fn apply() -> u32 { 1 }",
        ),
        (
            "forbidden std::ptr prefix",
            "use core::fmt::Write;\nuse std::ptr;\n#[must_use]\npub fn apply() -> u32 { 1 }",
        ),
        (
            "forbidden Box::leak path",
            "use core::fmt::Write;\n#[must_use]\npub fn apply() -> u32 { let _ = Box::leak; 1 }",
        ),
        (
            "forbidden Clone ident",
            "use core::fmt::Write;\nstruct S;\nimpl Clone for S { fn clone(&self) -> Self { S } }\n#[must_use]\npub fn apply() -> u32 { 1 }",
        ),
    ]);
}

fn test_zero_clone_filtered_view_and_batch_audit() {
    use std::io::Write as _;
    use std::process::Command;

    // 1) FilteredAstView rejects #[cfg(not(test))] and #[cfg(test)] shadowing with 0 syn::File clones.
    let clones_before = ParsedSource::__file_clone_count();
    let cfg_not_test = ParsedSource::parse_preserving_tests(
        "#[cfg(not(test))]\npub fn only_prod() {}\n#[cfg(test)]\npub fn only_prod() {}\n",
    )
    .expect("unnormalized parse");
    assert!(
        cfg_not_test.filtered_prod_view().is_err(),
        "filtered_prod_view must reject #[cfg(not(test))]"
    );

    let shadow_src = ParsedSource::parse_preserving_tests(
        "pub fn guarded() -> u32 { 1 }\n#[cfg(test)]\npub fn guarded() -> u32 { 2 }\n",
    )
    .expect("unnormalized parse");
    assert!(
        shadow_src.filtered_prod_view().is_err(),
        "filtered_prod_view must reject #[cfg(test)] shadowing"
    );

    let valid_with_tests = ParsedSource::parse_preserving_tests(
        r#"
mod sealed { pub trait Sealed {} }
pub trait GoodVerifier: sealed::Sealed {}
#[cfg(test)]
mod tests {
    pub trait UnsealedTestOnlyVerifier {}
    #[test]
    fn t() { let _ = Some(1).unwrap(); }
}
"#,
    )
    .expect("valid unnormalized parse");
    let view = valid_with_tests
        .filtered_prod_view()
        .expect("filtered_prod_view accepts clean prod + cfg(test) module");
    assert!(
        ex_guard_kit::audit_filtered_verifiers(&view).is_empty(),
        "audit_filtered_verifiers must ignore #[cfg(test)] items"
    );
    assert_eq!(
        ParsedSource::__file_clone_count() - clones_before,
        0,
        "FilteredAstView and audit_filtered_verifiers must perform zero syn::File clones"
    );

    // 2) Batch ex-guard-audit parses each file once (parse_calls == 2) with zero syn::File clones (file_clones == 0).
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let manifest = r#"{"requests":[
        {"id":"a.rs","source":"mod sealed { pub trait Sealed {} }\npub trait OkVerifier: sealed::Sealed {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { let _ = Some(1).unwrap(); }\n}\n","checks":["safety","verifier","exercise_inspect","app_state_and_order_by","primitive_policy_enums","ttl_store_hygiene","prod_panics","stack_buf_zeroize"]},
        {"id":"b.rs","source":"pub struct AppState { pub secret_key: String }\npub fn bad() { let _ = Some(1).unwrap(); }\n","checks":["safety","verifier","exercise_inspect","app_state_and_order_by","prod_panics"]}
    ]}"#;
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .env("EX_GUARD_AUDIT_INCLUDE_CLONE_STATS", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(manifest.as_bytes())
        .expect("write manifest");
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        out.status.success(),
        "ex-guard-audit must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 json");
    assert!(
        stdout.contains("\"parse_calls\":2"),
        "expected parse_calls == 2, got: {stdout}"
    );
    assert!(
        stdout.contains("\"file_clones\":0"),
        "expected file_clones == 0, got: {stdout}"
    );
    assert!(
        stdout.contains("\"cfg_test_spans\":[[") && stdout.contains("\"inline_cfg_test_lines\":5"),
        "expected cfg_test_spans and inline_cfg_test_lines in exercise_inspect output: {stdout}"
    );
    assert!(
        stdout.contains("app_state_pub_fields")
            && stdout.contains("app_state_raw_secret_field")
            && stdout.contains("prod_unwrap"),
        "expected extra_guards findings on b.rs: {stdout}"
    );
}

pub fn run() {
    test_drill_suite_runner_and_raii_cleanup();
    test_drill_suite_rejects_empty_main_stub_with_guard_and_driver();
    test_blanket_lint_guard_and_scoped_unsafe_calls();
    test_drill_contract_and_verifier_sealing_audit();
    test_part1_forbid_warnings_custom_drills_includes_and_macro_rules();
    test_drill_suite_default_verifier_audit_and_workspace_scan();
    test_single_pass_parse_sealed_mod_and_hardened_contracts();
    test_fail_closed_drill_suite_recursive_cfg_and_verifier_audit_hardening();
    test_ex_guard_audit_cli_json_and_inline_cfg_test_regression();
    test_non_exhaustive_newtype_privacy_and_streaming_budget_guards();
    test_parsed_source_thread_local_cache_and_baseline_bypass_self_checks();
    test_manual_secret_trait_impl_auditing_and_cli_json();
    test_declarative_drill_contract_builders_and_bypasses();
    test_zero_clone_filtered_view_and_batch_audit();
}
