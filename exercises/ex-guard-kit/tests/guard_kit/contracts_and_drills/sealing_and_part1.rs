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

fn test_drill_contract_composable_and_verifier_audit() {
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
    assert_eq!(findings.len(), 5, "expected 5 findings, got: {findings:?}");
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing
                && f.item_name == "HmacTokenVerifier")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::MissingSecretDropScrubbing
                && f.item_name == "SecretKeyWrapper")
    );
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
}

fn test_verifier_sealing_bypasses_and_private_mod() {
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

fn test_part1_file_inclusion_and_custom_drills() {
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
}

fn test_part1_driver_forbid_warnings_and_macro_rules() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("part1_drills_driver");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();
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

fn drill_suite_scopes_drop_scrubbing_by_capability_and_keeps_other_audits() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_drop_policy");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    let safe_secret_src = r#"
#![crate_type = "lib"]
pub struct SessionSecret([u8; 32]);
impl SessionSecret {
    pub fn new(bytes: [u8; 32]) -> Self { Self(bytes) }
    pub fn byte_len(&self) -> usize { self.0.len() }
}
"#;
    let driver = "extern crate sec;\nfn main() { assert_eq!(sec::SessionSecret::new([1; 32]).byte_len(), 32); }\n";
    fs::write(drills_dir.join("safe_secret.rs"), safe_secret_src).unwrap();

    // 1) Standalone forbid_unsafe=true drill skips MissingSecretDropScrubbing
    let ok_errs = DrillSuite::new("drop_policy_safe", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver("safe_secret.rs", "sec", true, driver)
        .run_collecting_errors();
    assert!(
        ok_errs.is_empty(),
        "standalone -F unsafe-code drill should pass without Drop scrubbing: {ok_errs:?}"
    );

    // 2) Same drill with forbid_unsafe=false enforces MissingSecretDropScrubbing
    let unsafe_errs = DrillSuite::new("drop_policy_unsafe", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver("safe_secret.rs", "sec", false, driver)
        .run_collecting_errors();
    assert!(
        unsafe_errs.len() == 1 && unsafe_errs[0].contains("انتهاك تدقيق ختم التحقق"),
        "unsafe-allowed drill must enforce MissingSecretDropScrubbing: {unsafe_errs:?}"
    );

    // 3) Explicit opt-in enforces MissingSecretDropScrubbing even when forbid_unsafe=true
    let optin_errs = DrillSuite::new("drop_policy_optin", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver("safe_secret.rs", "sec", true, driver)
        .require_secret_drop_scrubbing("safe_secret.rs")
        .run_collecting_errors();
    assert!(
        optin_errs.len() == 1 && optin_errs[0].contains("انتهاك تدقيق ختم التحقق"),
        "explicit opt-in must enforce MissingSecretDropScrubbing: {optin_errs:?}"
    );

    // 4) ForbiddenSecretDerive and UnsealedVerifierTrait remain unconditional on safe drills
    let bad_derive =
        "#![crate_type = \"lib\"]\n#[derive(Debug)]\npub struct SessionSecret([u8; 32]);\n";
    fs::write(drills_dir.join("bad_derive.rs"), bad_derive).unwrap();
    let derive_errs = DrillSuite::new("drop_policy_derive", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver("bad_derive.rs", "sec", true, "fn main() {}\n")
        .run_collecting_errors();
    assert!(
        derive_errs.len() == 1 && derive_errs[0].contains("انتهاك تدقيق ختم التحقق"),
        "ForbiddenSecretDerive must still fail on safe drills: {derive_errs:?}"
    );

    let unsealed = "#![crate_type = \"lib\"]\npub trait OpenVerifier { fn ok(&self) -> bool; }\n";
    fs::write(drills_dir.join("unsealed.rs"), unsealed).unwrap();
    let unsealed_errs = DrillSuite::new("drop_policy_unsealed", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver("unsealed.rs", "sec", true, "fn main() {}\n")
        .run_collecting_errors();
    assert!(
        unsealed_errs.len() == 1 && unsealed_errs[0].contains("انتهاك تدقيق ختم التحقق"),
        "UnsealedVerifierTrait must still fail on safe drills: {unsealed_errs:?}"
    );
}

pub(super) fn run() {
    test_drill_contract_composable_and_verifier_audit();
    test_verifier_sealing_bypasses_and_private_mod();
    test_part1_file_inclusion_and_custom_drills();
    test_part1_driver_forbid_warnings_and_macro_rules();
    drill_suite_scopes_drop_scrubbing_by_capability_and_keeps_other_audits();
}
