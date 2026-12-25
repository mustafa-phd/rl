#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};
use std::path::Path;

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_sealed_mfa_typestate.rs" => DrillContract::new("01_sealed_mfa_typestate.rs")
            .sealed_typestate(
                &["Unauthenticated", "PasswordVerified", "MfaVerified"],
                Some(("SessionState", "sealed::Sealed")),
                "AuthSession",
                &["session_id", "_state"],
                true,
            )
            .require_trait_supertrait("PasswordVerifier", "sealed::Sealed")
            .require_trait_supertrait("MfaVerifier", "sealed::Sealed")
            .require_unique_fn("complete_mfa_flow"),
        "02_validated_origin_newtype.rs" => DrillContract::new("02_validated_origin_newtype.rs")
            .require_all_fields_private("VerifiedOrigin", &["0"])
            .require_encapsulated_in_mod("VerifiedOrigin")
            .require_unique_fn("upgrade_websocket_origin"),
        "03_zero_copy_header_lifetime.rs" => DrillContract::new("03_zero_copy_header_lifetime.rs")
            .require_unique_fn("extract_header_value")
            .forbid_call("to_string")
            .forbid_call("to_owned")
            .forbid_call("to_ascii_lowercase")
            .forbid_call("to_ascii_uppercase")
            .forbid_call("to_lowercase")
            .forbid_call("to_uppercase")
            .forbid_call("to_vec")
            .forbid_call("into_owned")
            .forbid_call("clone")
            .forbid_call("leak")
            .forbid_call("collect")
            .forbid_idents(&["String", "Vec", "Box", "Cow", "format"])
            .require_unique_fn("select_stricter_policy"),
        "04_exhaustive_policy_match.rs" => DrillContract::new("04_exhaustive_policy_match.rs")
            .require_enum_variants(
                "FetchSite",
                &[
                    "SameOrigin",
                    "SameSite",
                    "CrossSite",
                    "NoneHeader",
                    "Unknown",
                ],
            )
            .require_unique_fn("evaluate_mutation_policy")
            .forbid_wildcard_match_arms(),
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    suite.assert_contract_self_checks(&[
        (
            "01_sealed_mfa_typestate.rs",
            "public MfaVerified tuple field",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(pub ());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "public AuthSession::session_id field",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { pub session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "unsealed PasswordVerifier trait",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "pub mod sealed escape",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    pub mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "pub(crate) mod sealed escape",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    pub(crate) mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "01_sealed_mfa_typestate.rs",
            "root-level unencapsulated AuthSession",
            r#"
use std::marker::PhantomData;
mod sealed { pub trait Sealed {} }
pub trait SessionState: sealed::Sealed {}
pub struct Unauthenticated(());
pub struct PasswordVerified(());
pub struct MfaVerified(());
pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
pub trait PasswordVerifier: sealed::Sealed {}
pub trait MfaVerifier: sealed::Sealed {}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            "public VerifiedOrigin inner field",
            r#"
#[cfg(not(test))]
mod origin_gate {
    pub struct VerifiedOrigin(pub String);
}
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            "root-level unencapsulated VerifiedOrigin",
            r#"
pub struct VerifiedOrigin(String);
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "to_string allocation in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = raw_headers.to_string();
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "to_owned allocation bypass in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = raw_headers.to_owned();
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "to_ascii_lowercase allocation bypass in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = raw_headers.to_ascii_lowercase();
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "format! allocation bypass in extract_header_value",
            r#"
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = format!("{raw_headers}");
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            "allocation hidden in private helper function",
            r#"
fn normalize_helper(input: &str) -> String {
    input.to_string()
}
pub fn extract_header_value<'a>(raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    let _ = normalize_helper(raw_headers);
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            "missing Unknown variant in FetchSite",
            r#"
#[cfg(not(test))]
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => todo!(),
        FetchSite::SameSite | FetchSite::CrossSite | FetchSite::NoneHeader => todo!(),
    }
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            "wildcard match arm in evaluate_mutation_policy",
            r#"
#[cfg(not(test))]
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => todo!(),
        _ => todo!(),
    }
}
"#,
        ),
    ]);

    let valid_cases = [
        (
            "01_sealed_mfa_typestate.rs",
            r#"
#[cfg(not(test))]
mod auth {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Unauthenticated(());
    pub struct PasswordVerified(());
    pub struct MfaVerified(());
    pub struct AuthSession<State: SessionState> { session_id: String, _state: PhantomData<fn() -> State> }
    pub trait PasswordVerifier: sealed::Sealed {}
    pub trait MfaVerifier: sealed::Sealed {}
}
pub fn complete_mfa_flow() {}
"#,
        ),
        (
            "02_validated_origin_newtype.rs",
            r#"
#[cfg(not(test))]
mod origin_gate {
    pub struct VerifiedOrigin(String);
}
pub fn upgrade_websocket_origin() {}
"#,
        ),
        (
            "03_zero_copy_header_lifetime.rs",
            r#"
pub fn extract_header_value<'a>(_raw_headers: &'a str, _target_name: &str) -> Option<&'a str> {
    todo!()
}
pub fn select_stricter_policy<'a>(_primary: &'a str, _fallback: &'a str) -> &'a str {
    todo!()
}
"#,
        ),
        (
            "04_exhaustive_policy_match.rs",
            r#"
#[cfg(not(test))]
pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }
pub fn evaluate_mutation_policy(site: FetchSite) -> bool {
    match site {
        FetchSite::SameOrigin => todo!(),
        FetchSite::SameSite => todo!(),
        FetchSite::CrossSite => todo!(),
        FetchSite::NoneHeader => todo!(),
        FetchSite::Unknown => todo!(),
    }
}
"#,
        ),
    ];

    for (drill, valid_src) in valid_cases {
        assert!(
            drill_contract(drill)
                .verify_for_test_harness(valid_src)
                .is_ok(),
            "self-check: valid drill source must be accepted for {drill}"
        );
    }

    // فحص سلبي: وضع تعريف `enum FetchSite { ... }` داخل سلاسل نصية ("...", r#"..."#, c"...") يجب أن يفشل الحارس
    for lit_enum in [
        "\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
        "r#\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"#",
        "c\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
    ] {
        let spoof = format!(
            "pub enum FetchSite {{ SameOrigin }} pub fn evaluate_mutation_policy(site: FetchSite) -> bool {{ let _d = {lit_enum}; match site {{ FetchSite::SameOrigin => todo!() }} }}"
        );
        assert!(
            drill_contract("04_exhaustive_policy_match.rs")
                .verify_for_test_harness(&spoof)
                .is_err(),
            "self-check: string-literal enum spoof {lit_enum} must be rejected for 04_exhaustive_policy_match.rs"
        );
    }
}

fn render_driver(template: &str, src_path: &Path) -> String {
    template.replace("__DRILL_PATH__", &format!("{src_path:?}"))
}

fn compile_and_run_driver(
    out_dir: &Path,
    driver_name: &str,
    driver_source: &str,
) -> Result<(), String> {
    DrillSuite::compile_and_run_driver(out_dir, driver_name, driver_source, &["--cfg", "test"])
}

fn verify_drill_01(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("01_sealed_mfa_typestate.rs");
    let driver = render_driver(include_str!("drivers/drill_01.rs.tmpl"), &src_path);

    compile_and_run_driver(out_dir, "drill_01_harness", &driver)
}

fn verify_drill_02(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("02_validated_origin_newtype.rs");
    let driver = render_driver(include_str!("drivers/drill_02.rs.tmpl"), &src_path);

    compile_and_run_driver(out_dir, "drill_02_harness", &driver)
}

fn verify_drill_03(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("03_zero_copy_header_lifetime.rs");
    let driver = render_driver(include_str!("drivers/drill_03.rs.tmpl"), &src_path);

    compile_and_run_driver(out_dir, "drill_03_harness", &driver)
}

fn verify_drill_04(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("04_exhaustive_policy_match.rs");

    // Pass 1: التحقق من الترجمة النظيفة والسلوك الصحيح للحالات الخمس الأصلية
    let pass1_driver = render_driver(include_str!("drivers/drill_04_pass1.rs.tmpl"), &src_path);
    compile_and_run_driver(out_dir, "drill_04_pass1_harness", &pass1_driver)?;

    // Pass 2: اختبار الكناري التحولي — حقن متغير سادس اصطناعي واشتراط فشل المترجم بـ E0004
    let pass2_driver = render_driver(include_str!("drivers/drill_04_pass2.rs.tmpl"), &src_path);
    DrillSuite::compile_expect_error(
        out_dir,
        "drill_04_pass2_canary",
        &pass2_driver,
        &["--cfg", "test"],
        "error[E0004]",
        "__ExhaustivenessCanary",
        "انتهاك التغطية الشاملة (فشل اختبار الكناري E0004): قبلت `evaluate_mutation_policy` المتغير الاصطناعي `FetchSite::__ExhaustivenessCanary`، ما يثبت وجود ذراع شاملة (`_`) أو ربط عام أو `matches!`. طابق كل حالات `FetchSite` صراحةً.",
    )
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_06", env!("CARGO_MANIFEST_DIR"))
        .allow_cfg_not_test_drills()
        .add_custom_contract(
            drill_contract("01_sealed_mfa_typestate.rs"),
            verify_drill_01,
        )
        .add_custom_contract(
            drill_contract("02_validated_origin_newtype.rs"),
            verify_drill_02,
        )
        .add_custom_contract(
            drill_contract("03_zero_copy_header_lifetime.rs"),
            verify_drill_03,
        )
        .add_custom_contract(
            drill_contract("04_exhaustive_policy_match.rs"),
            verify_drill_04,
        );
    assert_drill_contract_self_checks(&suite);
    suite.run();
}
