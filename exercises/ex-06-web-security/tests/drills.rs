#![forbid(unsafe_code)]

mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite, ParsedSource};
use std::fs;
use std::path::Path;
use std::process::Command;

const DRILL01_FORGE_MFA_MARKER_PROBE: &str = r#"
extern crate ex06_drill_01;

fn main() {
    let _ = ex06_drill_01::auth::MfaVerified(());
}
"#;

const DRILL01_FORGE_SESSION_PROBE: &str = r#"
extern crate ex06_drill_01;

fn main() {
    let _ = ex06_drill_01::auth::AuthSession::<ex06_drill_01::auth::MfaVerified> {
        session_id: String::from("forged"),
        _state: std::marker::PhantomData,
    };
}
"#;

const DRILL01_EXTERNAL_SESSION_STATE_PROBE: &str = r#"
extern crate ex06_drill_01;

struct ForgedState;
impl ex06_drill_01::auth::SessionState for ForgedState {}

fn main() {}
"#;

const DRILL01_EXTERNAL_PWD_VERIFIER_PROBE: &str = r#"
extern crate ex06_drill_01;

struct ForgedPwdVerifier;
impl ex06_drill_01::auth::PasswordVerifier for ForgedPwdVerifier {
    fn verify_password(&self, _password: &str) -> bool {
        todo!()
    }
}

fn main() {}
"#;

const DRILL01_EXTERNAL_MFA_VERIFIER_PROBE: &str = r#"
extern crate ex06_drill_01;

struct ForgedMfaVerifier;
impl ex06_drill_01::auth::MfaVerifier for ForgedMfaVerifier {
    fn verify_mfa(&self, _otp_code: &str) -> bool {
        todo!()
    }
}

fn main() {}
"#;

const DRILL01_INVALID_STATE_HANDOFF_PROBE: &str = r#"
extern crate ex06_drill_01;

fn require_mfa(_session: ex06_drill_01::auth::AuthSession<ex06_drill_01::auth::MfaVerified>) {}

fn main() {
    let unauthenticated =
        ex06_drill_01::auth::AuthSession::new("sess-1").expect("non-empty session id");
    require_mfa(unauthenticated);
}
"#;

const DRILL02_FORGE_ORIGIN_TUPLE_PROBE: &str = r#"
extern crate ex06_drill_02;

fn main() {
    let _ = ex06_drill_02::origin_gate::VerifiedOrigin(String::from("https://evil.example"));
}
"#;

const DRILL02_FORGE_ORIGIN_STRUCT_PROBE: &str = r#"
extern crate ex06_drill_02;

fn main() {
    let _ = ex06_drill_02::origin_gate::VerifiedOrigin {
        0: String::from("https://evil.example"),
    };
}
"#;

fn reject_unsafe_code(parsed: &ParsedSource, _raw: &str) -> Result<(), String> {
    if parsed.has_any_unsafe_code() {
        return Err(
            "انتهاك ثابت الأمان: يُمنع استخدام `unsafe` في ملفات تدريبات المستوى 6.".to_string(),
        );
    }
    Ok(())
}

pub(crate) fn drill_contract(file_name: &str) -> DrillContract {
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
            .require_unique_fn("complete_mfa_flow")
            .custom(reject_unsafe_code),
        "02_validated_origin_newtype.rs" => DrillContract::new("02_validated_origin_newtype.rs")
            .require_all_fields_private("VerifiedOrigin", &["0"])
            .require_encapsulated_in_mod("VerifiedOrigin")
            .require_unique_fn("upgrade_websocket_origin")
            .custom(reject_unsafe_code),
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
            .require_unique_fn("select_stricter_policy")
            .custom(reject_unsafe_code),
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
            .forbid_wildcard_match_arms()
            .custom(reject_unsafe_code),
        other => panic!("unexpected drill file name: {other}"),
    }
}

fn inject_fetch_site_canary(raw_src: &str) -> Result<String, String> {
    ParsedSource::parse(raw_src)?.inject_enum_variant(
        raw_src,
        "FetchSite",
        "__ExhaustivenessCanary",
    )
}

fn assert_canary_injector_edge_cases() {
    let with_noise = concat!(
        "/* enum FetchSite { InBlockComment } */\r\n",
        "const S: &str = \"enum FetchSite { InString }\";\r\n",
        "pub enum\r\n",
        "    FetchSite\r\n",
        "{\r\n",
        "    SameOrigin,\r\n",
        "}\r\n",
    );
    let injected = inject_fetch_site_canary(with_noise)
        .expect("AST injector must handle comments/strings/multiline/CRLF");
    let reparsed = ParsedSource::parse(&injected).expect("injected FetchSite source must parse");
    assert!(
        reparsed.enum_has_variants("FetchSite", &["SameOrigin", "__ExhaustivenessCanary"]),
        "canary variant must be injected into the production FetchSite enum"
    );
    assert!(
        inject_fetch_site_canary("#[cfg(test)] enum FetchSite { Decoy }").is_err(),
        "#[cfg(test)] decoy enum must be rejected"
    );
    assert!(
        inject_fetch_site_canary("pub enum Other { A }").is_err(),
        "missing FetchSite enum must return Err"
    );
}

fn verify_drill_04(drills_dir: &Path, out_dir: &Path) -> Result<(), String> {
    let src_path = drills_dir.join("04_exhaustive_policy_match.rs");
    let rlib_path = out_dir.join("libex06_drill_04.rlib");

    // Pass 1: ترجمة ملف الطالب الحقيقي كمكتبة مع `-F unsafe_code` وربطه بسائق الاختبار الخارجي
    let compile_lib = Command::new("rustc")
        .args([
            "--crate-type",
            "lib",
            "--edition",
            "2024",
            "-F",
            "warnings",
            "-F",
            "forbidden_lint_groups",
            "-F",
            "unsafe_op_in_unsafe_fn",
            "-F",
            "rust_2024_compatibility",
            "-F",
            "unsafe_code",
            "--crate-name",
            "ex06_drill_04",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .map_err(|err| format!("فشل تشغيل rustc لترجمة مكتبة التدريب 04: {err}"))?;

    if !compile_lib.status.success() {
        let stderr = String::from_utf8_lossy(&compile_lib.stderr);
        return Err(format!("فشل ترجمة التدريب 04:\n{stderr}"));
    }

    let extern_arg = format!("ex06_drill_04={}", rlib_path.display());
    DrillSuite::compile_and_run_driver(
        out_dir,
        "drill_04_pass1_harness",
        include_str!("drivers/drill_04_pass1.rs.tmpl"),
        &["--extern", &extern_arg],
    )?;

    // Pass 2: اختبار الكناري التحولي المربوط بنطاق `evaluate_mutation_policy` لمنع دالة الطُعم
    let raw_src = fs::read_to_string(&src_path)
        .map_err(|err| format!("تعذّرت قراءة ملف التدريب 04 لاختبار الكناري: {err}"))?;
    let canary_src = inject_fetch_site_canary(&raw_src)?;
    DrillSuite::compile_expect_error_in_fn(
        out_dir,
        "drill_04_pass2_canary",
        &canary_src,
        &["--crate-type", "lib", "-F", "unsafe_code"],
        "evaluate_mutation_policy",
        "E0004",
        "__ExhaustivenessCanary",
        "انتهاك التغطية الشاملة (فشل اختبار الكناري E0004): قبلت `evaluate_mutation_policy` المتغير الاصطناعي `FetchSite::__ExhaustivenessCanary`، ما يثبت وجود ذراع شاملة (`_`) أو ربط عام أو `matches!`. طابق كل حالات `FetchSite` صراحةً.",
    )
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_06", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_sealed_mfa_typestate.rs"),
            "ex06_drill_01",
            true,
            include_str!("drivers/drill_01.rs.tmpl"),
        )
        .add_lib_with_driver_contract(
            drill_contract("02_validated_origin_newtype.rs"),
            "ex06_drill_02",
            true,
            include_str!("drivers/drill_02.rs.tmpl"),
        )
        .add_lib_with_driver_contract(
            drill_contract("03_zero_copy_header_lifetime.rs"),
            "ex06_drill_03",
            true,
            include_str!("drivers/drill_03.rs.tmpl"),
        )
        .add_custom_contract(
            drill_contract("04_exhaustive_policy_match.rs"),
            verify_drill_04,
        )
        .expect_external_compile_fail(
            "01_sealed_mfa_typestate.rs",
            "error[E0603]",
            "MfaVerified",
            DRILL01_FORGE_MFA_MARKER_PROBE,
            "انتهاك تغليف علامة الحالة: نجح إنشاء `auth::MfaVerified(())` خارجيًا.",
        )
        .expect_external_compile_fail(
            "01_sealed_mfa_typestate.rs",
            "error[E0451]",
            "session_id",
            DRILL01_FORGE_SESSION_PROBE,
            "انتهاك خصوصية الحقول: نجح إنشاء `auth::AuthSession` مباشرًا خارجيًا.",
        )
        .expect_external_compile_fail(
            "01_sealed_mfa_typestate.rs",
            "error[E0277]",
            "Sealed",
            DRILL01_EXTERNAL_SESSION_STATE_PROBE,
            "انتهاك ختم `SessionState`: نجح تطبيق `auth::SessionState` لنوع خارجي.",
        )
        .expect_external_compile_fail(
            "01_sealed_mfa_typestate.rs",
            "error[E0277]",
            "Sealed",
            DRILL01_EXTERNAL_PWD_VERIFIER_PROBE,
            "انتهاك ختم `PasswordVerifier`: نجح تطبيق `auth::PasswordVerifier` لنوع خارجي.",
        )
        .expect_external_compile_fail(
            "01_sealed_mfa_typestate.rs",
            "error[E0277]",
            "Sealed",
            DRILL01_EXTERNAL_MFA_VERIFIER_PROBE,
            "انتهاك ختم `MfaVerifier`: نجح تطبيق `auth::MfaVerifier` لنوع خارجي.",
        )
        .expect_external_compile_fail(
            "01_sealed_mfa_typestate.rs",
            "error[E0308]",
            "MfaVerified",
            DRILL01_INVALID_STATE_HANDOFF_PROBE,
            "انتهاك آلة الحالة: نجح تمرير `AuthSession<Unauthenticated>` إلى دالة تتطلب `AuthSession<MfaVerified>`.",
        )
        .expect_external_compile_fail(
            "02_validated_origin_newtype.rs",
            "error[E0603]",
            "VerifiedOrigin",
            DRILL02_FORGE_ORIGIN_TUPLE_PROBE,
            "انتهاك تغليف `VerifiedOrigin`: نجح إنشاء `origin_gate::VerifiedOrigin(...)` خارجيًا.",
        )
        .expect_external_compile_fail(
            "02_validated_origin_newtype.rs",
            "error[E0451]",
            "VerifiedOrigin",
            DRILL02_FORGE_ORIGIN_STRUCT_PROBE,
            "انتهاك خصوصية حقل `VerifiedOrigin`: نجح إنشاء `origin_gate::VerifiedOrigin { 0: ... }` خارجيًا.",
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);

    let bypasses = drills_self_checks::all_bypass_cases();
    suite.assert_contract_self_checks(&bypasses);
    drills_self_checks::assert_valid_cases();
    drills_self_checks::assert_secret_and_totp_hardening_guards();
    assert_canary_injector_edge_cases();
    suite.run();
}
