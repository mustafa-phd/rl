#![cfg(test)]
#![forbid(unsafe_code)]

use ex_guard_kit::CompileErrorInFnSpec;
mod drill_drivers;
mod drills_self_checks;

use ex_guard_kit::{DrillContract, DrillSuite, ParsedSource};
use std::fs;
use std::path::Path;
use std::process::Command;

const NO_UNSAFE_MSG: &str = "انتهاك ثابت الأمان: يُمنع استخدام `unsafe` في ملفات تدريبات المستوى 6.";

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
            .forbid_any_unsafe(NO_UNSAFE_MSG),
        "02_validated_origin_newtype.rs" => DrillContract::new("02_validated_origin_newtype.rs")
            .private_encapsulated_struct("VerifiedOrigin", &["0"])
            .require_unique_fn("upgrade_websocket_origin")
            .forbid_any_unsafe(NO_UNSAFE_MSG),
        "03_zero_copy_header_lifetime.rs" => DrillContract::new("03_zero_copy_header_lifetime.rs")
            .require_unique_fn("extract_header_value")
            .forbid_calls(&[
                "to_string",
                "to_owned",
                "to_ascii_lowercase",
                "to_ascii_uppercase",
                "to_lowercase",
                "to_uppercase",
                "to_vec",
                "into_owned",
                "clone",
                "leak",
                "collect",
            ])
            .forbid_idents(&["String", "Vec", "Box", "Cow", "format"])
            .require_unique_fn("select_stricter_policy")
            .forbid_any_unsafe(NO_UNSAFE_MSG),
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
            .forbid_any_unsafe(NO_UNSAFE_MSG),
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

    let raw_src = fs::read_to_string(&src_path)
        .map_err(|err| format!("تعذّرت قراءة ملف التدريب 04 لاختبار الكناري: {err}"))?;
    let canary_src = inject_fetch_site_canary(&raw_src)?;
    DrillSuite::compile_expect_error_in_fn(
        out_dir,
        CompileErrorInFnSpec {
            name: "drill_04_pass2_canary",
            src: &canary_src,
            args: &["--crate-type", "lib", "-F", "unsafe_code"],
            target_fn: "evaluate_mutation_policy",
            code: "E0004",
            sym: "__ExhaustivenessCanary",
            ok_msg: "انتهاك التغطية الشاملة (فشل اختبار الكناري E0004): قبلت `evaluate_mutation_policy` المتغير الاصطناعي `FetchSite::__ExhaustivenessCanary`، ما يثبت وجود ذراع شاملة (`_`) أو ربط عام أو `matches!`. طابق كل حالات `FetchSite` صراحةً.",
        },
    )
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_06", env!("CARGO_MANIFEST_DIR"))
        .add_lib_drills_with_contracts(drill_drivers::LIB_DRILL_SPECS, drill_contract)
        .add_custom_contract(
            drill_contract("04_exhaustive_policy_match.rs"),
            verify_drill_04,
        )
        .expect_external_compile_fails(drill_drivers::EXTERNAL_PROBES)
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);

    let bypasses = drills_self_checks::all_bypass_cases();
    suite.assert_contract_self_checks(&bypasses);
    drills_self_checks::assert_valid_cases();
    drills_self_checks::assert_secret_and_totp_hardening_guards();
    assert_canary_injector_edge_cases();
    suite.run();
}
