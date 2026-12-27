//! الاختبارات الذاتية الأساسية والنظافة البنيوية لحزمة `ex-ast-core` (`harness = false`).

#![forbid(unsafe_code)]

#[path = "common/hygiene_support.rs"]
mod hygiene_support;
#[cfg(feature = "verifier-audit")]
#[path = "common/wave21_drop_audit_bypasses.rs"]
mod wave21_drop_audit_bypasses;

use std::path::{Path, PathBuf};

use ex_ast_core::ParsedSource;
#[cfg(feature = "verifier-audit")]
use ex_ast_core::{VerifierAuditKind, audit_parsed_verifiers, audit_verifier_sealing};

fn crate_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn test_core_parse_and_verifier_audit() {
    let enum_src = "#[non_exhaustive]\npub enum Status { Ok, Err }\n";
    let enum_parsed = ParsedSource::parse(enum_src).expect("enum parses");
    let injected = enum_parsed
        .inject_enum_variant(enum_src, "Status", "__Canary")
        .expect("inject_enum_variant must succeed");
    assert!(injected.contains("__Canary"));

    #[cfg(feature = "verifier-audit")]
    test_verifier_audit_checks();
}

#[cfg(feature = "verifier-audit")]
fn test_verifier_audit_checks() {
    let smoke =
        ParsedSource::parse("pub trait UnsealedSmokeVerifier {}").expect("smoke sample parses");
    assert_eq!(
        audit_parsed_verifiers(&smoke).len(),
        1,
        "audit_parsed_verifiers must flag unsealed *Verifier trait"
    );

    let src = r#"
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum GatewayAuth { ApiKey { raw_key: String, scope: String }, BearerToken { mac: [u8; 32] } }
        #[derive(Clone, PartialEq, Eq)]
        pub struct GatewayRequest { pub auth: GatewayAuth }
        #[derive(Debug, Clone)]
        pub enum SecretPayload { ApiKey(String), None }
        pub struct OtpVerifier { expected_code: String }
    "#;
    let fs = audit_verifier_sealing(src).expect("parse");
    let has = |n: &str, k: VerifierAuditKind| fs.iter().any(|f| f.item_name == n && f.kind == k);
    let auth = fs
        .iter()
        .find(|f| {
            f.item_name == "GatewayAuth" && f.kind == VerifierAuditKind::ForbiddenSecretDerive
        })
        .expect("GatewayAuth ForbiddenSecretDerive");
    assert_eq!(
        auth.forbidden_derives,
        vec!["Clone", "Debug", "Eq", "PartialEq"]
    );
    assert!(has(
        "GatewayAuth",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
    assert!(has(
        "GatewayRequest",
        VerifierAuditKind::ForbiddenSecretDerive
    ));
    assert!(has(
        "SecretPayload",
        VerifierAuditKind::ForbiddenSecretDerive
    ));
    assert!(has(
        "SecretPayload",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));
    assert!(has(
        "OtpVerifier",
        VerifierAuditKind::MissingSecretDropScrubbing
    ));

    let safe_src = r#"
        pub enum SafeAuth { ApiKey { raw_key: SecretString }, Bearer { mac: CtDigest32 } }
        #[derive(ZeroizeOnDrop)]
        pub struct ScrubbedKey { raw_key: String }
        pub struct ManualDropOtp { expected_code: String }
        impl Drop for ManualDropOtp { fn drop(&mut self) { self.expected_code.zeroize(); } }
    "#;
    let findings = audit_verifier_sealing(safe_src).expect("parse");
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");

    let clear_src = r#"
        pub struct WeakDropOtp { expected_code: String }
        impl Drop for WeakDropOtp { fn drop(&mut self) { self.expected_code.clear(); } }
    "#;
    let clear_findings = audit_verifier_sealing(clear_src).expect("parse");
    assert!(clear_findings.iter().any(|f| {
        f.item_name == "WeakDropOtp"
            && f.kind == VerifierAuditKind::MissingSecretDropScrubbing
            && f.detail.contains("expected_code")
    }));
}

fn test_hygiene() {
    let src_dir = crate_src_dir();
    let ast_dir = src_dir.join("ast");

    hygiene_support::assert_src_file_line_budget(&src_dir, 600);
    hygiene_support::assert_file_line_budget(
        &ast_dir.join("mod.rs"),
        60,
        "src/ast/mod.rs must remain a thin facade",
    );
    hygiene_support::assert_visit_impl_budget(&src_dir, 10);
    hygiene_support::assert_no_forbidden_patterns_in_dir(&src_dir, &["parse_terminated.parse2"]);
    hygiene_support::assert_no_forbidden_patterns_in_dir(
        &ast_dir,
        &[".to_token_stream().to_string()", "strip_ws"],
    );
    hygiene_support::assert_no_forbidden_patterns_in_dir(
        &ast_dir.join("cfg"),
        &[".tokens.clone()"],
    );
    hygiene_support::assert_no_forbidden_patterns_in_file(
        &ast_dir.join("attrs.rs"),
        &[".tokens.clone()"],
    );
    hygiene_support::assert_forbid_unsafe_code_preserved(&[src_dir.join("lib.rs")]);
}

#[cfg(feature = "taint")]
fn test_diverging_preconds() {
    let src = r#"
        macro_rules! skip_if {
            ($cond:expr, $body:block) => {
                if !$cond { $body }
            };
        }
        fn write_reg(reg: *mut u32, val: u32, skip: bool) {
            skip_if!(skip, {
                unsafe { core::ptr::write_volatile(reg, val); }
            });
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let f = parsed.fn_body("write_reg").expect("fn write_reg");
    assert!(
        !f.has_only_diverging_preconditions_in_source(&parsed, "write_volatile"),
        "skip_if! wrapping volatile write in Stmt::Macro must be rejected"
    );

    let bad = r#"
        fn write_reg(reg: *mut u32, val: u32) {
            external_skip!(unsafe { core::ptr::write_volatile(reg, val); });
        }
    "#;
    let parsed_bad = ParsedSource::parse(bad).expect("parse bad");
    assert!(
        !parsed_bad
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_bad, "write_volatile")
    );

    let ok = r#"
        fn write_reg(reg: *mut u32, val: u32) {
            assert!(!reg.is_null());
            unsafe { core::ptr::write_volatile(reg, val); }
        }
    "#;
    let parsed_ok = ParsedSource::parse(ok).expect("parse ok");
    assert!(
        parsed_ok
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_ok, "write_volatile")
    );
}

fn main() {
    test_core_parse_and_verifier_audit();
    #[cfg(feature = "verifier-audit")]
    wave21_drop_audit_bypasses::run();
    #[cfg(feature = "taint")]
    test_diverging_preconds();
    test_hygiene();
    println!("ex-ast-core self-tests: all groups passed.");
}
