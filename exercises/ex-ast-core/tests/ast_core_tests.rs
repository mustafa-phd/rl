//! الاختبارات الذاتية الأساسية والنظافة البنيوية لحزمة `ex-ast-core` (`harness = false`).

#![forbid(unsafe_code)]

#[cfg(feature = "verifier-audit")]
#[path = "common/drop_and_taxonomy_hardening.rs"]
mod drop_and_taxonomy_hardening;
#[cfg(feature = "verifier-audit")]
#[path = "common/drop_and_taxonomy_wave2.rs"]
mod drop_and_taxonomy_wave2;
#[path = "common/hygiene_support.rs"]
mod hygiene_support;
#[cfg(feature = "verifier-audit")]
#[path = "common/wave21_drop_audit_bypasses.rs"]
mod wave21_drop_audit_bypasses;
#[cfg(feature = "verifier-audit")]
#[path = "common/wave38a_drop_audit_soundness.rs"]
mod wave38a_drop_audit_soundness;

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
        pub enum SafeAuth<'a> {
            ApiKey { raw_key: SecretString },
            SessionToken { raw_token: SecretStr<'a> },
            Bearer { mac: CtDigest32 },
        }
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

    // Track 2: compositional secret taxonomy catches password_hash, csrf_token, session_id, session_token
    let web_src = r#"
        #[derive(Debug, Clone)]
        pub struct UserRecord { pub id: u64, pub password_hash: String }
        #[derive(Debug, Clone)]
        pub struct SessionRecord { pub session_id: String, pub csrf_token: String }
        #[derive(Debug, Clone)]
        pub struct LoginResponse { pub session_token: String }
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct PublicMeta {
            pub public_key: String,
            pub key_id: String,
            pub token_type: String,
            pub token_count: usize,
            pub hash_alg: String,
            pub session_ttl: u64,
            pub signature_mac: [u8; 32],
        }
    "#;
    let web_findings = audit_verifier_sealing(web_src).expect("parse web_src");
    let has_web = |n: &str, k: VerifierAuditKind| {
        web_findings.iter().any(|f| f.item_name == n && f.kind == k)
    };
    for name in ["UserRecord", "SessionRecord", "LoginResponse"] {
        assert!(
            has_web(name, VerifierAuditKind::ForbiddenSecretDerive),
            "{name} must trigger ForbiddenSecretDerive"
        );
        assert!(
            has_web(name, VerifierAuditKind::MissingSecretDropScrubbing),
            "{name} must trigger MissingSecretDropScrubbing"
        );
    }
    assert!(
        !web_findings.iter().any(|f| f.item_name == "PublicMeta"),
        "PublicMeta must not be falsely flagged: {web_findings:?}"
    );
}

fn test_secret_taxonomy_classifier() {
    use ex_ast_core::secret_taxonomy::{
        is_secret_field_name, is_token_issuer_fn_name, is_token_issuer_impl_type,
        is_token_issuer_method_name,
    };
    for secret in [
        "password_hash",
        "csrf_token",
        "session_id",
        "session_token",
        "reset_token",
        "api_key",
        "hmac_key",
        "expected_mac",
    ] {
        assert!(
            is_secret_field_name(secret),
            "expected secret field: {secret}"
        );
    }
    for non_secret in [
        "public_key",
        "key_id",
        "token_type",
        "token_count",
        "hash_alg",
        "session_ttl",
        "signature_mac",
        "expected_pkce_digest",
    ] {
        assert!(
            !is_secret_field_name(non_secret),
            "unexpected secret classification for non-secret field: {non_secret}"
        );
    }
    assert!(is_token_issuer_fn_name("create_session"));
    assert!(!is_token_issuer_fn_name("create_user"));
    assert!(is_token_issuer_impl_type("SessionManager"));
    assert!(is_token_issuer_method_name("create_session"));

    use ex_ast_core::secret_taxonomy::is_secret_type_name;
    assert!(is_secret_type_name("SecretConfig"));
    assert!(is_secret_type_name("HmacGuard"));
    assert!(!is_secret_type_name("SecretError"));
    assert!(!is_secret_type_name("PublicKeyConfig"));
    assert!(!is_secret_type_name("VerifiedTokenInfo"));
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
fn test_diverging_preconds_macros_and_lazy_ops() {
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

    // Track 1: lazy &&/|| RHS containing required callee must be rejected
    let lazy_and = r#"
        fn write_reg(reg: *mut u32, val: u32, ready: bool) -> bool {
            ready && { unsafe { core::ptr::write_volatile(reg, val); } true }
        }
    "#;
    let parsed_and = ParsedSource::parse(lazy_and).expect("parse lazy_and");
    assert!(
        !parsed_and
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_and, "write_volatile"),
        "lazy && RHS volatile write must be rejected"
    );

    let lazy_or = r#"
        fn write_reg(reg: *mut u32, val: u32, skip: bool) -> bool {
            skip || { unsafe { core::ptr::write_volatile(reg, val); } true }
        }
    "#;
    let parsed_or = ParsedSource::parse(lazy_or).expect("parse lazy_or");
    assert!(
        !parsed_or
            .fn_body("write_reg")
            .expect("fn")
            .has_only_diverging_preconditions_in_source(&parsed_or, "write_volatile"),
        "lazy || RHS volatile write must be rejected"
    );
}

#[cfg(feature = "taint")]
fn test_diverging_preconds_return_guards() {
    // Track 1: non-error value return / bare return / Ok / Some must NOT count as diverging guards
    for (label, src) in [
        (
            "value_return",
            r#"
            fn f(worker_id: u64, reg: *mut u32, val: u32) -> u64 {
                if worker_id <= u16::MAX as u64 { return worker_id; }
                unsafe { core::ptr::write_volatile(reg, val); }
                worker_id
            }
            "#,
        ),
        (
            "bare_return",
            r#"
            fn f(skip: bool, reg: *mut u32, val: u32) {
                if skip { return; }
                unsafe { core::ptr::write_volatile(reg, val); }
            }
            "#,
        ),
        (
            "return_ok",
            r#"
            fn f(skip: bool, reg: *mut u32, val: u32) -> Result<(), &'static str> {
                if skip { return Ok(()); }
                unsafe { core::ptr::write_volatile(reg, val); }
                Ok(())
            }
            "#,
        ),
        (
            "return_some",
            r#"
            fn f(skip: bool, reg: *mut u32, val: u32) -> Option<u32> {
                if skip { return Some(0); }
                unsafe { core::ptr::write_volatile(reg, val); }
                Some(val)
            }
            "#,
        ),
    ] {
        let p = ParsedSource::parse(src).expect("parse non-error return");
        assert!(
            !p.fn_body("f")
                .expect("fn")
                .has_only_diverging_preconditions_in_source(&p, "write_volatile"),
            "{label} must be rejected as non-diverging guard"
        );
    }

    // Track 1: Err(...) and None returns remain valid diverging error guards
    for (label, src) in [
        (
            "return_err",
            r#"
            fn f(reg: *mut u32, val: u32) -> Result<(), &'static str> {
                if reg.is_null() { return Err("null"); }
                unsafe { core::ptr::write_volatile(reg, val); }
                Ok(())
            }
            "#,
        ),
        (
            "return_none",
            r#"
            fn f(reg: *mut u32, val: u32) -> Option<()> {
                if reg.is_null() { return None; }
                unsafe { core::ptr::write_volatile(reg, val); }
                Some(())
            }
            "#,
        ),
    ] {
        let p = ParsedSource::parse(src).expect("parse err/none return");
        assert!(
            p.fn_body("f")
                .expect("fn")
                .has_only_diverging_preconditions_in_source(&p, "write_volatile"),
            "{label} must be accepted as valid diverging error guard"
        );
    }
}

#[cfg(feature = "taint")]
fn test_diverging_preconds() {
    test_diverging_preconds_macros_and_lazy_ops();
    test_diverging_preconds_return_guards();
}

fn main() {
    test_core_parse_and_verifier_audit();
    test_secret_taxonomy_classifier();
    #[cfg(feature = "verifier-audit")]
    {
        wave21_drop_audit_bypasses::run();
        drop_and_taxonomy_hardening::run();
        drop_and_taxonomy_wave2::run();
        wave38a_drop_audit_soundness::run();
    }
    #[cfg(feature = "taint")]
    test_diverging_preconds();
    test_hygiene();
    println!("ex-ast-core self-tests: all groups passed.");
}
