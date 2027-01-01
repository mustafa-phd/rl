//! اختبارات واجهة السطر `ex-guard-audit` وتدقيق حالات الأنواع والأمان المنقولة من `ex-guard-kit`.

use std::fs;

use ex_guard_audit::{
    ParsedSource, TypestateAuditKind, audit_auth_extractor_encapsulation, audit_session_auth_drift,
    audit_typestate,
};

fn test_function_local_typestate_audit() {
    // 1. Unencapsulated generic typestate inside a function body (as produced by snippet wrapping)
    let fn_local_bad = r#"
fn __ex_guard_audit_snippet() {
    use std::marker::PhantomData;
    pub struct Draft;
    pub struct Published;
    pub struct Doc<S> {
        pub title: String,
        _state: PhantomData<S>,
    }
    impl Doc<Draft> {
        pub fn new(title: String) -> Self {
            Self { title, _state: PhantomData }
        }
    }
    let _d = Doc::<Draft>::new(String::new());
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(fn_local_bad).expect("parse fn_local_bad");
    let findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed).with_typestate_options(true, true),
    );
    let kinds: Vec<TypestateAuditKind> = findings.iter().map(|f| f.kind).collect();
    assert_eq!(findings.len(), 4, "expected 4 findings: {findings:?}");
    assert!(kinds.contains(&TypestateAuditKind::UnencapsulatedStruct));
    assert!(kinds.contains(&TypestateAuditKind::PublicField));
    assert!(kinds.contains(&TypestateAuditKind::CovariantPhantomData));
    assert!(kinds.contains(&TypestateAuditKind::UnsealedStateBound));

    // 2. Sibling `mod sealed` + `use sealed::Sealed` inside a function body satisfies
    //    `has_sealed_trait_bound`, while the function itself still does NOT count as a `mod`
    //    encapsulation boundary, and publicly constructible sealed markers are still caught.
    let fn_local_sealed_sibling = r#"
fn demo() {
    use std::marker::PhantomData;
    mod sealed {
        pub trait Sealed {}
        impl Sealed for super::Open {}
    }
    use sealed::Sealed;
    pub struct Open;
    pub struct Conn<S: Sealed> {
        id: u64,
        _state: PhantomData<fn() -> S>,
    }
    let _ = 1;
}
"#;
    let parsed_sibling = ParsedSource::parse_preserving_tests(fn_local_sealed_sibling)
        .expect("parse fn_local_sealed_sibling");
    let sibling_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed_sibling).with_typestate_options(true, true),
    );
    let sibling_kinds: Vec<TypestateAuditKind> = sibling_findings.iter().map(|f| f.kind).collect();
    assert!(
        !sibling_kinds.contains(&TypestateAuditKind::UnsealedStateBound),
        "sibling mod sealed inside fn must satisfy has_sealed_trait_bound: {sibling_findings:?}"
    );
    assert!(
        sibling_kinds.contains(&TypestateAuditKind::UnencapsulatedStruct),
        "fn body must not count as a mod encapsulation boundary: {sibling_findings:?}"
    );
    assert!(
        sibling_kinds.contains(&TypestateAuditKind::PubliclyConstructibleMarker),
        "pub unit marker inside fn must be flagged: {sibling_findings:?}"
    );

    // 3. Properly encapsulated `mod` inside a function body passes cleanly.
    let fn_local_good = r#"
fn demo() {
    mod conn {
        use std::marker::PhantomData;
        mod sealed {
            pub trait Sealed {}
            impl Sealed for super::Open {}
        }
        pub struct Open(());
        pub struct Conn<S: sealed::Sealed> {
            id: u64,
            _state: PhantomData<fn() -> S>,
        }
    }
}
"#;
    let parsed_good =
        ParsedSource::parse_preserving_tests(fn_local_good).expect("parse fn_local_good");
    let good_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed_good).with_typestate_options(true, true),
    );
    assert!(
        good_findings.is_empty(),
        "properly encapsulated mod inside fn must have 0 findings: {good_findings:?}"
    );

    // 4. Non-generic paired transitions inside a function body are audited.
    let fn_local_paired = r#"
fn demo() {
    pub struct RawInput {
        data: String,
    }
    pub struct ValidatedInput {
        pub data: String,
    }
    impl RawInput {
        pub fn validate(self) -> ValidatedInput {
            ValidatedInput { data: self.data }
        }
    }
}
"#;
    let parsed_paired =
        ParsedSource::parse_preserving_tests(fn_local_paired).expect("parse fn_local_paired");
    let paired_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed_paired).with_typestate_options(true, true),
    );
    let paired_kinds: Vec<TypestateAuditKind> = paired_findings.iter().map(|f| f.kind).collect();
    assert!(
        paired_kinds.contains(&TypestateAuditKind::UnencapsulatedTransition),
        "must catch unencapsulated paired transition inside fn: {paired_findings:?}"
    );
    assert!(
        paired_kinds.contains(&TypestateAuditKind::TransitionTargetPublicField),
        "must catch public field on transition target inside fn: {paired_findings:?}"
    );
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
    ex_guard_audit::json_mini::push_json_str(&mut bad_manifest, bad_file.to_str().unwrap());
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

/// # Safety
/// Caller guarantees pointer validity.
pub unsafe fn documented(p: *const u8) -> u8 {
    // SAFETY: caller guarantees pointer validity.
    unsafe { *p }
}
";
    fs::write(&clean_file, clean_src).unwrap();

    let mut clean_manifest = String::from("{\"requests\":[{\"id\":\"clean.rs\",\"path\":");
    ex_guard_audit::json_mini::push_json_str(&mut clean_manifest, clean_file.to_str().unwrap());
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

fn test_security_audit_rule_a_and_rule_b_expansions() {
    // Rule A: verify_password, verify_password_*, verify_mfa_*, verify_totp, verify_otp, complete_mfa
    let rule_a_bypasses = [
        "impl Auth { pub fn verify_password(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_password_hash(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_mfa_totp(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_totp(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn verify_otp(self, ok: bool) -> Authed { todo!() } }",
        "impl Auth { pub fn complete_mfa(self, ok: bool) -> Authed { todo!() } }",
    ];
    for src in rule_a_bypasses {
        let parsed = ParsedSource::parse_or_panic(src);
        let findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed));
        assert!(
            !findings.is_empty(),
            "يجب أن ترصد القاعدة A معامل bool في دالة المصادقة: {src}"
        );
    }

    let rule_a_clean = r#"
        impl Auth {
            pub fn verify_password(self, verifier: &PasswordVerifier, raw: &str) -> Result<Authed, ()> {
                let _ = (verifier, raw);
                Err(())
            }
            pub fn complete_mfa(self, verifier: &MfaVerifier, code: &str) -> Result<Authed, ()> {
                let _ = (verifier, code);
                Err(())
            }
        }
    "#;
    let parsed_clean_a = ParsedSource::parse_or_panic(rule_a_clean);
    let clean_a = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed_clean_a));
    assert!(
        clean_a.is_empty(),
        "يجب ألا تطلق القاعدة A إنذارًا كاذبًا مع دوال التحقق المؤمّنة: {clean_a:?}"
    );

    // Rule B: StoredPasskey, AuthSession, ScopedToken, CanonicalEmail, AdmittedRequest
    for struct_name in [
        "StoredPasskey",
        "AuthSession",
        "ScopedToken",
        "CanonicalEmail",
        "AdmittedRequest",
    ] {
        let exposed = format!("pub struct {struct_name} {{ pub raw: String }}");
        let parsed_exposed = ParsedSource::parse_or_panic(&exposed);
        let findings =
            audit_auth_extractor_encapsulation(&ex_guard_audit::AuditContext::new(&parsed_exposed));
        assert!(
            !findings.is_empty(),
            "يجب أن ترصد القاعدة B الحقول العامة في البنية `{struct_name}`"
        );

        let sealed = format!("pub struct {struct_name} {{ raw: String }}");
        let parsed_sealed = ParsedSource::parse_or_panic(&sealed);
        let sealed_findings =
            audit_auth_extractor_encapsulation(&ex_guard_audit::AuditContext::new(&parsed_sealed));
        assert!(
            sealed_findings.is_empty(),
            "يجب أن تقبل القاعدة B البنية `{struct_name}` عندما تكون حقولها خاصة: {sealed_findings:?}"
        );
    }
}

pub(super) fn run() {
    test_function_local_typestate_audit();
    test_ex_guard_audit_cli_json_and_inline_cfg_test_regression();
    test_security_audit_rule_a_and_rule_b_expansions();
}
