//! اختبارات واجهة السطر `ex-guard-audit` وتدقيق حالات الأنواع والأمان المنقولة من `ex-guard-kit`.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    ParsedSource, TypestateAuditKind, audit_app_state_and_order_by,
    audit_auth_extractor_encapsulation, audit_session_auth_drift, audit_typestate,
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
    let findings = audit_typestate(&parsed, true, true);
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
    let sibling_findings = audit_typestate(&parsed_sibling, true, true);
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
    let good_findings = audit_typestate(&parsed_good, true, true);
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
    let paired_findings = audit_typestate(&parsed_paired, true, true);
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
        let findings = audit_session_auth_drift(&parsed);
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
    let clean_a = audit_session_auth_drift(&parsed_clean_a);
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
        let findings = audit_auth_extractor_encapsulation(&parsed_exposed);
        assert!(
            !findings.is_empty(),
            "يجب أن ترصد القاعدة B الحقول العامة في البنية `{struct_name}`"
        );

        let sealed = format!("pub struct {struct_name} {{ raw: String }}");
        let parsed_sealed = ParsedSource::parse_or_panic(&sealed);
        let sealed_findings = audit_auth_extractor_encapsulation(&parsed_sealed);
        assert!(
            sealed_findings.is_empty(),
            "يجب أن تقبل القاعدة B البنية `{struct_name}` عندما تكون حقولها خاصة: {sealed_findings:?}"
        );
    }
}

fn test_batch_parse_error_fail_closed_all_audits() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let manifest = r#"{"requests":[{"id":"broken.rs","source":"fn broken( { invalid syntax","checks":["safety","verifier","typestate","jwt","ct_helpers","auth_extractor","session_auth","provenance","from_request_parts","typestate_builder_option","token_issuer_secret","app_state_and_order_by","primitive_policy_enums","ttl_store_hygiene","prod_panics","stack_buf_zeroize","blocking_in_async","invariant_zeroize_guard"]}]}"#;
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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
        "ex-guard-audit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let parsed = parse_json(stdout.trim()).expect("valid JSON");
    let findings = parsed
        .get("results")
        .and_then(JsonValue::as_array)
        .expect("results")[0]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("findings");

    let audits: Vec<&str> = findings
        .iter()
        .map(|f| {
            assert_eq!(
                f.get("kind").and_then(JsonValue::as_str),
                Some("parse_error"),
                "expected parse_error finding: {f:?}"
            );
            f.get("audit")
                .and_then(JsonValue::as_str)
                .expect("audit tag")
        })
        .collect();

    for expected in [
        "safety",
        "verifier",
        "typestate",
        "jwt",
        "ct_helpers",
        "auth_extractor",
        "session_auth",
        "provenance",
        "from_request_parts",
        "typestate_builder_option",
        "token_issuer_secret",
        "app_state_and_order_by",
        "primitive_policy_enums",
        "ttl_store_hygiene",
        "prod_panics",
        "stack_buf_zeroize",
        "blocking_in_async",
        "invariant_zeroize_guard",
    ] {
        assert!(
            audits.contains(&expected),
            "batch parse_error must be emitted for requested audit `{expected}`; got {audits:?}"
        );
    }
}

fn test_tuple_typestate_public_field_bypass() {
    let src = r#"
mod token {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Unverified(());
    impl sealed::Sealed for Unverified {}
    impl State for Unverified {}
    pub struct Token<S: State>(pub String, PhantomData<S>);
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse tuple typestate");
    let findings = audit_typestate(&parsed, true, true);
    let kinds: Vec<TypestateAuditKind> = findings.iter().map(|f| f.kind).collect();
    assert!(
        kinds.contains(&TypestateAuditKind::PublicField),
        "tuple typestate struct with `pub` field must emit PublicField: {findings:?}"
    );
    assert!(
        kinds.contains(&TypestateAuditKind::CovariantPhantomData),
        "tuple typestate struct with covariant PhantomData<S> must emit CovariantPhantomData: {findings:?}"
    );
}

fn test_app_state_recursive_secret_unwrapping_and_pub_crate() {
    let bypasses = [
        (
            "Arc<String>",
            "pub struct AppState { hmac_secret: std::sync::Arc<String> }",
        ),
        (
            "Box<alloc::vec::Vec<u8>>",
            "pub struct AppState { signing_key: Box<alloc::vec::Vec<u8>> }",
        ),
        (
            "Option<RwLock<std::string::String>>",
            "pub struct AppState { api_key: Option<tokio::sync::RwLock<std::string::String>> }",
        ),
        (
            "Mutex<[u8; 32]>",
            "pub struct AppState { pepper: std::sync::Mutex<[u8; 32]> }",
        ),
        (
            "reference &std::string::String",
            "pub struct AppState<'a> { password: &'a std::string::String }",
        ),
    ];
    for (label, src) in bypasses {
        let parsed = ParsedSource::parse_or_panic(src);
        let findings = audit_app_state_and_order_by(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "app_state_raw_secret_field"),
            "AppState raw secret bypass ({label}) must be flagged: {findings:?}"
        );
    }

    let pub_crate_src = "pub struct AppState { pub(crate) db: usize }";
    let parsed_pc = ParsedSource::parse_or_panic(pub_crate_src);
    let pc_findings = audit_app_state_and_order_by(&parsed_pc);
    assert!(
        pc_findings.iter().any(|f| f.kind == "app_state_pub_fields"),
        "AppState with `pub(crate)` field must emit app_state_pub_fields: {pc_findings:?}"
    );

    let clean_src = "pub struct AppState { signing_key: std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>, db: usize }";
    let parsed_clean = ParsedSource::parse_or_panic(clean_src);
    let clean_findings = audit_app_state_and_order_by(&parsed_clean);
    assert!(
        clean_findings.is_empty(),
        "AppState with private Arc<Zeroizing<Vec<u8>>> must have 0 findings: {clean_findings:?}"
    );
}

fn test_session_auth_suffix_trait_impls_and_pub_crate_ctors() {
    // 1. Suffix secret matching (e.g. client_expected_token)
    let suffix_src = "pub fn verify_session(token: &str, client_expected_token: &str) -> bool { token == client_expected_token }";
    let suffix_findings = audit_session_auth_drift(&ParsedSource::parse_or_panic(suffix_src));
    assert!(
        suffix_findings
            .iter()
            .any(|f| f.kind == "caller_expected_secret_param"),
        "must catch suffix-matched `client_expected_token`: {suffix_findings:?}"
    );

    // 2. From / TryFrom / Default trait impls on Session, Actor, ActorContext
    let trait_bypasses = [
        (
            "From<Role> for Session<Unauthenticated>",
            "impl From<Role> for Session<Unauthenticated> { fn from(_r: Role) -> Self { todo!() } }",
            "unauthenticated_session_role_ctor",
        ),
        (
            "TryFrom<Role> for Session<Unauthenticated>",
            "impl TryFrom<Role> for Session<Unauthenticated> { type Error = (); fn try_from(_r: Role) -> Result<Self, ()> { todo!() } }",
            "unauthenticated_session_role_ctor",
        ),
        (
            "From<Role> for Actor",
            "impl From<Role> for Actor { fn from(_r: Role) -> Self { todo!() } }",
            "unauthenticated_actor_role_mint",
        ),
        (
            "TryFrom<String> for ActorContext",
            "impl TryFrom<String> for ActorContext { type Error = (); fn try_from(_s: String) -> Result<Self, ()> { todo!() } }",
            "unauthenticated_actor_role_mint",
        ),
        (
            "Default for Actor",
            "impl Default for Actor { fn default() -> Self { todo!() } }",
            "unauthenticated_actor_role_mint",
        ),
        (
            "Default for ActorContext",
            "impl Default for ActorContext { fn default() -> Self { todo!() } }",
            "unauthenticated_actor_role_mint",
        ),
    ];
    for (label, src, expected_kind) in trait_bypasses {
        let findings = audit_session_auth_drift(&ParsedSource::parse_or_panic(src));
        assert!(
            findings.iter().any(|f| f.kind == expected_kind),
            "trait impl bypass ({label}) must emit `{expected_kind}`: {findings:?}"
        );
    }

    // 3. pub(crate) privileged constructors on Actor / ActorContext
    let pub_crate_bypasses = [
        "impl Actor { pub(crate) fn admin() -> Self { todo!() } }",
        "impl ActorContext { pub(crate) fn with_role(_r: Role) -> Self { todo!() } }",
        "impl Actor { pub(crate) fn new(_r: Role) -> Self { todo!() } }",
    ];
    for src in pub_crate_bypasses {
        let findings = audit_session_auth_drift(&ParsedSource::parse_or_panic(src));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "unauthenticated_actor_role_mint"),
            "pub(crate) privileged constructor must be flagged: {src} -> {findings:?}"
        );
    }

    // 4. Legitimate internal helper trait and crate-internal non-privileged builders must NOT false-positive
    let clean_src = r#"
        impl core::fmt::Debug for Actor {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) }
        }
        impl InternalHelper for ActorContext {
            fn with_role(&self, _r: Role) {}
        }
        impl ActorContext {
            pub(crate) fn verified(_r: Role, _s: &AuthSession) -> Self { todo!() }
            pub(crate) fn pending_mfa(_r: Role) -> Self { todo!() }
            fn private_builder(_r: Role) -> Self { todo!() }
        }
    "#;
    let clean_findings = audit_session_auth_drift(&ParsedSource::parse_or_panic(clean_src));
    assert!(
        clean_findings.is_empty(),
        "legitimate internal helper trait / builders must not trigger false positives: {clean_findings:?}"
    );
}


fn test_batch_stdin_cfg_test_unsafe_safety() {
    let cfg_test_unsafe_src = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        unsafe { *p }
    }
}
";
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let mut manifest = String::from("{\"requests\":[{\"id\":\"<stdin>\",\"source\":");
    ex_guard_audit::json_mini::push_json_str(&mut manifest, cfg_test_unsafe_src);
    manifest.push_str(",\"checks\":[\"safety\"]}]}");
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --batch-stdin");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(manifest.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        out.status.success(),
        "--batch-stdin must exit 0: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 json");
    assert!(
        stdout.contains("\"line\":4,\"kind\":\"missing_safety_comment\""),
        "--batch-stdin must report line 4 missing_safety_comment: {stdout}"
    );
}

fn test_cyclic_typestate_alias_termination() {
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
"#;
    let cyclic_parsed = ParsedSource::parse(cyclic_alias_src).expect("cyclic aliases parse");
    let typestate_findings = audit_typestate(&cyclic_parsed, true, true);
    assert!(
        typestate_findings
            .iter()
            .any(|f| f.item_name == "CyclicMachine"),
        "typestate audit must resolve cyclic PhantomData alias and terminate"
    );
}

fn test_cli_manual_secret_trait_impl_json() {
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

fn test_batch_single_parse_and_extra_guards_cli() {
    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let manifest = r#"{"requests":[
        {"id":"a.rs","source":"mod sealed { pub trait Sealed {} }\npub trait OkVerifier: sealed::Sealed {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { let _ = Some(1).unwrap(); }\n}\n","checks":["safety","verifier","exercise_inspect","app_state_and_order_by","primitive_policy_enums","ttl_store_hygiene","prod_panics","stack_buf_zeroize"]},
        {"id":"b.rs","source":"pub struct AppState { pub secret_key: String }\npub fn bad() { let _ = Some(1).unwrap(); }\n","checks":["safety","verifier","exercise_inspect","app_state_and_order_by","prod_panics"]}
    ]}"#;
    let mut child = Command::new(bin)
        .arg("--batch-stdin")
        .env("EX_GUARD_AUDIT_INCLUDE_CLONE_STATS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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
    test_function_local_typestate_audit();
    test_ex_guard_audit_cli_json_and_inline_cfg_test_regression();
    test_security_audit_rule_a_and_rule_b_expansions();
    test_batch_parse_error_fail_closed_all_audits();
    test_tuple_typestate_public_field_bypass();
    test_app_state_recursive_secret_unwrapping_and_pub_crate();
    test_session_auth_suffix_trait_impls_and_pub_crate_ctors();
    test_batch_stdin_cfg_test_unsafe_safety();
    test_cyclic_typestate_alias_termination();
    test_cli_manual_secret_trait_impl_json();
    test_batch_single_parse_and_extra_guards_cli();
}
