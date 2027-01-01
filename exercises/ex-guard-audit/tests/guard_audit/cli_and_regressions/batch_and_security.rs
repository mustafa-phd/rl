//! اختبارات واجهة السطر `ex-guard-audit` وتدقيق حالات الأنواع والأمان المنقولة من `ex-guard-kit`.

use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    ParsedSource, TypestateAuditKind, audit_app_state_and_order_by, audit_session_auth_drift,
    audit_typestate,
};

fn test_batch_parse_error_fail_closed_all_audits() {
    const EXPECTED_MATRIX: &[(&str, &str)] = &[
        ("safety", "parse_error"),
        ("verifier", "parse_error"),
        ("typestate", "parse_error"),
        ("jwt", "parse_error"),
        ("ct_helpers", "parse_error"),
        ("auth_extractor", "parse_error"),
        ("session_auth", "parse_error"),
        ("provenance", "parse_error"),
        ("from_request_parts", "parse_error"),
        ("typestate_builder_option", "parse_error"),
        ("token_issuer_secret", "parse_error"),
        ("app_state_and_order_by", "parse_error"),
        ("primitive_policy_enums", "parse_error"),
        ("ttl_store_hygiene", "parse_error"),
        ("prod_panics", "parse_error"),
        ("stack_buf_zeroize", "parse_error"),
        ("blocking_in_async", "parse_error"),
        ("invariant_zeroize_guard", "parse_error"),
    ];
    let checks_json: Vec<String> = EXPECTED_MATRIX
        .iter()
        .map(|(audit, _)| format!("\"{audit}\""))
        .collect();
    let manifest = format!(
        r#"{{"requests":[{{"id":"broken.rs","source":"fn broken( {{ invalid syntax","checks":[{}]}}]}}"#,
        checks_json.join(",")
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_ex-guard-audit"))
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

    let pairs: Vec<(&str, &str)> = findings
        .iter()
        .map(|f| {
            let audit = f
                .get("audit")
                .and_then(JsonValue::as_str)
                .expect("audit tag");
            let kind = f.get("kind").and_then(JsonValue::as_str).expect("kind tag");
            (audit, kind)
        })
        .collect();
    for &(audit, expected_kind) in EXPECTED_MATRIX {
        assert!(
            pairs.contains(&(audit, expected_kind)),
            "batch {expected_kind} must be emitted for `{audit}`; got {pairs:?}"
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
    let findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&parsed).with_typestate_options(true, true),
    );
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
        let findings = audit_app_state_and_order_by(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "app_state_raw_secret_field"),
            "AppState raw secret bypass ({label}) must be flagged: {findings:?}"
        );
    }

    let pub_crate_src = "pub struct AppState { pub(crate) db: usize }";
    let parsed_pc = ParsedSource::parse_or_panic(pub_crate_src);
    let pc_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_pc).with_skip_cfg_test(true),
    );
    assert!(
        pc_findings.iter().any(|f| f.kind == "app_state_pub_fields"),
        "AppState with `pub(crate)` field must emit app_state_pub_fields: {pc_findings:?}"
    );

    let clean_src = "pub struct AppState { signing_key: std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>, db: usize }";
    let parsed_clean = ParsedSource::parse_or_panic(clean_src);
    let clean_findings = audit_app_state_and_order_by(
        &ex_guard_audit::AuditContext::new(&parsed_clean).with_skip_cfg_test(true),
    );
    assert!(
        clean_findings.is_empty(),
        "AppState with private Arc<Zeroizing<Vec<u8>>> must have 0 findings: {clean_findings:?}"
    );
}

fn test_session_auth_suffix_trait_impls_and_pub_crate_ctors() {
    // 1. Suffix secret matching (e.g. client_expected_token)
    let suffix_src = "pub fn verify_session(token: &str, client_expected_token: &str) -> bool { token == client_expected_token }";
    let suffix_findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(
        &ParsedSource::parse_or_panic(suffix_src),
    ));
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
        let findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_or_panic(src),
        ));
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
        let findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_or_panic(src),
        ));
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
    let clean_findings = audit_session_auth_drift(&ex_guard_audit::AuditContext::new(
        &ParsedSource::parse_or_panic(clean_src),
    ));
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
mod m {
    use crate::b as a;
    use crate::c as b;
    use crate::a as c;
    use core::marker::PhantomData as Pd1;
    use Pd1 as Pd2;
    use Pd2 as Pd1;

    pub struct CyclicMachine<S> {
        _marker: Pd2<S>,
    }
}
"#;
    let cyclic_parsed = ParsedSource::parse(cyclic_alias_src).expect("cyclic aliases parse");
    let typestate_findings = audit_typestate(
        &ex_guard_audit::AuditContext::new(&cyclic_parsed).with_typestate_options(true, true),
    );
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

pub(super) fn run() {
    test_batch_parse_error_fail_closed_all_audits();
    test_tuple_typestate_public_field_bypass();
    test_app_state_recursive_secret_unwrapping_and_pub_crate();
    test_session_auth_suffix_trait_impls_and_pub_crate_ctors();
    test_batch_stdin_cfg_test_unsafe_safety();
    test_cyclic_typestate_alias_termination();
    test_cli_manual_secret_trait_impl_json();
    test_batch_single_parse_and_extra_guards_cli();
}
