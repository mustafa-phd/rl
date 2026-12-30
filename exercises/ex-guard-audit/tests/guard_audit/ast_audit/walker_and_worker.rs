use super::*;

fn test_unified_walker_anti_bypass_regressions() {
    // 1. audit_blocking_in_async: macro-hidden, const {}, try {}, &raw, range, and nested async {}
    let blocking_src = r#"
async fn bypass_dbg_macro() {
    let _ = dbg!(std::fs::read_to_string("secret.txt"));
}

async fn bypass_println_macro() {
    println!("{:?}", std::fs::read_to_string("secret.txt"));
}

async fn bypass_format_macro() {
    let _ = format!("{:?}", std::net::TcpStream::connect("127.0.0.1:80"));
}

async fn bypass_assert_macro() {
    assert!(std::fs::read_to_string("secret.txt").is_ok());
}

async fn bypass_nested_macros() {
    let _ = dbg!(format!("{:?}", std::fs::read_to_string("secret.txt")));
}

async fn bypass_const_block() {
    let _ = const {
        std::thread::sleep(std::time::Duration::from_millis(1));
        0usize
    };
}

async fn bypass_try_block() -> Result<(), std::io::Error> {
    let _: Result<String, std::io::Error> = try { std::fs::read_to_string("secret.txt")? };
    Ok(())
}

async fn bypass_raw_addr() {
    let _ = &raw const *std::ptr::addr_of!(std::fs::read_to_string("secret.txt"));
}

async fn bypass_range_expr() {
    let _ = 0..std::fs::read_to_string("secret.txt").unwrap().len();
}

fn bypass_async_block_with_macro() {
    let _fut = async {
        let _ = dbg!(std::thread::sleep(std::time::Duration::from_millis(1)));
    };
}

async fn safe_spawn_blocking_and_non_executing_macros(rt: &Handle) {
    let _ = tokio::task::spawn_blocking(|| {
        let _ = dbg!(std::fs::read_to_string("ok.txt"));
    })
    .await;
    let _ = rt
        .spawn_blocking(|| std::thread::sleep(std::time::Duration::from_millis(1)))
        .await;
    let _ = stringify!(std::fs::read_to_string("not_executed.txt"));
    let _ = tokio::fs::read_to_string("ok.txt").await;
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(blocking_src)
        .expect("parse unified walker blocking regressions");
    let ctx_prod = ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true);
    let findings = ex_guard_audit::audit_blocking_in_async(&ctx_prod);

    for expected in [
        "bypass_dbg_macro",
        "bypass_println_macro",
        "bypass_format_macro",
        "bypass_assert_macro",
        "bypass_nested_macros",
        "bypass_const_block",
        "bypass_try_block",
        "bypass_raw_addr",
        "bypass_range_expr",
        "bypass_async_block_with_macro",
    ] {
        assert!(
            findings.iter().any(|f| f.item_name == expected),
            "expected blocking_in_async finding for {expected}, got: {findings:?}"
        );
    }
    assert!(
        !findings
            .iter()
            .any(|f| f.item_name == "safe_spawn_blocking_and_non_executing_macros"),
        "unexpected false positive on spawn_blocking / stringify!: {findings:?}"
    );

    // 2. audit_typestate_builder_option: catches .unwrap_or_default() inside macros, const {}, try {}, range
    let builder_src = r#"
pub struct AlphaBuilder<S> { field: Option<String>, _state: std::marker::PhantomData<S> }
impl<S> AlphaBuilder<S> { pub fn build(self) -> String { dbg!(self.field.unwrap_or_default()) } }

pub struct BetaBuilder<S> { field: Option<usize>, _state: std::marker::PhantomData<S> }
impl<S> BetaBuilder<S> {
    pub fn build(self) -> usize {
        let _r = 0..self.field.unwrap_or_default();
        0
    }
}

pub struct GammaBuilder<S> { field: Option<String>, _state: std::marker::PhantomData<S> }
impl<S> GammaBuilder<S> {
    pub fn build(self) -> Result<String, ()> { try { Ok(self.field.unwrap_or_default())? } }
}
"#;
    let builder_parsed =
        ParsedSource::parse_preserving_tests(builder_src).expect("parse builder option bypasses");
    let builder_findings = ex_guard_audit::audit_typestate_builder_option(
        &ex_guard_audit::AuditContext::new(&builder_parsed),
    );
    for expected in ["AlphaBuilder", "BetaBuilder", "GammaBuilder"] {
        assert!(
            builder_findings.iter().any(|f| f.item_name == expected),
            "expected typestate_builder_option finding for {expected}, got: {builder_findings:?}"
        );
    }

    // 3. audit_from_request_parts_raw_headers: catches raw identity headers inside dbg! and try {}
    let frp_src = r#"
pub struct Auth;
impl<S> FromRequestParts<S> for Auth {
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, ()> {
        let _ = dbg!(parts.headers.get("x-user-id"));
        Ok(Self)
    }
}
"#;
    let frp_parsed = ParsedSource::parse_preserving_tests(frp_src).expect("parse frp macro bypass");
    let frp_findings =
        audit_from_request_parts_raw_headers(&ex_guard_audit::AuditContext::new(&frp_parsed));
    assert_eq!(
        frp_findings.len(),
        1,
        "expected frp finding: {frp_findings:?}"
    );
}

fn test_anti_regression_bool_auth_and_security_struct_pub_fields() {
    let bad_bool_src = r#"
pub struct Session;
impl Session {
    pub fn pass_primary(self, ok: bool) -> Result<Self, ()> {
        if ok { Ok(self) } else { Err(()) }
    }
    pub fn elevate(self, mfa_ok: bool) -> Result<Self, ()> {
        if mfa_ok { Ok(self) } else { Err(()) }
    }
    pub fn verify_mfa(&self, passed: bool) -> bool { passed }
    pub fn grant_admin(&mut self, allow: bool) { let _ = allow; }
    pub fn authenticate(self, ok: bool) -> Result<Self, ()> {
        if ok { Ok(self) } else { Err(()) }
    }
}
"#;
    let parsed_bad_bool =
        ParsedSource::parse_preserving_tests(bad_bool_src).expect("parse bad bool auth");
    let bool_findings =
        audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed_bad_bool));
    for expected_fn in [
        "pass_primary",
        "elevate",
        "verify_mfa",
        "grant_admin",
        "authenticate",
    ] {
        assert!(
            bool_findings
                .iter()
                .any(|f| f.kind == "auth_raw_bool_transition" && f.item_name == expected_fn),
            "expected auth_raw_bool_transition for `{expected_fn}`, got: {bool_findings:?}"
        );
    }

    let good_auth_src = r#"
pub struct Session;
pub struct VerifiedCredential;
impl Session {
    pub fn pass_primary(self, _cred: VerifiedCredential) -> Result<Self, ()> { Ok(self) }
    pub fn elevate(self, _otp: &str) -> Result<Self, ()> { Ok(self) }
    pub fn verify_mfa(&self, _otp: &str) -> bool { true }
    pub fn authenticate(self, _token: &str) -> Result<Self, ()> { Ok(self) }
}
"#;
    let parsed_good_auth =
        ParsedSource::parse_preserving_tests(good_auth_src).expect("parse good auth");
    let good_auth_findings =
        audit_session_auth_drift(&ex_guard_audit::AuditContext::new(&parsed_good_auth));
    assert!(
        good_auth_findings.is_empty(),
        "expected zero findings for non-bool auth transitions, got: {good_auth_findings:?}"
    );

    let bad_structs_src = r#"
pub struct HardenedRelease { pub uid: u32 }
pub struct LaunchGate { pub approved: bool }
pub struct NonRootContainer(pub u32);
pub struct AuthIssuer { pub secret: [u8; 32] }
pub struct SessionIssuer { pub(crate) key: [u8; 32] }
pub struct ElevatedSession { pub role: u8 }
pub struct MfaSession { pub verified: bool }
struct VerifiedToken { pub subject: String }
pub struct SplitJwtParts<'a> { pub header_b64: &'a str, claims_b64: &'a str }
"#;
    let parsed_bad_structs =
        ParsedSource::parse_preserving_tests(bad_structs_src).expect("parse bad security structs");
    let struct_findings =
        audit_auth_extractor_encapsulation(&ex_guard_audit::AuditContext::new(&parsed_bad_structs));
    for expected_struct in [
        "HardenedRelease",
        "LaunchGate",
        "NonRootContainer",
        "AuthIssuer",
        "SessionIssuer",
        "ElevatedSession",
        "MfaSession",
        "VerifiedToken",
        "SplitJwtParts",
    ] {
        assert!(
            struct_findings
                .iter()
                .any(|f| f.kind == "security_struct_pub_field" && f.item_name == expected_struct),
            "expected security_struct_pub_field for `{expected_struct}`, got: {struct_findings:?}"
        );
    }

    let good_structs_src = r#"
pub struct HardenedRelease { uid: u32 }
pub struct LaunchGate { approved: bool }
pub struct NonRootContainer(u32);
pub struct AuthIssuer { secret: [u8; 32] }
pub struct SessionIssuer { key: [u8; 32] }
pub struct ElevatedSession { role: u8 }
pub struct MfaSession { verified: bool }
pub struct VerifiedToken { subject: String }
pub struct SplitJwtParts<'a> { header_b64: &'a str, claims_b64: &'a str }
"#;
    let parsed_good_structs = ParsedSource::parse_preserving_tests(good_structs_src)
        .expect("parse good security structs");
    let good_struct_findings = audit_auth_extractor_encapsulation(
        &ex_guard_audit::AuditContext::new(&parsed_good_structs),
    );
    assert!(
        good_struct_findings.is_empty(),
        "expected zero findings for private security struct fields, got: {good_struct_findings:?}"
    );
}

fn test_serve_ndjson_persistent_worker() {
    let mut child = Command::new(ex_guard_audit_bin())
        .arg("--serve-ndjson")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --serve-ndjson");

    let req1 = "{\"requests\":[{\"id\":\"m1.rs\",\"source\":\"fn main() {\\n    // تعليق عربي\\n    unsafe { core::ptr::read(1 as *const u8); }\\n}\\n\",\"checks\":[\"safety\",\"lex\"]}]}";
    let req2 = "{\"requests\":[{\"id\":\"m2.rs\",\"source\":\"pub trait BadVerifier {}\\n\",\"checks\":[\"verifier\"]},{\"id\":\"m3.rs\",\"source\":\"fn ok() { let _ = 42; }\\n\",\"checks\":[\"safety\",\"exercise_inspect\"]}]}";
    let req3 =
        "{\"requests\":[{\"id\":\"m4.rs\",\"source\":\"fn clean() {}\\n\",\"checks\":[\"lex\"]}]}";

    {
        let mut stdin = child.stdin.take().expect("take worker stdin");
        writeln!(stdin, "{req1}").expect("write req1");
        writeln!(stdin).expect("write blank separator line");
        writeln!(stdin, "{req2}").expect("write req2");
        writeln!(stdin, "{req3}").expect("write req3");
        stdin.flush().expect("flush worker stdin");
        // Dropping `stdin` sends EOF so the worker must exit cleanly with status 0.
    }

    let out = child
        .wait_with_output()
        .expect("wait ex-guard-audit --serve-ndjson");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ex-guard-audit --serve-ndjson must exit 0 on EOF: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected strictly one JSON response line per manifest, got {} lines: {stdout}",
        lines.len()
    );

    let v1 = parse_json(lines[0]).expect("parse ndjson line 1");
    let r1 = v1.get("results").and_then(JsonValue::as_array).unwrap();
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].get("id").and_then(JsonValue::as_str), Some("m1.rs"));
    let f1 = r1[0].get("findings").and_then(JsonValue::as_array).unwrap();
    assert!(
        f1.iter()
            .any(|f| f.get("kind").and_then(JsonValue::as_str) == Some("missing_safety_comment")),
        "expected missing_safety_comment on line 1: {}",
        lines[0]
    );
    assert!(
        r1[0].get("lex").is_some(),
        "expected lex export on line 1: {}",
        lines[0]
    );

    let v2 = parse_json(lines[1]).expect("parse ndjson line 2");
    let r2 = v2.get("results").and_then(JsonValue::as_array).unwrap();
    assert_eq!(r2.len(), 2);
    let f2 = r2[0].get("findings").and_then(JsonValue::as_array).unwrap();
    assert!(
        f2.iter()
            .any(|f| f.get("kind").and_then(JsonValue::as_str) == Some("unsealed_verifier_trait")),
        "expected unsealed_verifier_trait on line 2: {}",
        lines[1]
    );

    let v3 = parse_json(lines[2]).expect("parse ndjson line 3");
    let r3 = v3.get("results").and_then(JsonValue::as_array).unwrap();
    assert_eq!(r3.len(), 1);
    assert_eq!(r3[0].get("id").and_then(JsonValue::as_str), Some("m4.rs"));
}

pub(super) fn run() {
    test_unified_walker_anti_bypass_regressions();
    test_anti_regression_bool_auth_and_security_struct_pub_fields();
    test_serve_ndjson_persistent_worker();
}
