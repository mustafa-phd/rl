//! اختبارات الانحدار لوسوم مسار التدقيق (`"audit"`), ومعالجة الأخطاء المستقلة،
//! وتدقيق typestate وJWT والأمان وبنية التمارين والحزم الدُفعية داخل `ex-guard-audit`.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    ParsedSource, TypestateAuditKind, audit_auth_extractor_encapsulation,
    audit_constant_time_helpers, audit_from_request_parts_raw_headers, audit_jwt_claims,
    audit_provenance_structs, audit_session_auth_drift, audit_typestate, inspect_exercise_ast,
    lex_rust2024_for_export,
};

fn ex_guard_audit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ex-guard-audit")
}

fn run_cli(args: &[&str], stdin_data: Option<&str>) -> (i32, String, String) {
    let mut cmd = Command::new(ex_guard_audit_bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn ex-guard-audit");
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8(out.stderr).expect("utf-8 stderr");
    (code, stdout, stderr)
}

fn test_pass_attribution_and_independent_parse_errors() {
    let tmp_dir =
        std::env::temp_dir().join(format!("ex_guard_audit_pass_attr_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create temp dir");

    // 1. File combining documented unsafe + #[cfg(not(test))]:
    //    safety pass succeeds (0 findings), verifier pass emits parse_error with audit="verifier".
    let cfg_file = tmp_dir.join("cfg_test_file.rs");
    fs::write(
        &cfg_file,
        "#[cfg(not(test))]\nfn prod_only() {}\nfn ok(p: *const u8) -> u8 {\n    // SAFETY: valid ptr.\n    unsafe { *p }\n}\n",
    )
    .expect("write cfg_file");

    // 2. File with real syntax error:
    //    BOTH safety and verifier passes must emit independent parse_error findings (no early continue!).
    let broken_file = tmp_dir.join("broken.rs");
    fs::write(&broken_file, "fn broken( { invalid syntax").expect("write broken_file");

    // 3. Missing file: emits io_error with audit="io".
    let missing_file = tmp_dir.join("does_not_exist.rs");

    let mut manifest = String::from("{\"requests\":[");
    for (idx, (id, path)) in [
        ("cfg_test_file.rs", &cfg_file),
        ("broken.rs", &broken_file),
        ("does_not_exist.rs", &missing_file),
    ]
    .iter()
    .enumerate()
    {
        if idx > 0 {
            manifest.push(',');
        }
        manifest.push_str("{\"id\":");
        ex_guard_audit::json_mini::push_json_str(&mut manifest, id);
        manifest.push_str(",\"path\":");
        ex_guard_audit::json_mini::push_json_str(&mut manifest, path.to_str().unwrap());
        manifest.push_str(",\"checks\":[\"safety\",\"verifier\"]}");
    }
    manifest.push_str("]}");

    let (code, stdout, stderr) = run_cli(&["--batch-stdin"], Some(&manifest));
    assert_eq!(
        code, 0,
        "expected exit code 0 in batch mode; stderr={stderr}"
    );

    // Verify `"audit"` appears after `"detail"` and `"schema_version":1` is preserved.
    assert!(stdout.starts_with("{\"schema_version\":1,\"parse_calls\":"));
    let detail_idx = stdout.find("\"detail\":").expect("detail field");
    let audit_idx = stdout.find("\"audit\":").expect("audit field");
    assert!(
        audit_idx > detail_idx,
        "audit field must be serialized after detail: {stdout}"
    );

    let parsed = parse_json(&stdout).expect("valid JSON output");
    let results = parsed
        .get("results")
        .and_then(JsonValue::as_array)
        .expect("results array");
    assert_eq!(results.len(), 3);

    // cfg_test_file.rs: ONLY audit="verifier", ZERO audit="safety"
    let cfg_findings = results[0]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("cfg findings");
    assert_eq!(
        cfg_findings.len(),
        1,
        "cfg_test_file findings: {cfg_findings:?}"
    );
    assert_eq!(
        cfg_findings[0].get("kind").and_then(JsonValue::as_str),
        Some("parse_error")
    );
    assert_eq!(
        cfg_findings[0].get("audit").and_then(JsonValue::as_str),
        Some("verifier")
    );

    // broken.rs: BOTH audit="safety" AND audit="verifier" (independent per-pass error handling)
    let broken_findings = results[1]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("broken findings");
    let broken_audits: Vec<&str> = broken_findings
        .iter()
        .filter_map(|f| f.get("audit").and_then(JsonValue::as_str))
        .collect();
    assert_eq!(
        broken_audits,
        vec!["safety", "verifier"],
        "broken.rs must emit independent safety and verifier parse_error findings in sorted order"
    );

    // does_not_exist.rs: audit="io"
    let io_findings = results[2]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("io findings");
    assert_eq!(io_findings.len(), 1);
    assert_eq!(
        io_findings[0].get("kind").and_then(JsonValue::as_str),
        Some("io_error")
    );
    assert_eq!(
        io_findings[0].get("audit").and_then(JsonValue::as_str),
        Some("io")
    );

    // Legacy flags must be rejected cleanly
    let (legacy_code, _, legacy_err) = run_cli(&["--mode", "all"], None);
    assert_eq!(
        legacy_code, 2,
        "legacy --mode flag must exit 2: {legacy_err}"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

fn test_aliased_phantom_data_typestate_bypasses() {
    let aliased_src = r#"
use std::marker::PhantomData as Pd;

pub struct Unverified;
pub struct Verified;

pub struct Token<S> {
    pub raw: String,
    _state: Pd<S>,
}

impl Token<Unverified> {
    pub fn new(raw: String) -> Self {
        Self { raw, _state: Pd }
    }
}
"#;
    let parsed =
        ParsedSource::parse_preserving_tests(aliased_src).expect("parse aliased typestate");
    let findings = audit_typestate(&parsed, true, true);
    let kinds: Vec<TypestateAuditKind> = findings.iter().map(|f| f.kind).collect();
    assert!(
        kinds.contains(&TypestateAuditKind::UnencapsulatedStruct),
        "must catch unencapsulated struct: {findings:?}"
    );
    assert!(
        kinds.contains(&TypestateAuditKind::PublicField),
        "must catch pub field: {findings:?}"
    );
    assert!(
        kinds.contains(&TypestateAuditKind::CovariantPhantomData),
        "must catch covariant aliased Pd<S>: {findings:?}"
    );
    assert!(
        kinds.contains(&TypestateAuditKind::UnsealedStateBound),
        "must catch unsealed state bound: {findings:?}"
    );
    assert_eq!(
        findings.len(),
        4,
        "expected all 4 typestate violations: {findings:?}"
    );
}

fn test_jwt_claims_qualified_string_and_usize() {
    let src = r#"
pub struct Claims {
    pub sub: String,
    pub aud: std::string::String,
    pub exp: usize,
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse jwt claims");
    let findings = audit_jwt_claims(&parsed);
    assert_eq!(
        findings.len(),
        2,
        "expected aud + exp violations: {findings:?}"
    );
    assert!(findings.iter().any(|f| f.kind == "jwt_aud_string"));
    assert!(findings.iter().any(|f| f.kind == "jwt_timestamp_usize"));

    // Also test aliased String
    let aliased_src = r#"
use std::string::String as Str;
pub struct JwtClaims {
    pub sub: Str,
    pub aud: Str,
    pub nbf: u64,
}
"#;
    let parsed2 = ParsedSource::parse_preserving_tests(aliased_src).expect("parse aliased jwt");
    let findings2 = audit_jwt_claims(&parsed2);
    assert_eq!(findings2.len(), 1);
    assert_eq!(findings2[0].kind, "jwt_aud_string");
}

fn test_security_audit_rules() {
    let src = r#"
use serde::Deserialize;

fn ct_eq_bad(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub struct AuthenticatedUser {
    pub id: u64,
}

pub struct Session {
    audit: std::cell::RefCell<Vec<String>>,
}

impl Session {
    pub fn new(role: Role) -> Self {
        let _ = role;
        Self { audit: std::cell::RefCell::new(Vec::new()) }
    }
}

pub fn verify_token(token: &str, expected_secret: &str) -> bool {
    token == expected_secret
}

#[derive(Deserialize)]
pub struct Provenance {
    pub trusted_builder: String,
}

impl FromRequestParts<AppState> for RawExtractor {
    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ()> {
        let _ = parts.headers.get("x-user-id");
        Ok(RawExtractor)
    }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse security src");
    assert_eq!(audit_constant_time_helpers(&parsed).len(), 1);
    assert_eq!(audit_auth_extractor_encapsulation(&parsed).len(), 1);
    let sess = audit_session_auth_drift(&parsed);
    assert!(
        sess.iter()
            .any(|f| f.kind == "caller_expected_secret_param")
    );
    assert!(
        sess.iter()
            .any(|f| f.kind == "unauthenticated_session_role_ctor")
    );
    assert!(sess.iter().any(|f| f.kind == "session_refcell_audit_log"));
    assert_eq!(audit_provenance_structs(&parsed).len(), 1);
    assert_eq!(audit_from_request_parts_raw_headers(&parsed).len(), 1);

    let verified_frp_src = r#"
impl FromRequestParts<AppState> for VerifiedExtractor {
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ()> {
        let _ = parts.headers.get("x-user-id");
        let _ = Actor::authenticate_at("tok", state, 1_000);
        Ok(VerifiedExtractor)
    }
}
"#;
    let verified_parsed =
        ParsedSource::parse_preserving_tests(verified_frp_src).expect("parse verified frp src");
    assert_eq!(
        audit_from_request_parts_raw_headers(&verified_parsed).len(),
        0
    );
}

fn test_exercise_ast_inspection_and_batch_mode() {
    let src = r##"
pub struct Vault;
pub trait Guard {
    fn check(&self) -> bool {
        todo!("implement guard")
    }
}
pub fn free_todo() -> usize {
    todo!()
}
pub fn free_done() -> usize {
    42
}
impl Vault {
    pub fn open(&self) -> bool {
        unimplemented!()
    }
    pub fn ready(&self) -> bool {
        true
    }
}
fn fixture() {
    let good = concat!("fn ", "a() {}");
    let raw = r#"pub fn embedded() {}"#;
    let _ = (good, raw);
}
"##;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("parse exercise src");
    let insp = inspect_exercise_ast(src, &parsed);
    assert_eq!(insp.todo_free_fns, vec!["free_todo"]);
    assert!(insp.free_fns.contains(&"free_todo".to_owned()));
    assert!(insp.free_fns.contains(&"free_done".to_owned()));
    assert_eq!(
        insp.todo_impl_methods,
        vec![("Vault".to_owned(), "open".to_owned())]
    );
    assert!(
        insp.impl_methods
            .contains(&("Vault".to_owned(), "ready".to_owned()))
    );
    assert_eq!(
        insp.todo_trait_methods,
        vec![("Guard".to_owned(), "check".to_owned())]
    );
    assert!(insp.top_level_symbols.contains(&"Vault".to_owned()));
    assert!(insp.top_level_symbols.contains(&"Guard".to_owned()));
    assert!(insp.string_candidates.iter().any(|c| c.kind == "concat"
        && c.value == "fn a() {}"
        && c.binding.as_deref() == Some("good")));
    assert!(insp.string_candidates.iter().any(|c| c.kind == "raw"
        && c.value == "pub fn embedded() {}"
        && c.binding.as_deref() == Some("raw")));

    // Test --batch-stdin with both AST checks and lex export on UTF-8 Arabic comment
    let manifest = r#"{"requests":[{"id":"snippet:1","source":"use std::marker::PhantomData as Pd;\npub struct Token<S> { pub x: u8, _s: Pd<S> }\n","checks":["typestate","lex"],"options":{"require_inline_mod":true,"check_sealed_unit_markers":true}}]}"#;
    let (code, stdout, stderr) = run_cli(&["--batch-stdin"], Some(manifest));
    assert_eq!(code, 0, "batch mode failed: {stderr}");
    let val = parse_json(&stdout).expect("parse batch json");
    let results = val
        .get("results")
        .and_then(JsonValue::as_array)
        .expect("results array");
    assert_eq!(results.len(), 1);
    let r0 = &results[0];
    let findings = r0
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("findings");
    assert_eq!(findings.len(), 4, "batch typestate findings: {findings:?}");
    assert!(r0.get("lex").and_then(|l| l.get("masked_code")).is_some());

    // Lex char-offset check with multi-byte Arabic comment
    let ar = "// تعليق عربي\nlet s = \"نص\";\n";
    let lex = lex_rust2024_for_export(ar);
    assert_eq!(lex.masked_code.chars().count(), ar.chars().count());
    assert_eq!(lex.comment_spans.len(), 1);
    assert_eq!(lex.literal_spans.len(), 1);
}

fn test_unwrapped_snippet_typestate_and_batch_verifier_audits() {
    // 1. Unwrapped typestate snippet (bare `let` forces wrapper `fn __ex_guard_audit_snippet()`)
    //    Line 1: let _seed = 1u8;
    //    Line 2: use std::marker::PhantomData;
    //    Line 3: pub struct Unverified;
    //    Line 4: pub struct Token<S> {
    //    Line 5:     pub raw: String,
    //    Line 6:     _state: PhantomData<S>,
    //    Line 7: }
    let unwrapped_ts = concat!(
        "let _seed = 1u8;\n",
        "use std::marker::PhantomData;\n",
        "pub struct Unverified;\n",
        "pub struct Token<S> {\n",
        "    pub raw: String,\n",
        "    _state: PhantomData<S>,\n",
        "}\n",
    );

    // 2. Unwrapped snippet with sibling `mod sealed` inside the wrapper
    //    Line 1: let _seed = 1u8;
    //    Line 2: use std::marker::PhantomData;
    //    Line 3: mod sealed { pub trait Sealed {} impl Sealed for super::Active {} }
    //    Line 4: use sealed::Sealed;
    //    Line 5: pub struct Active;
    //    Line 6: pub struct Handle<S: Sealed> { _s: PhantomData<fn() -> S> }
    let unwrapped_sealed_sibling = concat!(
        "let _seed = 1u8;\n",
        "use std::marker::PhantomData;\n",
        "mod sealed { pub trait Sealed {} impl Sealed for super::Active {} }\n",
        "use sealed::Sealed;\n",
        "pub struct Active;\n",
        "pub struct Handle<S: Sealed> { _s: PhantomData<fn() -> S> }\n",
    );

    // 3. Unwrapped verifier snippet (bare `let` + unsealed `*Verifier` trait + forbidden secret derive)
    //    Line 1: let _seed = 1u8;
    //    Line 2: pub trait OpenAuthVerifier { fn verify(&self) -> bool; }
    //    Line 3: #[derive(Debug)]
    //    Line 4: pub struct ApiCred { secret: String }
    let unwrapped_verifier = concat!(
        "let _seed = 1u8;\n",
        "pub trait OpenAuthVerifier { fn verify(&self) -> bool; }\n",
        "#[derive(Debug)]\n",
        "pub struct ApiCred { secret: String }\n",
    );

    // 4. Truly broken syntax in batch verifier mode still reports `parse_error`.
    let broken_verifier = "fn broken( { invalid";

    let mut manifest = String::from("{\"requests\":[");
    for (idx, (id, src, checks)) in [
        ("unwrapped:ts", unwrapped_ts, "[\"typestate\"]"),
        (
            "unwrapped:sealed",
            unwrapped_sealed_sibling,
            "[\"typestate\"]",
        ),
        ("unwrapped:verifier", unwrapped_verifier, "[\"verifier\"]"),
        ("broken:verifier", broken_verifier, "[\"verifier\"]"),
    ]
    .iter()
    .enumerate()
    {
        if idx > 0 {
            manifest.push(',');
        }
        manifest.push_str("{\"id\":");
        ex_guard_audit::json_mini::push_json_str(&mut manifest, id);
        manifest.push_str(",\"source\":");
        ex_guard_audit::json_mini::push_json_str(&mut manifest, src);
        manifest.push_str(",\"checks\":");
        manifest.push_str(checks);
        manifest.push_str(
            ",\"options\":{\"require_inline_mod\":true,\"check_sealed_unit_markers\":true}}",
        );
    }
    manifest.push_str("]}");

    let (code, stdout, stderr) = run_cli(&["--batch-stdin"], Some(&manifest));
    assert_eq!(code, 0, "batch mode failed: {stderr}");
    let val = parse_json(&stdout).expect("parse batch json");
    let results = val
        .get("results")
        .and_then(JsonValue::as_array)
        .expect("results array");
    assert_eq!(results.len(), 4);

    fn finding_pairs(findings: &[JsonValue]) -> Vec<(&str, i64)> {
        findings
            .iter()
            .map(|f| {
                let kind = f.get("kind").and_then(JsonValue::as_str).unwrap_or("");
                let line = match f.get("line") {
                    Some(JsonValue::Number(n)) => *n,
                    _ => -1,
                };
                (kind, line)
            })
            .collect()
    }

    // Check 1: unwrapped typestate findings & exact original line numbers
    let ts_findings = results[0]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("ts findings");
    assert_eq!(
        ts_findings.len(),
        4,
        "expected 4 typestate findings on unwrapped snippet: {ts_findings:?}"
    );
    let ts_pairs = finding_pairs(ts_findings);
    assert!(ts_pairs.contains(&("typestate_unencapsulated_struct", 4)));
    assert!(ts_pairs.contains(&("typestate_public_field", 4)));
    assert!(ts_pairs.contains(&("typestate_unsealed_bound", 4)));
    assert!(ts_pairs.contains(&("typestate_covariant_phantom", 6)));

    // Check 2: sibling `mod sealed` inside wrapper is respected, line numbers are exact
    let sealed_findings = results[1]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("sealed findings");
    let sealed_pairs = finding_pairs(sealed_findings);
    assert!(
        !sealed_pairs
            .iter()
            .any(|(k, _)| *k == "typestate_unsealed_bound"),
        "sibling mod sealed must not emit typestate_unsealed_bound: {sealed_pairs:?}"
    );
    assert!(sealed_pairs.contains(&("typestate_public_marker", 5)));
    assert!(sealed_pairs.contains(&("typestate_unencapsulated_struct", 6)));

    // Check 3: unwrapped batch verifier emits real findings with exact original line numbers
    let verifier_findings = results[2]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("verifier findings");
    assert_eq!(
        verifier_findings.len(),
        2,
        "expected 2 verifier findings on unwrapped snippet: {verifier_findings:?}"
    );
    let verifier_pairs = finding_pairs(verifier_findings);
    assert!(verifier_pairs.contains(&("unsealed_verifier_trait", 2)));
    assert!(verifier_pairs.contains(&("forbidden_secret_derive", 4)));

    // Check 4: truly broken syntax still reports parse_error
    let broken_findings = results[3]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("broken findings");
    assert_eq!(broken_findings.len(), 1);
    assert_eq!(
        broken_findings[0].get("kind").and_then(JsonValue::as_str),
        Some("parse_error")
    );
}

fn test_migrated_four_security_ast_checks_and_single_parse() {
    use ex_guard_audit::{
        ParsedSource, audit_blocking_in_async, audit_invariant_zeroize_guard,
        audit_token_issuer_secret, audit_typestate_builder_option,
    };

    // 1. blocking_in_async: catches direct + imported blocking calls, allows spawn_blocking & tokio::fs
    let bad_async = r#"
use std::fs;
use std::thread;

pub async fn bad_handler() {
    let _ = std::fs::read_to_string("a");
    let _ = std::net::TcpStream::connect("127.0.0.1:80");
    thread::sleep(std::time::Duration::from_millis(1));
}

pub async fn good_handler() {
    let _ = tokio::task::spawn_blocking(|| {
        let _ = std::fs::read_to_string("a");
        std::thread::sleep(std::time::Duration::from_millis(1));
    });
}

#[cfg(test)]
mod tests {
    async fn test_blocking() {
        let _ = fs::read_to_string("b");
    }
}
"#;
    let parsed_async = ParsedSource::parse_preserving_tests(bad_async).expect("parse async");
    let prod_only = audit_blocking_in_async(&parsed_async, true);
    assert_eq!(
        prod_only.len(),
        3,
        "expected 3 prod findings: {prod_only:?}"
    );
    assert!(prod_only.iter().all(|f| f.item_name == "bad_handler"));
    let with_tests = audit_blocking_in_async(&parsed_async, false);
    assert_eq!(
        with_tests.len(),
        4,
        "expected 4 findings with cfg(test): {with_tests:?}"
    );

    // 2. typestate_builder_option: catches Option + unwrap_or_default in fn build, allows direct state values
    let bad_builder = r#"
pub struct ReqBuilder<S> {
    url: Option<String>,
    _state: std::marker::PhantomData<S>,
}
impl ReqBuilder<Ready> {
    pub fn build(self) -> String {
        self.url.unwrap_or_default()
    }
}
"#;
    let good_builder = r#"
pub struct ReqBuilder<U> {
    url: U,
}
impl ReqBuilder<String> {
    pub fn build(self) -> String {
        self.url
    }
}
"#;
    let bad_b_findings =
        audit_typestate_builder_option(&ParsedSource::parse_preserving_tests(bad_builder).unwrap());
    assert_eq!(bad_b_findings.len(), 1, "{bad_b_findings:?}");
    assert_eq!(bad_b_findings[0].kind, "typestate_builder_option");
    assert_eq!(bad_b_findings[0].item_name, "ReqBuilder");
    assert!(
        audit_typestate_builder_option(
            &ParsedSource::parse_preserving_tests(good_builder).unwrap()
        )
        .is_empty()
    );

    // 3. token_issuer_secret: catches raw String and Result<String, Err>, allows SecretString
    let issuer_src = r#"
pub fn issue_session_token() -> Result<String, ()> {
    Ok(String::new())
}
pub fn issue_safe_token() -> Result<SecretString, ()> {
    unimplemented!()
}
pub struct CookieIssuer;
impl CookieIssuer {
    pub fn mint(&self) -> String { String::new() }
    fn private_mint(&self) -> String { String::new() }
}
#[cfg(test)]
mod tests {
    pub fn issue_test_token() -> String { String::new() }
}
"#;
    let issuer_findings =
        audit_token_issuer_secret(&ParsedSource::parse_preserving_tests(issuer_src).unwrap());
    assert_eq!(issuer_findings.len(), 2, "{issuer_findings:?}");
    assert!(
        issuer_findings
            .iter()
            .any(|f| f.item_name == "issue_session_token")
    );
    assert!(
        issuer_findings
            .iter()
            .any(|f| f.item_name == "CookieIssuer::mint")
    );

    // 4. invariant_zeroize_guard: catches impl Zeroize and #[derive(Zeroize)] on protected types
    let zeroize_src = r#"
#[derive(Zeroize)]
pub struct MinLenSecret(Vec<u8>);

pub struct OutboundNonce([u8; 12]);
impl zeroize::Zeroize for OutboundNonce {
    fn zeroize(&mut self) {}
}

#[derive(ZeroizeOnDrop)]
pub struct KeyBlinder([u8; 32]);
"#;
    let z_findings = audit_invariant_zeroize_guard(
        &ParsedSource::parse_preserving_tests(zeroize_src).unwrap(),
        true,
    );
    assert_eq!(z_findings.len(), 2, "{z_findings:?}");
    assert!(
        z_findings
            .iter()
            .any(|f| f.kind == "invariant_zeroize_derive" && f.item_name == "MinLenSecret")
    );
    assert!(
        z_findings
            .iter()
            .any(|f| f.kind == "invariant_zeroize_impl" && f.item_name == "OutboundNonce")
    );

    // 5. Batch CLI single-parse invariant: all checks combined parse a valid file exactly ONCE
    let mut manifest = String::from("{\"requests\":[{\"id\":\"combo.rs\",\"source\":");
    ex_guard_audit::json_mini::push_json_str(&mut manifest, zeroize_src);
    manifest.push_str(
        ",\"checks\":[\"lex\",\"exercise_inspect\",\"safety\",\"verifier\",\"typestate\",\"jwt\",\"ct_helpers\",\"auth_extractor\",\"session_auth\",\"provenance\",\"from_request_parts\",\"blocking_in_async\",\"typestate_builder_option\",\"token_issuer_secret\",\"invariant_zeroize_guard\"],\"options\":{\"skip_cfg_test\":true}}]}",
    );
    let (code, stdout, stderr) = run_cli(&["--batch-stdin"], Some(&manifest));
    assert_eq!(code, 0, "combo batch failed: {stderr}");
    let val = parse_json(&stdout).expect("parse combo json");
    assert_eq!(
        val.get("parse_calls"),
        Some(&JsonValue::Number(1)),
        "expected exactly 1 syn::parse_file call across all checks: {stdout}"
    );
}

fn test_crate_aware_typestate_and_security_bypass_fixes() {
    // 1. Multi-file crate-aware typestate:
    //    - policy.rs defines `mod sealed { pub trait Sealed {} }` + `pub trait PolicyState: sealed::Sealed {}`
    //    - authority.rs defines `pub struct VerifiedAuthority<S: PolicyState>` -> 0 findings with crate_ctx!
    //    - bad_marker.rs defines `pub struct BadMarker;` implementing `sealed::Sealed` -> flagged!
    let policy_src = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait PolicyState: sealed::Sealed {}
pub struct GoodMarker { _private: () }
impl sealed::Sealed for GoodMarker {}
impl PolicyState for GoodMarker {}
"#;
    let authority_src = r#"
use crate::policy::PolicyState;
use std::marker::PhantomData;
pub struct VerifiedAuthority<S: PolicyState> {
    _state: PhantomData<fn() -> S>,
}
"#;
    let bad_marker_src = r#"
pub struct BadMarker;
impl crate::policy::sealed::Sealed for BadMarker {}
"#;

    let p_policy = ParsedSource::parse_preserving_tests(policy_src).unwrap();
    let p_auth = ParsedSource::parse_preserving_tests(authority_src).unwrap();
    let p_bad = ParsedSource::parse_preserving_tests(bad_marker_src).unwrap();

    // Without crate context, authority.rs fails because PolicyState isn't declared locally.
    let single_file_findings = ex_guard_audit::audit_typestate(&p_auth, false, true);
    assert!(
        single_file_findings
            .iter()
            .any(|f| f.kind == TypestateAuditKind::UnsealedStateBound),
        "expected UnsealedStateBound without crate context: {single_file_findings:?}"
    );

    // With crate context, authority.rs passes cleanly, while bad_marker.rs is still caught.
    let crate_ctx =
        ex_guard_audit::CrateTypestateContext::from_parsed_files([&p_policy, &p_auth, &p_bad]);
    let auth_findings =
        ex_guard_audit::audit_typestate_with_context(&p_auth, false, true, Some(&crate_ctx));
    assert!(
        auth_findings.is_empty(),
        "expected 0 findings for authority.rs with crate context, got: {auth_findings:?}"
    );
    let bad_findings =
        ex_guard_audit::audit_typestate_with_context(&p_bad, false, true, Some(&crate_ctx));
    assert!(
        bad_findings.iter().any(
            |f| f.kind == TypestateAuditKind::PubliclyConstructibleMarker
                && f.item_name == "BadMarker"
        ),
        "expected PubliclyConstructibleMarker for BadMarker, got: {bad_findings:?}"
    );

    // Batch CLI crate_id support & single-parse-per-file invariant (3 files -> 3 parse_calls).
    let mut manifest = String::from("{\"requests\":[");
    for (idx, (id, src, checks)) in [
        ("policy.rs", policy_src, "[\"typestate_context\"]"),
        ("authority.rs", authority_src, "[\"typestate\"]"),
        ("bad_marker.rs", bad_marker_src, "[\"typestate\"]"),
    ]
    .iter()
    .enumerate()
    {
        if idx > 0 {
            manifest.push(',');
        }
        manifest.push_str("{\"id\":\"");
        manifest.push_str(id);
        manifest.push_str("\",\"crate_id\":\"demo_crate\",\"source\":");
        ex_guard_audit::json_mini::push_json_str(&mut manifest, src);
        manifest.push_str(",\"checks\":");
        manifest.push_str(checks);
        manifest.push_str(",\"options\":{\"require_inline_mod\":false}}");
    }
    manifest.push_str("]}");
    let (code, stdout, stderr) = run_cli(&["--batch-stdin"], Some(&manifest));
    assert_eq!(code, 0, "crate batch failed: {stderr}");
    let val = parse_json(&stdout).expect("parse crate batch json");
    assert_eq!(
        val.get("parse_calls"),
        Some(&JsonValue::Number(3)),
        "expected 1 parse call per file in crate batch: {stdout}"
    );
    let results = val.get("results").and_then(JsonValue::as_array).unwrap();
    let auth_res = results
        .iter()
        .find(|r| r.get("id").and_then(JsonValue::as_str) == Some("authority.rs"))
        .unwrap();
    assert!(
        auth_res
            .get("findings")
            .and_then(JsonValue::as_array)
            .unwrap()
            .is_empty(),
        "expected 0 findings for authority.rs in batch: {stdout}"
    );
    let bad_res = results
        .iter()
        .find(|r| r.get("id").and_then(JsonValue::as_str) == Some("bad_marker.rs"))
        .unwrap();
    assert!(
        !bad_res
            .get("findings")
            .and_then(JsonValue::as_array)
            .unwrap()
            .is_empty(),
        "expected finding for bad_marker.rs in batch: {stdout}"
    );

    // 2. blocking_in_async: all 5 bypasses caught + safe tokio::fs / spawn_blocking controls pass
    let blocking_bypasses = r#"
use std::thread::sleep;
use std::fs::{read_to_string, File};
use std::net::TcpStream;
use std::fs as sfs;
use tokio::fs;

async fn bypass_direct_sleep() {
    sleep(std::time::Duration::from_millis(1));
}
async fn bypass_direct_fs_and_file() {
    let _ = read_to_string("a");
    let _ = File::open("b");
}
async fn bypass_direct_tcp() {
    let _ = TcpStream::connect("127.0.0.1:80");
}
async fn bypass_coexisting_alias() {
    let _ = sfs::read_to_string("c");
}
fn bypass_async_block_in_sync_fn() -> impl std::future::Future<Output = ()> {
    async {
        let _ = std::fs::read_to_string("d");
    }
}
async fn safe_tokio_and_offload() {
    let _ = fs::read_to_string("ok").await;
    let _ = tokio::task::spawn_blocking(|| std::fs::read_to_string("ok")).await;
}
"#;
    let b_findings = ex_guard_audit::audit_blocking_in_async(
        &ParsedSource::parse_preserving_tests(blocking_bypasses).unwrap(),
        true,
    );
    for expected in [
        "bypass_direct_sleep",
        "bypass_direct_fs_and_file",
        "bypass_direct_tcp",
        "bypass_coexisting_alias",
        "bypass_async_block_in_sync_fn",
    ] {
        assert!(
            b_findings.iter().any(|f| f.item_name == expected),
            "expected blocking_in_async finding for {expected}, got: {b_findings:?}"
        );
    }
    assert!(
        !b_findings
            .iter()
            .any(|f| f.item_name == "safe_tokio_and_offload"),
        "unexpected false positive on safe_tokio_and_offload: {b_findings:?}"
    );

    // Glob import bypass + module isolation control
    let glob_src = r#"
mod bad_glob {
    use std::thread::*;
    async fn bad() { sleep(std::time::Duration::from_secs(1)); }
}
mod safe_isolated {
    async fn ok() { sleep(std::time::Duration::from_secs(1)); }
}
"#;
    let glob_findings = ex_guard_audit::audit_blocking_in_async(
        &ParsedSource::parse_preserving_tests(glob_src).unwrap(),
        true,
    );
    assert_eq!(glob_findings.len(), 1, "{glob_findings:?}");
    assert_eq!(glob_findings[0].item_name, "bad");

    // 3. token_issuer_secret: trait impls, public trait declarations, transitive type aliases
    let issuer_bypasses = r#"
type InnerRaw = String;
type OuterRaw = InnerRaw;
type WrappedResult = Result<OuterRaw, ()>;

pub trait TokenIssuer {
    fn issue(&self) -> OuterRaw;
}

pub struct MyService;
impl TokenIssuer for MyService {
    fn issue(&self) -> OuterRaw { String::new() }
}

pub fn mint_jwt_via_alias() -> WrappedResult {
    Ok(String::new())
}

pub fn mint_jwt_safe() -> Result<SecretString, String> {
    Err(String::new())
}
"#;
    let ti_findings = ex_guard_audit::audit_token_issuer_secret(
        &ParsedSource::parse_preserving_tests(issuer_bypasses).unwrap(),
    );
    assert!(
        ti_findings
            .iter()
            .any(|f| f.item_name == "TokenIssuer::issue"),
        "expected trait declaration finding: {ti_findings:?}"
    );
    assert!(
        ti_findings
            .iter()
            .any(|f| f.item_name == "MyService::issue"),
        "expected trait impl finding: {ti_findings:?}"
    );
    assert!(
        ti_findings
            .iter()
            .any(|f| f.item_name == "mint_jwt_via_alias"),
        "expected type alias finding: {ti_findings:?}"
    );
    assert!(
        !ti_findings.iter().any(|f| f.item_name == "mint_jwt_safe"),
        "unexpected false positive on Err=String: {ti_findings:?}"
    );

    // 4. audit_provenance_structs: catches manual `impl<'de> Deserialize<'de>` + `trusted_builder`,
    //    including trait `use` aliases and `type` / `use` aliases on `self_ty`.
    let prov_src = r#"
use serde::Deserialize as De;

pub struct ManualProvenance {
    pub trusted_builder: String,
}
impl<'de> serde::Deserialize<'de> for ManualProvenance {
    fn deserialize<D>(_d: D) -> Result<Self, D::Error> { unimplemented!() }
}

pub struct AliasedTraitProvenance {
    pub trusted_builder: String,
}
impl<'de> De<'de> for AliasedTraitProvenance {
    fn deserialize<D>(_d: D) -> Result<Self, D::Error> { unimplemented!() }
}

pub struct TypeAliasedProvenance {
    pub trusted_builder: String,
}
type ProvAlias = TypeAliasedProvenance;
impl<'de> serde::Deserialize<'de> for ProvAlias {
    fn deserialize<D>(_d: D) -> Result<Self, D::Error> { unimplemented!() }
}

pub struct SafeTrustRoot {
    pub trusted_builder: String,
}
"#;
    let prov_findings =
        audit_provenance_structs(&ParsedSource::parse_preserving_tests(prov_src).unwrap());
    let prov_names: Vec<&str> = prov_findings.iter().map(|f| f.item_name.as_str()).collect();
    assert_eq!(
        prov_names,
        vec![
            "ManualProvenance",
            "AliasedTraitProvenance",
            "TypeAliasedProvenance",
        ],
        "{prov_findings:?}"
    );
}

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
    let findings = ex_guard_audit::audit_blocking_in_async(&parsed, true);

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
pub struct AlphaBuilder<S> {
    field: Option<String>,
    _state: std::marker::PhantomData<S>,
}
impl<S> AlphaBuilder<S> {
    pub fn build(self) -> String {
        dbg!(self.field.unwrap_or_default())
    }
}

pub struct BetaBuilder<S> {
    field: Option<usize>,
    _state: std::marker::PhantomData<S>,
}
impl<S> BetaBuilder<S> {
    pub fn build(self) -> usize {
        let _r = 0..self.field.unwrap_or_default();
        0
    }
}

pub struct GammaBuilder<S> {
    field: Option<String>,
    _state: std::marker::PhantomData<S>,
}
impl<S> GammaBuilder<S> {
    pub fn build(self) -> Result<String, ()> {
        try { Ok(self.field.unwrap_or_default())? }
    }
}
"#;
    let builder_parsed =
        ParsedSource::parse_preserving_tests(builder_src).expect("parse builder option bypasses");
    let builder_findings = ex_guard_audit::audit_typestate_builder_option(&builder_parsed);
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
    let frp_findings = audit_from_request_parts_raw_headers(&frp_parsed);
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
    let bool_findings = audit_session_auth_drift(&parsed_bad_bool);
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
    let good_auth_findings = audit_session_auth_drift(&parsed_good_auth);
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
    let struct_findings = audit_auth_extractor_encapsulation(&parsed_bad_structs);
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
    let good_struct_findings = audit_auth_extractor_encapsulation(&parsed_good_structs);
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

pub fn run() {
    test_pass_attribution_and_independent_parse_errors();
    test_aliased_phantom_data_typestate_bypasses();
    test_jwt_claims_qualified_string_and_usize();
    test_security_audit_rules();
    test_exercise_ast_inspection_and_batch_mode();
    test_unwrapped_snippet_typestate_and_batch_verifier_audits();
    test_migrated_four_security_ast_checks_and_single_parse();
    test_crate_aware_typestate_and_security_bypass_fixes();
    test_unified_walker_anti_bypass_regressions();
    test_anti_regression_bool_auth_and_security_struct_pub_fields();
    test_serve_ndjson_persistent_worker();
}
