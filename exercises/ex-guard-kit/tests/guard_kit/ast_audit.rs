//! اختبارات الانحدار لوسوم مسار التدقيق (`"audit"`), ومعالجة الأخطاء المستقلة،
//! وتدقيق typestate وJWT والأمان وبنية التمارين والحزم الدُفعية داخل `ex-guard-audit`.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use ex_guard_kit::json_mini::{JsonValue, parse_json};
use ex_guard_kit::{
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

    let (code, stdout, stderr) = run_cli(
        &[
            "--mode",
            "all",
            "--root",
            tmp_dir.to_str().unwrap(),
            cfg_file.to_str().unwrap(),
            broken_file.to_str().unwrap(),
            missing_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(
        code, 1,
        "expected exit code 1 with findings; stderr={stderr}"
    );

    // Verify `"audit"` appears after `"detail"` and `"schema_version":1` is preserved.
    assert!(stdout.starts_with("{\"schema_version\":1,\"files_audited\":3,\"findings\":["));
    let detail_idx = stdout.find("\"detail\":").expect("detail field");
    let audit_idx = stdout.find("\"audit\":").expect("audit field");
    assert!(
        audit_idx > detail_idx,
        "audit field must be serialized after detail: {stdout}"
    );

    let parsed = parse_json(&stdout).expect("valid JSON output");
    let findings = parsed
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("findings array");

    // cfg_test_file.rs: ONLY audit="verifier", ZERO audit="safety"
    let cfg_findings: Vec<&JsonValue> = findings
        .iter()
        .filter(|f| f.get("file").and_then(JsonValue::as_str) == Some("cfg_test_file.rs"))
        .collect();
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
    let broken_audits: Vec<&str> = findings
        .iter()
        .filter(|f| f.get("file").and_then(JsonValue::as_str) == Some("broken.rs"))
        .filter_map(|f| f.get("audit").and_then(JsonValue::as_str))
        .collect();
    assert_eq!(
        broken_audits,
        vec!["safety", "verifier"],
        "broken.rs must emit independent safety and verifier parse_error findings in sorted order"
    );

    // does_not_exist.rs: audit="io"
    let io_findings: Vec<&JsonValue> = findings
        .iter()
        .filter(|f| f.get("file").and_then(JsonValue::as_str) == Some("does_not_exist.rs"))
        .collect();
    assert_eq!(io_findings.len(), 1);
    assert_eq!(
        io_findings[0].get("kind").and_then(JsonValue::as_str),
        Some("io_error")
    );
    assert_eq!(
        io_findings[0].get("audit").and_then(JsonValue::as_str),
        Some("io")
    );

    // --stdin-verifier emits audit="verifier"
    let (vcode, vout, _) = run_cli(
        &["--stdin-verifier"],
        Some("pub trait OpenAuthVerifier { fn ok(&self) -> bool; }\n"),
    );
    assert_eq!(vcode, 1);
    assert!(
        vout.contains("\"kind\":\"unsealed_verifier_trait\"")
            && vout.contains("\"audit\":\"verifier\""),
        "--stdin-verifier output: {vout}"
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
        ex_guard_kit::json_mini::push_json_str(&mut manifest, id);
        manifest.push_str(",\"source\":");
        ex_guard_kit::json_mini::push_json_str(&mut manifest, src);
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

pub fn run() {
    test_pass_attribution_and_independent_parse_errors();
    test_aliased_phantom_data_typestate_bypasses();
    test_jwt_claims_qualified_string_and_usize();
    test_security_audit_rules();
    test_exercise_ast_inspection_and_batch_mode();
    test_unwrapped_snippet_typestate_and_batch_verifier_audits();
}
