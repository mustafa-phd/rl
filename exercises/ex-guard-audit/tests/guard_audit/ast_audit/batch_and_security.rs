use super::*;

fn finding_pairs<'a>(findings: &'a [JsonValue<'a>]) -> Vec<(&'a str, i64)> {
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

fn assert_unwrapped_batch_results(results: &[JsonValue<'_>]) {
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

    let verifier_findings = results[2]
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("verifier findings");
    assert_eq!(
        verifier_findings.len(),
        3,
        "expected 3 verifier findings on unwrapped snippet: {verifier_findings:?}"
    );
    let verifier_pairs = finding_pairs(verifier_findings);
    assert!(verifier_pairs.contains(&("unsealed_verifier_trait", 2)));
    assert!(verifier_pairs.contains(&("forbidden_secret_derive", 4)));
    assert!(verifier_pairs.contains(&("missing_secret_drop_scrubbing", 4)));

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

fn test_unwrapped_snippet_typestate_and_batch_verifier_audits() {
    let unwrapped_ts = concat!(
        "let _seed = 1u8;\n",
        "use std::marker::PhantomData;\n",
        "pub struct Unverified;\n",
        "pub struct Token<S> {\n",
        "    pub raw: String,\n",
        "    _state: PhantomData<S>,\n",
        "}\n",
    );
    let unwrapped_sealed_sibling = concat!(
        "let _seed = 1u8;\n",
        "use std::marker::PhantomData;\n",
        "mod sealed { pub trait Sealed {} impl Sealed for super::Active {} }\n",
        "use sealed::Sealed;\n",
        "pub struct Active;\n",
        "pub struct Handle<S: Sealed> { _s: PhantomData<fn() -> S> }\n",
    );
    let unwrapped_verifier = concat!(
        "let _seed = 1u8;\n",
        "pub trait OpenAuthVerifier { fn verify(&self) -> bool; }\n",
        "#[derive(Debug)]\n",
        "pub struct ApiCred { secret: String }\n",
    );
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
    assert_unwrapped_batch_results(results);
}

fn assert_migrated_token_issuer_and_zeroize_checks() {
    use ex_guard_audit::{ParsedSource, audit_invariant_zeroize_guard, audit_token_issuer_secret};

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
    let issuer_findings = audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(issuer_src).unwrap(),
        )
        .with_skip_cfg_test(true),
    );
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
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(zeroize_src).unwrap(),
        )
        .with_skip_cfg_test(true),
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

    // Raw identifier & type alias bypass regressions (829d11f0)
    let raw_issuer_src = r#"
pub fn r#issue_token() -> r#String { r#String::new() }
pub fn issue_wrapped_token() -> r#Result<r#String, ()> { Ok(r#String::new()) }
"#;
    let raw_issuer_findings = audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(raw_issuer_src).unwrap(),
        )
        .with_skip_cfg_test(true),
    );
    assert_eq!(raw_issuer_findings.len(), 2, "{raw_issuer_findings:?}");

    let alias_and_raw_zeroize_src = r#"
type MyNonce = OutboundNonce;
impl Zeroize for MyNonce {
    fn zeroize(&mut self) {}
}
impl r#Zeroize for r#OutboundNonce {
    fn zeroize(&mut self) {}
}
#[derive(r#Zeroize)]
pub struct r#MinLenSecret(Vec<u8>);
"#;
    let alias_z_findings = audit_invariant_zeroize_guard(
        &ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(alias_and_raw_zeroize_src).unwrap(),
        )
        .with_skip_cfg_test(true),
    );
    assert_eq!(alias_z_findings.len(), 3, "{alias_z_findings:?}");
    assert_eq!(
        alias_z_findings
            .iter()
            .filter(|f| f.kind == "invariant_zeroize_impl" && f.item_name == "OutboundNonce")
            .count(),
        2,
        "{alias_z_findings:?}"
    );
    assert!(
        alias_z_findings
            .iter()
            .any(|f| f.kind == "invariant_zeroize_derive" && f.item_name == "MinLenSecret"),
        "{alias_z_findings:?}"
    );

    let crate_alias_def =
        ParsedSource::parse_preserving_tests("pub type CrateNonce = OutboundNonce;").unwrap();
    let crate_alias_use = ParsedSource::parse_preserving_tests(
        "impl zeroize::Zeroize for crate::CrateNonce { fn zeroize(&mut self) {} }",
    )
    .unwrap();
    let alias_ctx = ex_guard_audit::CrateStringAliasContext::from_parsed_files([
        &crate_alias_def,
        &crate_alias_use,
    ]);
    let crate_z_findings = ex_guard_audit::audit_invariant_zeroize_guard(&{
        let mut _c = ex_guard_audit::AuditContext::new(&crate_alias_use).with_skip_cfg_test(true);
        if let Some(_a) = Some(&alias_ctx) {
            _c = _c.with_string_aliases(_a);
        }
        _c
    });
    assert_eq!(crate_z_findings.len(), 1, "{crate_z_findings:?}");
    assert_eq!(crate_z_findings[0].item_name, "OutboundNonce");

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

fn test_migrated_four_security_ast_checks_and_single_parse() {
    use ex_guard_audit::{ParsedSource, audit_blocking_in_async, audit_typestate_builder_option};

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
    let prod_only = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&parsed_async).with_skip_cfg_test(true),
    );
    assert_eq!(
        prod_only.len(),
        3,
        "expected 3 prod findings: {prod_only:?}"
    );
    assert!(prod_only.iter().all(|f| f.item_name == "bad_handler"));
    let with_tests = audit_blocking_in_async(
        &ex_guard_audit::AuditContext::new(&parsed_async).with_skip_cfg_test(false),
    );
    assert_eq!(
        with_tests.len(),
        4,
        "expected 4 findings with cfg(test): {with_tests:?}"
    );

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
    let bad_b_findings = audit_typestate_builder_option(&ex_guard_audit::AuditContext::new(
        &ParsedSource::parse_preserving_tests(bad_builder).unwrap(),
    ));
    assert_eq!(bad_b_findings.len(), 1, "{bad_b_findings:?}");
    assert_eq!(bad_b_findings[0].kind, "typestate_builder_option");
    assert_eq!(bad_b_findings[0].item_name, "ReqBuilder");
    assert!(
        audit_typestate_builder_option(&ex_guard_audit::AuditContext::new(
            &ParsedSource::parse_preserving_tests(good_builder).unwrap()
        ))
        .is_empty()
    );

    assert_migrated_token_issuer_and_zeroize_checks();
}

pub(super) fn run() {
    test_unwrapped_snippet_typestate_and_batch_verifier_audits();
    test_migrated_four_security_ast_checks_and_single_parse();
}
