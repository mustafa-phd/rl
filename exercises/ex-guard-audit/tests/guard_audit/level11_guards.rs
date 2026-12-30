//! اختبارات AST لمدقّقات المستوى 11 (`level11_guards`).

use ex_guard_audit::{
    ParsedSource, audit_level11_empty_signer, audit_level11_slsa_gate, audit_level11_traceparent,
    audit_level11_vault_xor,
};

fn test_traceparent_ast_audit() {
    // Valid W3C traceparent: version == "00" && parts.len() != 4 must NOT be flagged
    let valid_v00_len = r#"
fn parse_traceparent(h: &str) -> Option<()> {
    let parts: Vec<&str> = h.split('-').collect();
    let version = parts[0];
    let flags = parts[3];
    if version == "00" && parts.len() != 4 {
        return None;
    }
    let _sampled = if flags == "00" { false } else { true };
    Some(())
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(valid_v00_len).expect("valid");
    assert!(
        audit_level11_traceparent(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false)
        )
        .is_empty(),
        "valid v00 length guard and value-computing flags if-expr must be allowed"
    );

    // Rejecting version == "00" via if, match, matches!, and negated inner .all(|c| c == '0')
    let bad_cases = [
        r#"
fn parse_traceparent(version: &str) -> Option<()> {
    if version == "00" { return None; }
    Some(())
}
"#,
        r#"
fn parse_traceparent(flags: &str) -> Result<(), &'static str> {
    match flags {
        "00" => Err("zero flags"),
        _ => Ok(()),
    }
}
"#,
        r#"
fn parse_traceparent(version: &str) -> bool {
    if matches!(version, "00") { return false; }
    true
}
"#,
        r#"
fn parse_traceparent(h: &str) -> Option<()> {
    let parts: Vec<&str> = h.split('-').collect();
    if !parts.iter().all(|p| !p.chars().all(|c| c == '0')) {
        return None;
    }
    Some(())
}
"#,
    ];
    for (idx, src) in bad_cases.iter().enumerate() {
        let parsed = ParsedSource::parse_preserving_tests(src).expect("valid");
        let findings = audit_level11_traceparent(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false),
        );
        assert_eq!(
            findings.len(),
            1,
            "traceparent bad case #{idx} must be flagged, got {findings:?}"
        );
    }
}

fn test_empty_signer_ast_audit() {
    let bad_stubs = [
        "Ok(vec![])",
        "Ok(Vec::new())",
        "Ok(Vec::with_capacity(0))",
        "Ok(Default::default())",
        "Ok(Vec::default())",
        "Ok(vec![0u8; 0])",
        "Ok(b\"\".to_vec())",
        "let sig = Vec::new(); Ok(sig)",
        "let sig: Vec<u8> = Default::default(); Ok(sig)",
    ];
    for body in bad_stubs {
        let src = format!(
            "impl Signer for MockKey {{\n\
             fn sign(&self, _m: &[u8]) -> Result<Vec<u8>, rustls::Error> {{\n\
             {body}\n\
             }}\n\
             }}\n"
        );
        let parsed = ParsedSource::parse_preserving_tests(&src).expect("valid");
        let findings = audit_level11_empty_signer(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false),
        );
        assert_eq!(
            findings.len(),
            1,
            "empty signer stub `{body}` must be flagged, got {findings:?}"
        );
    }

    // Mutated local buffer is NOT an empty stub
    let populated = r#"
impl Signer for RealKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut sig = Vec::new();
        sig.extend_from_slice(msg);
        Ok(sig)
    }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(populated).expect("valid");
    assert!(
        audit_level11_empty_signer(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false)
        )
        .is_empty(),
        "mutated signature buffer must not be flagged"
    );
}

fn test_vault_xor_ast_audit() {
    let bad_vaults = [
        // Tuple struct self.0 ^ msg
        r#"
struct TupleVault(u64);
impl TupleVault {
    fn sign(&self, msg: u64) -> u64 { self.0 ^ msg }
}
"#,
        // Local secret alias in compute_mac
        r#"
struct LocalAliasHsm { secret: u64 }
impl LocalAliasHsm {
    fn compute_mac(&self, msg: u64) -> u64 {
        let k = self.secret;
        k ^ msg
    }
}
"#,
        // sign_* method with rotate_right + ^
        r#"
struct RotVault { key: u64 }
impl RotVault {
    fn sign_digest(&self, msg: u64) -> u64 {
        self.key.rotate_right(5) ^ msg
    }
}
"#,
        // Toy magic literal 0xCAFE_BABE
        r#"
struct DemoVault { key: u64 }
const DEMO_KEY: u64 = 0xCAFE_BABE;
"#,
        // BitXor trait method bypass
        r#"
use std::ops::BitXor;
struct TraitXorVault { signing_key: u64 }
impl TraitXorVault {
    fn sign(&self, msg: u64) -> u64 {
        self.signing_key.bitxor(msg)
    }
}
"#,
        // Nested block local alias + bitxor_assign bypass
        r#"
use std::ops::BitXorAssign;
struct NestedVault { master_key: u64 }
impl NestedVault {
    fn sign_payload(&self, mut msg: u64) -> u64 {
        {
            let k = self.master_key;
            msg.bitxor_assign(k);
        }
        msg
    }
}
"#,
    ];
    for (idx, src) in bad_vaults.iter().enumerate() {
        let parsed = ParsedSource::parse_preserving_tests(src).expect("valid");
        let findings = audit_level11_vault_xor(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false),
        );
        assert_eq!(
            findings.len(),
            1,
            "vault xor bad case #{idx} must be flagged, got {findings:?}"
        );
    }
}

fn assert_slsa_gate_rejected_cases(group: &str, cases: &[&str]) {
    for (idx, src) in cases.iter().enumerate() {
        let parsed = ParsedSource::parse_preserving_tests(src).expect("valid");
        let findings = audit_level11_slsa_gate(
            &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false),
        );
        assert_eq!(
            findings.len(),
            1,
            "slsa gate {group} bad case #{idx} must be flagged, got {findings:?}"
        );
    }
}

fn test_slsa_gate_rejected_compare_and_bool() {
    let bad_gates = [
        // Literal string comparison (previously masked out by lexer!)
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    if issuer == "https://token.actions.githubusercontent.com" {
        return Ok(Artifact);
    }
    Err("bad issuer")
}
"#,
        // Guard clause using !=
        r#"
struct Signed;
fn verify_provenance(issuer: &str, expected_issuer: &str) -> Result<Signed, &'static str> {
    if issuer != expected_issuer {
        return Err("mismatch");
    }
    Ok(Signed)
}
"#,
        // Caller boolean gate
        r#"
fn verify_slsa(ok: bool) -> Result<(), &'static str> {
    if !ok { return Err("SLSA failed"); }
    Ok(())
}
"#,
        // Caller-supplied `sig_ok: bool` in verify_and_decode (DSSE / Verify-Before-Parse)
        r#"
fn verify_and_decode(payload: &[u8], sig_ok: bool) -> Result<&str, &'static str> {
    sig_ok.then_some(()).ok_or("invalid DSSE signature")?;
    std::str::from_utf8(payload).map_err(|_| "bad utf8")
}
"#,
        // Analogous caller-supplied `mac_ok: bool` bypass without SLSA keyword in file
        r#"
fn accept_envelope(body: &[u8], mac_ok: bool) -> Result<&[u8], &'static str> {
    if !mac_ok { return Err("bad mac"); }
    Ok(body)
}
"#,
        // Compound bool condition `ok == true` and `&bool` param
        r#"
fn verify_slsa(ok: &bool) -> Result<(), &'static str> {
    if *ok == true { return Ok(()); }
    Err("SLSA failed")
}
"#,
    ];
    assert_slsa_gate_rejected_cases("compare/bool", &bad_gates);
}

fn test_slsa_gate_rejected_decoys_and_match() {
    let bad_gates = [
        // Decoy bare path `Sha256` without real cryptographic call must still be flagged
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    let _ = Sha256;
    if issuer == "https://token.actions.githubusercontent.com" {
        return Ok(Artifact);
    }
    Err("bad issuer")
}
"#,
        // Decoy bare path `ct_eq` without call must still be flagged
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    let _ = ct_eq;
    if issuer != "https://token.actions.githubusercontent.com" {
        return Err("bad issuer");
    }
    Ok(Artifact)
}
"#,
        // Dead `if false` branch hiding crypto call must still be flagged
        r#"
struct Artifact;
fn verify_slsa(issuer: &str, sig: &[u8], mac: &mut Hmac<Sha256>) -> Result<Artifact, &'static str> {
    if false {
        let _ = mac.verify_slice(sig);
    }
    if issuer != "https://token.actions.githubusercontent.com" {
        return Err("bad issuer");
    }
    Ok(Artifact)
}
"#,
        // String matching via `match`
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    match issuer {
        "https://token.actions.githubusercontent.com" => Ok(Artifact),
        _ => Err("bad issuer"),
    }
}
"#,
        // String matching via `matches!`
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    if matches!(issuer, "https://token.actions.githubusercontent.com") {
        return Ok(Artifact);
    }
    Err("bad issuer")
}
"#,
        // String matching via `.eq()` and `.starts_with()`
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    if issuer.eq("https://token.actions.githubusercontent.com") {
        return Ok(Artifact);
    }
    Err("bad issuer")
}
"#,
        r#"
struct Artifact;
fn verify_slsa(issuer: &str) -> Result<Artifact, &'static str> {
    if !issuer.starts_with("https://token.actions.githubusercontent.com") {
        return Err("bad issuer");
    }
    Ok(Artifact)
}
"#,
    ];
    assert_slsa_gate_rejected_cases("decoy/match", &bad_gates);
}

fn test_slsa_gate_allowed_cases() {
    // Cryptographic SLSA verifier and unrelated bool parameters are allowed
    for good_gate in [
        r#"
fn verify_slsa(issuer: &str, sig: &[u8], mac: &mut Hmac<Sha256>) -> Result<(), &'static str> {
    if issuer != "https://token.actions.githubusercontent.com" {
        return Err("wrong issuer");
    }
    mac.verify_slice(sig).map_err(|_| "bad sig")
}
"#,
        r#"
fn decode_payload(body: &[u8], strict_utf8: bool) -> Result<&str, &'static str> {
    if strict_utf8 { std::str::from_utf8(body).map_err(|_| "utf8") } else { Ok("") }
}
"#,
    ] {
        let parsed = ParsedSource::parse_preserving_tests(good_gate).expect("valid");
        assert!(
            audit_level11_slsa_gate(
                &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(false)
            )
            .is_empty(),
            "valid verifier/non-bypass bool must be allowed: {good_gate}"
        );
    }
}

fn test_slsa_gate_ast_audit() {
    test_slsa_gate_rejected_compare_and_bool();
    test_slsa_gate_rejected_decoys_and_match();
    test_slsa_gate_allowed_cases();
}

fn test_session_issuer_secret_guard() {
    let src = r#"
pub struct SessionManager;
impl SessionManager {
    pub fn create_session(&self, user_id: u64) -> String {
        format!("sess-{user_id}")
    }
}
pub fn create_session(user_id: u64) -> String {
    format!("free-{user_id}")
}
pub fn create_user(name: &str) -> String {
    name.to_string()
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("valid");
    let findings = ex_guard_audit::audit_token_issuer_secret(
        &ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true),
    );
    assert_eq!(
        findings.len(),
        2,
        "both SessionManager::create_session and free create_session must be flagged, got {findings:?}"
    );
    assert!(
        findings.iter().all(|f| f.kind == "token_issuer_secret"),
        "expected token_issuer_secret findings, got {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| f.item_name.contains("create_user")),
        "create_user must not be flagged: {findings:?}"
    );
}

pub fn run() {
    test_traceparent_ast_audit();
    test_empty_signer_ast_audit();
    test_vault_xor_ast_audit();
    test_slsa_gate_ast_audit();
    test_session_issuer_secret_guard();
}
