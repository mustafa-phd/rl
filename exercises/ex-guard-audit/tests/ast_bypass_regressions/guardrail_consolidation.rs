use ex_guard_audit::{
    AuditContext, ParsedSource, audit_csp_policy, audit_non_clone_secret, audit_unbounded_capacity,
    inspect_exercise_ast,
};

#[test]
fn cfg_attr_attestation_does_not_mark_has_test_attr() {
    let src = r#"
#[cfg_attr(feature = "attestation", allow(dead_code))]
pub fn verify_quote() -> bool {
    true
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let insp = inspect_exercise_ast(src, &parsed);
    assert!(
        !insp.has_test_attr,
        "feature = \"attestation\" must not trigger has_test_attr"
    );
    assert!(insp.cfg_test_spans.is_empty());
}

#[test]
fn cfg_attr_all_test_records_span_and_marks_has_test_attr() {
    let src = r#"
#[cfg_attr(all(), test)]
fn hidden_test() {
    assert_eq!(2 + 2, 4);
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let insp = inspect_exercise_ast(src, &parsed);
    assert!(insp.has_test_attr);
    assert!(
        !insp.cfg_test_spans.is_empty(),
        "unconditional #[cfg_attr(all(), test)] must record a cfg_test_span"
    );
}

#[test]
fn non_clone_secret_catches_manual_clone_drop_and_cfg_attr_derive() {
    let manual_clone_with_drop_zeroize = r#"
pub struct SigningKey([u8; 32]);
impl Drop for SigningKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl Clone for SigningKey {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}
"#;
    let parsed = ParsedSource::parse(manual_clone_with_drop_zeroize).expect("parse");
    let findings = audit_non_clone_secret(&AuditContext::new(&parsed));
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "non_clone_secret" && f.item_name == "SigningKey"),
        "expected non_clone_secret finding for SigningKey, got {findings:?}"
    );

    let cfg_attr_clone = r#"
#[derive(ZeroizeOnDrop)]
#[cfg_attr(all(), derive(Clone))]
pub struct ApiSecret([u8; 32]);
"#;
    let parsed_cfg = ParsedSource::parse(cfg_attr_clone).expect("parse");
    let findings_cfg = audit_non_clone_secret(&AuditContext::new(&parsed_cfg));
    assert!(
        findings_cfg
            .iter()
            .any(|f| f.kind == "non_clone_secret" && f.item_name == "ApiSecret"),
        "expected non_clone_secret finding for ApiSecret, got {findings_cfg:?}"
    );

    let clean_secret = r#"
#[derive(ZeroizeOnDrop)]
pub struct CleanSecret([u8; 32]);
"#;
    let parsed_clean = ParsedSource::parse(clean_secret).expect("parse");
    assert!(audit_non_clone_secret(&AuditContext::new(&parsed_clean)).is_empty());
}

#[test]
fn unbounded_capacity_rejects_lower_bound_only_and_accepts_upper_bound() {
    let lower_bound_bypass = r#"
use std::collections::HashMap;
const MIN_KEYS: usize = 1;
pub fn load_keys(entries: &[u8]) -> Result<HashMap<usize, u8>, ()> {
    if entries.len() >= MIN_KEYS {
        let mut map = HashMap::with_capacity(entries.len());
        map.insert(0, entries[0]);
        return Ok(map);
    }
    Err(())
}
"#;
    let parsed = ParsedSource::parse(lower_bound_bypass).expect("parse");
    let findings = audit_unbounded_capacity(&AuditContext::new(&parsed));
    assert!(
        findings.iter().any(|f| f.kind == "unbounded_with_capacity"),
        "expected unbounded_with_capacity for lower-bound-only check, got {findings:?}"
    );

    let vec_lower_bound_bypass = r#"
const MIN_ITEMS: usize = 1;
pub fn parse_items(items: &[u8]) -> Result<Vec<u8>, ()> {
    if items.len() < MIN_ITEMS {
        return Err(());
    }
    let mut out = Vec::with_capacity(items.len());
    out.extend_from_slice(items);
    Ok(out)
}
"#;
    let parsed_vec = ParsedSource::parse(vec_lower_bound_bypass).expect("parse");
    let findings_vec = audit_unbounded_capacity(&AuditContext::new(&parsed_vec));
    assert!(
        findings_vec
            .iter()
            .any(|f| f.kind == "unbounded_with_capacity"),
        "expected unbounded_with_capacity for Vec with lower-bound-only check, got {findings_vec:?}"
    );

    let properly_bounded = r#"
use std::collections::HashMap;
pub fn load_keys(entries: &[u8], max_keys: usize) -> Result<HashMap<usize, u8>, ()> {
    if entries.len() > max_keys {
        return Err(());
    }
    let mut map = HashMap::with_capacity(entries.len());
    for (i, &b) in entries.iter().enumerate() {
        map.insert(i, b);
    }
    Ok(map)
}
"#;
    let parsed_ok = ParsedSource::parse(properly_bounded).expect("parse");
    assert!(audit_unbounded_capacity(&AuditContext::new(&parsed_ok)).is_empty());
}

#[test]
fn csp_policy_flags_unvalidated_nonce_and_directive_concatenation() {
    let unvalidated_nonce = r#"
pub fn render_csp(raw_nonce: &str) -> String {
    format!("default-src 'self'; script-src 'nonce-{raw_nonce}'")
}
"#;
    let parsed = ParsedSource::parse(unvalidated_nonce).expect("parse");
    let findings = audit_csp_policy(&AuditContext::new(&parsed));
    assert!(
        findings.iter().any(|f| f.kind == "csp_unvalidated_nonce"),
        "expected csp_unvalidated_nonce, got {findings:?}"
    );

    let directive_concat = r#"
pub fn render_csp(extra: &str) -> String {
    "default-src 'self'; script-src ".to_owned() + extra
}
"#;
    let parsed_concat = ParsedSource::parse(directive_concat).expect("parse");
    let findings_concat = audit_csp_policy(&AuditContext::new(&parsed_concat));
    assert!(
        findings_concat
            .iter()
            .any(|f| f.kind == "csp_directive_injection"),
        "expected csp_directive_injection, got {findings_concat:?}"
    );

    let validated_newtype = r#"
pub struct CspNonce(String);
impl CspNonce {
    pub fn as_str(&self) -> &str { &self.0 }
}
pub fn render_csp(nonce: &CspNonce) -> String {
    format!("default-src 'self'; script-src 'nonce-{}'", nonce.as_str())
}
"#;
    let parsed_ok = ParsedSource::parse(validated_newtype).expect("parse");
    assert!(audit_csp_policy(&AuditContext::new(&parsed_ok)).is_empty());
}
