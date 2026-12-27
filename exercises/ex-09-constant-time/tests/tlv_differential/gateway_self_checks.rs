//! الفحوص الذاتية لعقد `src/milestone.rs` (تدفقات البوابة الثابتة زمنيًا ونطاق الإعلان).

use ex_guard_kit::DrillContract;

use super::contracts::milestone_contract;

const VALID_PRE_DECL: &str = r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = rec.tag;
    if tag == TAG_MAC || tag.eq(&TAG_MAC) { mac = Some(rec.value); }
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_verify_pkce_s256_digest(pkce, policy.expected_pkce_digest) { return Err(GatewayError::PkceMismatch); }
}
"#;

fn assert_gateway_valid_cases(contract: &DrillContract) {
    let valid_field_access = r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    for rec in records {
        if rec.tag == TAG_MAC || TAG_MAC == rec.tag || rec.tag.eq(&TAG_MAC) { mac = Some(rec.value); }
    }
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    let other = rec.tag;
    if other == TAG_MAC { return Err(GatewayError::UnknownTag(other)); }
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_eq(pkce, policy.expected_pkce_digest) { return Err(GatewayError::PkceMismatch); }
}
"#;
    assert!(
        contract.verify(valid_field_access).is_ok(),
        "struct field access rec.tag must not falsely trigger milestone_contract"
    );

    assert!(
        contract.verify(VALID_PRE_DECL).is_ok(),
        "pre-declaration comparisons on unrelated `tag` must not falsely trigger milestone_contract"
    );

    let valid_pkce_getter_ct_eq = r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_eq(pkce, policy.expected_pkce_digest()) { return Err(GatewayError::PkceMismatch); }
}
"#;
    assert!(
        contract.verify(valid_pkce_getter_ct_eq).is_ok(),
        "policy.expected_pkce_digest() passed to ct_eq must pass milestone_contract"
    );

    let valid_pkce_getter_helper = r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_verify_pkce_s256_digest(pkce, policy.expected_pkce_digest()) { return Err(GatewayError::PkceMismatch); }
}
"#;
    assert!(
        contract.verify(valid_pkce_getter_helper).is_ok(),
        "policy.expected_pkce_digest() passed to ct_verify_pkce_s256_digest must pass milestone_contract"
    );
}

fn assert_gateway_rejected_cases(contract: &DrillContract) {
    let exposed_flags = VALID_PRE_DECL.replace("flags: u8,", "pub flags: u8,");
    let exposed_payload = VALID_PRE_DECL.replace(
        "command_payload: &'a [u8],",
        "pub command_payload: &'a [u8],",
    );
    contract.assert_self_checks(&[
        ("exposed pub field on VerifiedGatewayRequest", &exposed_flags),
        (
            "exposed pub command_payload on VerifiedGatewayRequest",
            &exposed_payload,
        ),
        (
            "short-circuit tag == mac",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if tag == mac { return Ok(req); }
    let _ = ct_eq(pkce, policy.expected_pkce_digest);
}
"#,
        ),
        (
            "short-circuit policy.expected_pkce_digest == pkce",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if policy.expected_pkce_digest == pkce { return Ok(req); }
}
"#,
        ),
        (
            "decoy ct_eq calls without secret flows",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let _tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    let _ = ct_eq(&[0u8; 32], &[0u8; 32]);
    let _ = ct_eq(&[1u8; 32], &[1u8; 32]);
}
"#,
        ),
        (
            "helper fn short-circuiting secret tag",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
fn helper(x: &[u8], y: &[u8]) -> bool { x == y }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !helper(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    let _ = ct_eq(pkce, policy.expected_pkce_digest);
}
"#,
        ),
        (
            "short-circuit policy.expected_pkce_digest() == pkce",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if policy.expected_pkce_digest() == pkce { return Ok(req); }
}
"#,
        ),
        (
            "short-circuit policy.expected_pkce_digest() != pkce",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if policy.expected_pkce_digest() != pkce { return Err(GatewayError::PkceMismatch); }
}
"#,
        ),
        (
            "helper fn short-circuiting policy.expected_pkce_digest()",
            r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
fn helper(x: &[u8], y: &[u8]) -> bool { x == y }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !helper(pkce, policy.expected_pkce_digest()) { return Err(GatewayError::PkceMismatch); }
}
"#,
        ),
    ]);
}

pub(super) fn assert_gateway_contract_self_checks() {
    let contract = milestone_contract();
    assert_gateway_valid_cases(&contract);
    assert_gateway_rejected_cases(&contract);
}
