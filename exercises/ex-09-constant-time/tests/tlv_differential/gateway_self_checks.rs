//! الفحوص الذاتية لعقد `src/milestone.rs` (تدفقات البوابة الثابتة زمنيًا ونطاق الإعلان).

use ex_guard_kit::DrillContract;

use super::contracts::milestone_contract;

const MILESTONE_STRUCTS: &str = r#"
pub struct GatewayPolicy<'a> { pinned_kid: &'a str, jwt_policy: JwtPolicy<'a>, expected_pkce_digest: &'a [u8; 32] }
pub struct HybridSessionContext<'a> { suite_label: &'a [u8], classical_ss: &'a SecretBuf<32>, pqc_ss: &'a SecretBuf<32>, pqc_ciphertext: &'a [u8], session_key: &'a SecretBuf<32> }
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
"#;

const VALID_PRE_DECL: &str = r#"
pub struct GatewayPolicy<'a> { pinned_kid: &'a str, jwt_policy: JwtPolicy<'a>, expected_pkce_digest: &'a [u8; 32] }
pub struct HybridSessionContext<'a> { suite_label: &'a [u8], classical_ss: &'a SecretBuf<32>, pqc_ss: &'a SecretBuf<32>, pqc_ciphertext: &'a [u8], session_key: &'a SecretBuf<32> }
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
    let valid_field_access = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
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
"#
    );
    assert!(
        contract.verify(&valid_field_access).is_ok(),
        "struct field access rec.tag must not falsely trigger milestone_contract"
    );

    assert!(
        contract.verify(VALID_PRE_DECL).is_ok(),
        "pre-declaration comparisons on unrelated `tag` must not falsely trigger milestone_contract"
    );

    let valid_pkce_getter_ct_eq = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_eq(pkce, policy.expected_pkce_digest()) { return Err(GatewayError::PkceMismatch); }
}
"#
    );
    assert!(
        contract.verify(&valid_pkce_getter_ct_eq).is_ok(),
        "policy.expected_pkce_digest() passed to ct_eq must pass milestone_contract"
    );

    let valid_pkce_getter_helper = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_verify_pkce_s256_digest(pkce, policy.expected_pkce_digest()) { return Err(GatewayError::PkceMismatch); }
}
"#
    );
    assert!(
        contract.verify(&valid_pkce_getter_helper).is_ok(),
        "policy.expected_pkce_digest() passed to ct_verify_pkce_s256_digest must pass milestone_contract"
    );
}

fn assert_gateway_rejected_cases(contract: &DrillContract) {
    let exposed_flags = VALID_PRE_DECL.replace("flags: u8,", "pub flags: u8,");
    let exposed_payload = VALID_PRE_DECL.replace(
        "command_payload: &'a [u8],",
        "pub command_payload: &'a [u8],",
    );
    let exposed_gateway_policy =
        VALID_PRE_DECL.replace("pinned_kid: &'a str,", "pub pinned_kid: &'a str,");
    let exposed_hybrid_ctx = VALID_PRE_DECL.replace(
        "session_key: &'a SecretBuf<32>",
        "pub session_key: &'a SecretBuf<32>",
    );
    let short_circuit_tag = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if tag == mac { return Ok(req); }
    let _ = ct_eq(pkce, policy.expected_pkce_digest);
}
"#
    );
    let short_circuit_pkce = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if policy.expected_pkce_digest == pkce { return Ok(req); }
}
"#
    );
    let decoy_ct_eq = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let _tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    let _ = ct_eq(&[0u8; 32], &[0u8; 32]);
    let _ = ct_eq(&[1u8; 32], &[1u8; 32]);
}
"#
    );
    let helper_short_circuit = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
fn helper(x: &[u8], y: &[u8]) -> bool { x == y }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !helper(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    let _ = ct_eq(pkce, policy.expected_pkce_digest);
}
"#
    );
    let getter_eq = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if policy.expected_pkce_digest() == pkce { return Ok(req); }
}
"#
    );
    let getter_ne = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if policy.expected_pkce_digest() != pkce { return Err(GatewayError::PkceMismatch); }
}
"#
    );
    let helper_getter = format!(
        "{MILESTONE_STRUCTS}{}",
        r#"
fn helper(x: &[u8], y: &[u8]) -> bool { x == y }
pub fn verify_gateway_packet() {
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !helper(pkce, policy.expected_pkce_digest()) { return Err(GatewayError::PkceMismatch); }
}
"#
    );
    contract.assert_self_checks(&[
        (
            "exposed pub field on VerifiedGatewayRequest",
            &exposed_flags,
        ),
        (
            "exposed pub command_payload on VerifiedGatewayRequest",
            &exposed_payload,
        ),
        (
            "exposed pub pinned_kid on GatewayPolicy",
            &exposed_gateway_policy,
        ),
        (
            "exposed pub session_key on HybridSessionContext",
            &exposed_hybrid_ctx,
        ),
        ("short-circuit tag == mac", &short_circuit_tag),
        (
            "short-circuit policy.expected_pkce_digest == pkce",
            &short_circuit_pkce,
        ),
        ("decoy ct_eq calls without secret flows", &decoy_ct_eq),
        (
            "helper fn short-circuiting secret tag",
            &helper_short_circuit,
        ),
        (
            "short-circuit policy.expected_pkce_digest() == pkce",
            &getter_eq,
        ),
        (
            "short-circuit policy.expected_pkce_digest() != pkce",
            &getter_ne,
        ),
        (
            "helper fn short-circuiting policy.expected_pkce_digest()",
            &helper_getter,
        ),
    ]);
}

pub(super) fn assert_gateway_contract_self_checks() {
    let contract = milestone_contract();
    assert_gateway_valid_cases(&contract);
    assert_gateway_rejected_cases(&contract);
}
