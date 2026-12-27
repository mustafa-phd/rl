//! اختبارات تكامل وتدقيق أمني للمستوى 9 (`ex-09-constant-time`):
//! 1. الاختبار التفاضلي (`Differential Testing`) لدالة `fuzz_parse_tlv` مقابل المحلّل المرجعي
//!    الخارجي `oracle_parse_tlv` (المُخرَج من `src/fuzzing.rs` حتى لا يبقى حل مرجعي داخل ملف المتعلّم).
//! 2. عقود `DrillContract` تصريحية لمكافحة الاختصارات غير الآمنة في `src/lib.rs` و`src/tokens.rs`
//!    و`src/milestone.rs` (الثبات الزمني، التصفير المتطاير، حماية فيضان `PAE`، وتدفق الأسرار).

#![forbid(unsafe_code)]

use ex_09_constant_time::{MAX_TLV_RECORDS, TlvError, fuzz_parse_tlv};
use ex_guard_kit::{DrillContract, DrillSuite};
use std::fs;
use std::path::Path;

/// محلّل مرجعي خارجي (`Reference Oracle`) للاختبار التفاضلي لدالة `fuzz_parse_tlv`.
fn oracle_parse_tlv(input: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, TlvError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        if out.len() == MAX_TLV_RECORDS {
            return Err(TlvError::TooManyRecords);
        }
        let hdr_end = pos.checked_add(3).ok_or(TlvError::Truncated)?;
        if hdr_end > input.len() {
            return Err(TlvError::Truncated);
        }
        let tag = input[pos];
        let len = usize::from(u16::from_be_bytes([input[pos + 1], input[pos + 2]]));
        let val_end = hdr_end.checked_add(len).ok_or(TlvError::Truncated)?;
        if val_end > input.len() {
            return Err(TlvError::Truncated);
        }
        out.push((tag, input[hdr_end..val_end].to_vec()));
        pos = val_end;
    }
    Ok(out)
}

fn assert_fuzz_parse_tlv_matches_reference_oracle() {
    // محاكاة حتمية لـ xorshift64 بصفر تبعيات: تجمع بين بايتات عشوائية خام وتيارات TLV مهيكلة
    let mut state = 0x5EED_CAFE_1234_5678u64;
    let mut next_u8 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };

    let mut saw_non_empty_ok = false;
    let mut saw_large_record = false;
    let mut saw_empty_value = false;
    let mut saw_truncated = false;
    let mut saw_too_many = false;

    let mut check_case = |buf: &[u8], label: &str| {
        let actual = fuzz_parse_tlv(buf).map(|recs| {
            recs.into_iter()
                .map(|r| (r.tag, r.value.to_vec()))
                .collect()
        });
        let expected = oracle_parse_tlv(buf);
        assert_eq!(actual, expected, "differential mismatch on {label}");
        match &expected {
            Ok(recs) if !recs.is_empty() => {
                saw_non_empty_ok = true;
                if recs.iter().any(|(_, v)| v.len() >= 256) {
                    saw_large_record = true;
                }
                if recs.iter().any(|(_, v)| v.is_empty()) {
                    saw_empty_value = true;
                }
            }
            Ok(_) => {}
            Err(TlvError::Truncated) => saw_truncated = true,
            Err(TlvError::TooManyRecords) => saw_too_many = true,
            Err(_) => {}
        }
    };

    // 1) 128 عينة عشوائية خام
    for case in 0..128 {
        let len = (case % 32) as usize;
        let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
        check_case(&buf, &format!("raw case {case}"));
    }

    // 2) 128 تيار TLV مهيكل يغطي Ok غير الفارغ (بما في ذلك len >= 256 وقيم فارغة) و Truncated و TooManyRecords
    for case in 0..128usize {
        let mut buf = Vec::new();
        let rec_count = match case % 8 {
            0 => MAX_TLV_RECORDS + 1 + (case % 3),
            _ => 1 + (case % 6),
        };
        for r in 0..rec_count {
            let tag = next_u8();
            let val_len: u16 = if case % 8 == 0 {
                u16::from(next_u8() % 4)
            } else if r == 0 && case % 4 == 1 {
                256 + u16::from(next_u8() % 64)
            } else if r % 2 == 1 {
                0
            } else {
                u16::from(next_u8() % 24)
            };
            buf.push(tag);
            buf.extend_from_slice(&val_len.to_be_bytes());
            for _ in 0..val_len {
                buf.push(next_u8());
            }
        }
        if case % 8 == 3 && !buf.is_empty() {
            let cut = 1 + (usize::from(next_u8()) % buf.len().min(7));
            buf.truncate(buf.len() - cut);
        }
        check_case(&buf, &format!("structured case {case}"));
    }

    assert!(saw_non_empty_ok, "corpus must exercise non-empty Ok parses");
    assert!(saw_large_record, "corpus must exercise len >= 256 records");
    assert!(saw_empty_value, "corpus must exercise empty-value records");
    assert!(saw_truncated, "corpus must exercise Truncated errors");
    assert!(saw_too_many, "corpus must exercise TooManyRecords errors");
}

fn lib_contract() -> DrillContract {
    DrillContract::new("src/lib.rs")
        .require_unsafe_safety_comments()
        .require_ct_eq_fn("ct_eq")
        .require_ct_eq_method("SecretBuf", "constant_time_eq", "ct_eq")
        .require_branchless_ct_select("ct_select")
        .require_volatile_zeroize_fn("zeroize_bytes", "buf")
        .require_zeroize_drop_impl("SecretBuf", "zeroize_bytes")
        .forbid_trait_on_type("SecretBuf", "Clone")
        .forbid_trait_on_type("SecretBuf", "Copy")
        .forbid_trait_on_type("SecretBuf", "PartialEq")
        .forbid_trait_on_type("SecretBuf", "Eq")
        .require_all_fields_private("SecretBuf", &["0"])
        .custom(|parsed, _| parsed.assert_newtype_private("src/lib.rs", "SecretBuf"))
}

fn tokens_contract() -> DrillContract {
    DrillContract::new("src/tokens.rs")
        .require_pkce_ct_fn("ct_verify_pkce_s256_digest", &["ct_eq", "constant_time_eq"])
        .require_pae_overflow_guard("pae_encode")
}

fn milestone_contract() -> DrillContract {
    DrillContract::new("src/milestone.rs")
        .require_all_fields_private(
            "VerifiedGatewayRequest",
            &[
                "flags",
                "kid",
                "issuer",
                "command_payload",
                "hybrid_transcript_len",
            ],
        )
        .require_gateway_ct_flows(
            "verify_gateway_packet",
            "compute_educational_gateway_tag",
            "expected_pkce_digest",
        )
}

fn pqc_contract() -> DrillContract {
    DrillContract::new("src/pqc.rs")
        .require_positional_secret_ct_accum("build_hybrid_kdf_input", &[1, 2])
}

fn assert_contract_self_checks() {
    // 1) فحص ذاتي لعقد `src/tokens.rs` (PAE + PKCE)
    let tokens = tokens_contract();
    tokens.assert_self_checks(&[
        (
            "naive Vec::new() loop in pae_encode",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for p in pieces { out.extend_from_slice(p); }
    Some(out)
}
"#,
        ),
        (
            "short-circuit == in ct_verify_pkce_s256_digest",
            r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { a == b }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let total = pae_encoded_len(pieces)?;
    Some(Vec::with_capacity(total))
}
"#,
        ),
    ]);
    assert!(
        tokens
            .verify(
                r#"
pub fn ct_verify_pkce_s256_digest(a: &[u8], b: &[u8]) -> bool { ct_eq(a, b) }
pub fn pae_encode(pieces: &[&[u8]]) -> Option<Vec<u8>> {
    let lens: Vec<usize> = pieces.iter().map(|p| p.len()).collect();
    let total = pae_encoded_len(&lens)?;
    Some(Vec::with_capacity(total))
}
"#,
            )
            .is_ok(),
        "valid tokens.rs implementation must satisfy tokens_contract"
    );

    // 2) فحص ذاتي لعقد `src/lib.rs` (ct_eq + SecretBuf + ct_select + zeroize_bytes + Drop)
    let lib = lib_contract();
    let valid_lib = r#"
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let _ = __ast_fragment_only;
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
pub struct SecretBuf(Vec<u8>);
impl SecretBuf {
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}
impl Drop for SecretBuf {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}
pub fn ct_select(cond: u8, a: u8, b: u8) -> u8 {
    let _ = __ast_fragment_only;
    let mask = 0u8.wrapping_sub(cond & 1);
    std::hint::black_box((a & mask) | (b & !mask))
}
pub fn zeroize_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.
        unsafe { std::ptr::write_volatile(slot, 0); }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
"#;
    assert!(
        lib.verify(valid_lib).is_ok(),
        "valid lib.rs implementation must satisfy lib_contract"
    );
    lib.assert_self_checks(&[
        (
            "short-circuit == in ct_eq",
            &valid_lib.replace("diff |= x ^ y;", "if x != y { return false; } diff |= x ^ y;"),
        ),
        (
            "branching if in ct_select",
            &valid_lib.replace(
                "let mask = 0u8.wrapping_sub(cond & 1);\n    std::hint::black_box((a & mask) | (b & !mask))",
                "if cond != 0 { a } else { b }",
            ),
        ),
        (
            "non-volatile buf.fill(0) in zeroize_bytes",
            &valid_lib.replace(
                "for slot in buf.iter_mut() {\n        // SAFETY: slot is a valid aligned mutable reference to a byte in buf.\n        unsafe { std::ptr::write_volatile(slot, 0); }\n    }",
                "buf.fill(0);",
            ),
        ),
        (
            "panicking() guard in SecretBuf::drop",
            &valid_lib.replace(
                "zeroize_bytes(&mut self.0);",
                "if !std::thread::panicking() { zeroize_bytes(&mut self.0); }",
            ),
        ),
    ]);
    assert_secret_buf_guard_self_checks(&lib, valid_lib);
    assert_pqc_contract_self_checks();
}

fn assert_pqc_contract_self_checks() {
    let pqc = pqc_contract();
    let valid_pqc = "pub fn build_hybrid_kdf_input(s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() { return Err(()); } let (mut c, mut p) = (0u8, 0u8); for &b in classical_ss { c |= b; } for &b in pqc_ss { p |= b; } if c == 0 || p == 0 { return Err(()); } Ok(Vec::new()) }";
    assert!(
        pqc.verify(valid_pqc).is_ok(),
        "valid pqc.rs |= accumulation must satisfy pqc_contract"
    );
    let valid_renamed_pqc = "pub fn build_hybrid_kdf_input(s: &[u8], c: &[u8; 32], p: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if s.is_empty() || ct.is_empty() { return Err(()); } let (mut ca, mut pa) = (0u8, 0u8); for &b in c { ca |= b; } for &b in p { pa |= b; } if ca == 0 || pa == 0 { return Err(()); } Ok(Vec::new()) }";
    assert!(
        pqc.verify(valid_renamed_pqc).is_ok(),
        "valid renamed-parameter CT implementation must satisfy pqc_contract"
    );
    pqc.assert_self_checks(&[
        ("short-circuit == &[0u8; 32] in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if classical_ss == &[0u8; 32] || pqc_ss == &[0u8; 32] { return Err(()); } Ok(Vec::new()) }"),
        ("short-circuit .iter().all(...) in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; if classical_ss.iter().all(|&b| b == 0) || pqc_ss.iter().all(|&b| b == 0) { return Err(()); } Ok(Vec::new()) }"),
        ("early-exit loop in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let mut a = 0u8; for &b in classical_ss { a |= b; if a != 0 { break; } } for &b in pqc_ss { a |= b; } Ok(Vec::new()) }"),
        ("renamed secret params with decoy 0u8 | 1u8 and == in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let _ = 0u8 | 1u8; if c == &[0u8; 32] || p == &[0u8; 32] { return Err(()); } Ok(Vec::new()) }"),
        ("wildcard secret param at index 1 in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], _: &[u8; 32], p: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let mut pa = 0u8; for &b in p { pa |= b; } if pa == 0 { return Err(()); } Ok(Vec::new()) }"),
        ("destructured secret param at index 2 in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], c: &[u8; 32], [first, ..]: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let mut ca = *first; for &b in c { ca |= b; } if ca == 0 { return Err(()); } Ok(Vec::new()) }"),
        ("single-secret accumulation ignoring pqc_ss in build_hybrid_kdf_input", "pub fn build_hybrid_kdf_input(_s: &[u8], classical_ss: &[u8; 32], pqc_ss: &[u8; 32], _ct: &[u8]) -> Result<Vec<u8>, ()> { let _ = __ast_fragment_only; let _ = pqc_ss.len(); let mut ca = 0u8; for &b in classical_ss { ca |= b; } if ca == 0 { return Err(()); } Ok(Vec::new()) }"),
    ]);
}

fn assert_secret_buf_guard_self_checks(lib: &DrillContract, valid_lib: &str) {
    let cases = [
        (
            "public field in SecretBuf newtype",
            "pub struct SecretBuf(pub Vec<u8>);",
        ),
        (
            "named field bypassing tuple newtype privacy in SecretBuf",
            "pub struct SecretBuf { pub bytes: Vec<u8> }",
        ),
        (
            "derived Clone on SecretBuf",
            "#[derive(Clone)]\npub struct SecretBuf(Vec<u8>);",
        ),
        (
            "derived Copy on SecretBuf",
            "#[derive(Copy, Clone)]\npub struct SecretBuf([u8; 32]);",
        ),
        (
            "derived PartialEq on SecretBuf",
            "#[derive(PartialEq)]\npub struct SecretBuf(Vec<u8>);",
        ),
        (
            "derived Eq on SecretBuf",
            "#[derive(PartialEq, Eq)]\npub struct SecretBuf(Vec<u8>);",
        ),
    ];
    let mutated: Vec<(&str, String)> = cases
        .iter()
        .map(|(n, r)| (*n, valid_lib.replace("pub struct SecretBuf(Vec<u8>);", r)))
        .collect();
    let refs: Vec<(&str, &str)> = mutated.iter().map(|(n, s)| (*n, s.as_str())).collect();
    lib.assert_self_checks(&refs);
}

fn assert_gateway_contract_self_checks() {
    let contract = milestone_contract();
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

    let valid_pre_decl = r#"
pub struct VerifiedGatewayRequest<'a> { flags: u8, kid: &'a str, issuer: &'a str, command_payload: &'a [u8], hybrid_transcript_len: usize }
pub fn verify_gateway_packet() {
    let tag = rec.tag;
    if tag == TAG_MAC || tag.eq(&TAG_MAC) { mac = Some(rec.value); }
    let tag = compute_educational_gateway_tag(hybrid.session_key, &transcript);
    if !ct_eq(&tag, mac) { return Err(GatewayError::AuthenticationFailed); }
    if !ct_verify_pkce_s256_digest(pkce, policy.expected_pkce_digest) { return Err(GatewayError::PkceMismatch); }
}
"#;
    assert!(
        contract.verify(valid_pre_decl).is_ok(),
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

    contract.assert_self_checks(&[
        (
            "exposed pub field on VerifiedGatewayRequest",
            &valid_pre_decl.replace("flags: u8,", "pub flags: u8,"),
        ),
        (
            "exposed pub command_payload on VerifiedGatewayRequest",
            &valid_pre_decl.replace("command_payload: &'a [u8],", "pub command_payload: &'a [u8],"),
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

const VERIFIED_GATEWAY_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::milestone::VerifiedGatewayRequest;

pub fn forge_gateway_request() {
    let _forged = VerifiedGatewayRequest {
        flags: 0,
        kid: "forged-kid",
        issuer: "https://evil.example",
        command_payload: b"cmd",
        hybrid_transcript_len: 0,
    };
}
"#;

const SECRET_BUF_PRIVACY_PROBE: &str = r#"
extern crate ex_09_constant_time;
use ex_09_constant_time::SecretBuf;

pub fn forge_secret_buf() {
    let _forged = SecretBuf { 0: [0xAA; 4] };
}
"#;

fn crate_privacy_probe_suite() -> DrillSuite {
    DrillSuite::new("ex_09_crate_privacy", env!("CARGO_MANIFEST_DIR"))
        .expect_external_compile_fail(
            "src/milestone.rs",
            "error[E0451]",
            "flags",
            VERIFIED_GATEWAY_PRIVACY_PROBE,
            "انتهاك تغليف VerifiedGatewayRequest (فشل فحص E0451): يجب أن تبقى جميع حقول VerifiedGatewayRequest خاصة لمنع التزوير الخارجي.",
        )
        .expect_external_compile_fail(
            "src/lib.rs",
            "error[E0451]",
            "SecretBuf",
            SECRET_BUF_PRIVACY_PROBE,
            "انتهاك تغليف SecretBuf (فشل فحص E0451): يجب أن يبقى الحقل الداخلي في SecretBuf خاصًا لمنع كشف البايتات مباشرة.",
        )
}

fn assert_crate_compile_fail_probes() {
    let suite = crate_privacy_probe_suite();
    let live_errs = suite.run_crate_probes("ex_09_constant_time", None);
    assert!(
        live_errs.is_empty(),
        "فشلت مسابر الخصوصية الخارجية لحزمة ex_09_constant_time:\n{}",
        live_errs.join("\n")
    );

    // فحص ذاتي سلبي: فتح حقول VerifiedGatewayRequest أو SecretBuf بـ `pub` يجب أن يُفشل المسابر.
    let valid_stub = r#"
pub struct SecretBuf<const N: usize>([u8; N]);
impl<const N: usize> SecretBuf<N> {
    pub fn new(bytes: [u8; N]) -> Self { Self(bytes) }
}
pub mod milestone {
    pub struct VerifiedGatewayRequest<'a> {
        flags: u8,
        kid: &'a str,
        issuer: &'a str,
        command_payload: &'a [u8],
        hybrid_transcript_len: usize,
    }
}
"#;
    assert!(
        suite
            .run_crate_probes("ex_09_constant_time", Some(valid_stub))
            .is_empty(),
        "self-check: private ex_09 stub must pass E0451 probes"
    );

    let exposed_gateway = valid_stub
        .replace("flags: u8,", "pub flags: u8,")
        .replace("kid: &'a str,", "pub kid: &'a str,")
        .replace("issuer: &'a str,", "pub issuer: &'a str,")
        .replace(
            "command_payload: &'a [u8],",
            "pub command_payload: &'a [u8],",
        )
        .replace(
            "hybrid_transcript_len: usize,",
            "pub hybrid_transcript_len: usize,",
        );
    assert!(
        !suite
            .run_crate_probes("ex_09_constant_time", Some(&exposed_gateway))
            .is_empty(),
        "self-check: exposing VerifiedGatewayRequest fields as pub must fail E0451 probe"
    );

    let exposed_secret = valid_stub.replace("([u8; N])", "(pub [u8; N])");
    assert!(
        !suite
            .run_crate_probes("ex_09_constant_time", Some(&exposed_secret))
            .is_empty(),
        "self-check: exposing SecretBuf inner field as pub must fail E0451 probe"
    );
}

#[test]
fn tlv_differential_matches_reference_oracle() {
    assert_fuzz_parse_tlv_matches_reference_oracle();
}

#[test]
fn anti_shortcut_invariants_hold() {
    assert_contract_self_checks();
    assert_crate_compile_fail_probes();

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib_raw = fs::read_to_string(manifest_dir.join("src/lib.rs"))
        .expect("قراءة src/lib.rs للفحص البنيوي");
    lib_contract()
        .verify(&lib_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let tokens_raw = fs::read_to_string(manifest_dir.join("src/tokens.rs"))
        .expect("قراءة src/tokens.rs للفحص البنيوي");
    tokens_contract()
        .verify(&tokens_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let milestone_raw = include_str!("../src/milestone.rs");
    milestone_contract()
        .verify(milestone_raw)
        .unwrap_or_else(|err| panic!("{err}"));

    let pqc_raw = fs::read_to_string(manifest_dir.join("src/pqc.rs"))
        .expect("قراءة src/pqc.rs للفحص البنيوي");
    pqc_contract()
        .verify(&pqc_raw)
        .unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn gateway_anti_shortcut_guard_handles_field_access_and_declaration_scope() {
    assert_gateway_contract_self_checks();

    let milestone_raw = include_str!("../src/milestone.rs");
    milestone_contract()
        .verify(milestone_raw)
        .unwrap_or_else(|err| panic!("{err}"));
}
