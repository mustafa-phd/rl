use super::*;
use crate::framing::PROTOCOL_VERSION;
use crate::tokens::DEFAULT_MAX_TOKEN_AGE_SECS;

pub(super) fn encode_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    out.extend_from_slice(val);
}

pub(super) fn encode_frame(version: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(4 + payload.len());
    wire.push(version);
    wire.push(flags);
    wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_valid_packet(
    flags: u8,
    alg: &str,
    kid: &str,
    iss: &str,
    aud: &str,
    exp: u64,
    nbf: Option<u64>,
    iat: Option<u64>,
    pkce_digest: &[u8; 32],
    command: &[u8],
    hybrid: &HybridSessionContext<'_>,
) -> Vec<u8> {
    // بناء حمولة TLV مبدئية بوسم MAC صفري لحساب الطول النهائي للترويسة
    let build_payload = |mac: &[u8; 32]| {
        let mut p = Vec::new();
        encode_tlv(&mut p, TAG_MAC, mac);
        encode_tlv(&mut p, TAG_JWT_ALG, alg.as_bytes());
        encode_tlv(&mut p, TAG_JWT_KID, kid.as_bytes());
        encode_tlv(&mut p, TAG_JWT_ISS, iss.as_bytes());
        encode_tlv(&mut p, TAG_JWT_AUD, aud.as_bytes());
        encode_tlv(&mut p, TAG_JWT_EXP, &exp.to_be_bytes());
        if let Some(v) = nbf {
            encode_tlv(&mut p, TAG_JWT_NBF, &v.to_be_bytes());
        }
        if let Some(v) = iat {
            encode_tlv(&mut p, TAG_JWT_IAT, &v.to_be_bytes());
        }
        encode_tlv(&mut p, TAG_PKCE_DIGEST, pkce_digest);
        encode_tlv(&mut p, TAG_COMMAND, command);
        p
    };

    let placeholder = build_payload(&[0u8; 32]);
    let len_be = (placeholder.len() as u16).to_be_bytes();
    let header_wire = [PROTOCOL_VERSION, flags, len_be[0], len_be[1]];

    // حساب سجل الربط الهجين وسجل PAE بنفس المواصفة المعيارية
    let mut hybrid_transcript = Vec::new();
    hybrid_transcript.extend_from_slice(&(hybrid.suite_label().len() as u16).to_be_bytes());
    hybrid_transcript.extend_from_slice(hybrid.suite_label());
    hybrid_transcript.extend_from_slice(hybrid.classical_ss().as_bytes());
    hybrid_transcript.extend_from_slice(hybrid.pqc_ss().as_bytes());
    hybrid_transcript.extend_from_slice(&(hybrid.pqc_ciphertext().len() as u32).to_be_bytes());
    hybrid_transcript.extend_from_slice(hybrid.pqc_ciphertext());

    let exp_be = exp.to_be_bytes();
    let nbf_be = nbf.map(u64::to_be_bytes);
    let iat_be = iat.map(u64::to_be_bytes);
    let pieces: [&[u8]; 11] = [
        &hybrid_transcript,
        &header_wire,
        alg.as_bytes(),
        kid.as_bytes(),
        iss.as_bytes(),
        aud.as_bytes(),
        &exp_be,
        nbf_be.as_ref().map_or(&[][..], |b| &b[..]),
        iat_be.as_ref().map_or(&[][..], |b| &b[..]),
        pkce_digest,
        command,
    ];
    let mut auth_transcript = Vec::new();
    auth_transcript.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        auth_transcript.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        auth_transcript.extend_from_slice(piece);
    }

    let mac = compute_educational_gateway_tag(hybrid.session_key(), &auth_transcript);
    let payload = build_payload(&mac);
    encode_frame(PROTOCOL_VERSION, flags, &payload)
}

pub(super) fn fixture_context<'a>(
    classical: &'a SecretBuf<32>,
    pqc: &'a SecretBuf<32>,
    ct: &'a [u8],
    key: &'a SecretBuf<32>,
) -> HybridSessionContext<'a> {
    HybridSessionContext::new(b"X25519-MLKEM768-v1", classical, pqc, ct, key)
}

pub(super) fn fixture_policy(pkce: &[u8; 32]) -> GatewayPolicy<'_> {
    let jwt_policy = JwtPolicy::try_new(
        "https://idp.internal",
        "pqc-gateway",
        2_000,
        30,
        DEFAULT_MAX_TOKEN_AGE_SECS,
    )
    .expect("valid fixture JwtPolicy");
    GatewayPolicy::try_new("gw-key-2026.v1", jwt_policy, pkce).expect("valid fixture GatewayPolicy")
}

#[test]
fn gateway_policy_try_new_rejects_unsafe_kid_and_zero_pkce_digest() {
    let jwt_policy = JwtPolicy::try_new(
        "https://idp.internal",
        "pqc-gateway",
        2_000,
        30,
        DEFAULT_MAX_TOKEN_AGE_SECS,
    )
    .expect("valid JwtPolicy");
    let pkce = [0x42u8; 32];

    for bad_kid in ["", ".", "../etc", "bad/kid", "bad kid"] {
        assert_eq!(
            GatewayPolicy::try_new(bad_kid, jwt_policy, &pkce),
            Err(GatewayError::Token(TokenValidationError::UnsafeKid))
        );
    }
    assert_eq!(
        GatewayPolicy::try_new("gw-key-2026.v1", jwt_policy, &[0u8; 32]),
        Err(GatewayError::ZeroPkceDigest)
    );

    let policy = GatewayPolicy::try_new("gw-key-2026.v1", jwt_policy, &pkce).expect("valid policy");
    assert_eq!(policy.pinned_kid(), "gw-key-2026.v1");
    assert_eq!(policy.jwt_policy(), &jwt_policy);
    assert_eq!(policy.expected_pkce_digest(), &pkce);
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let debug_repr = format!("{hybrid:?}");
    assert!(debug_repr.contains("[REDACTED]"));
    assert!(!debug_repr.contains("17"));
    assert!(!debug_repr.contains("34"));
    assert!(!debug_repr.contains("122"));
    assert!(verify_gateway_packet(&[], &hybrid, &policy).is_err());
}

#[test]
fn milestone_accepts_valid_authenticated_gateway_packet() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["GatewayError"])
        .expect("حارس #[non_exhaustive] على GatewayError");
    assert!(
        ast.struct_all_fields_private(
            "HybridSessionContext",
            &[
                "suite_label",
                "classical_ss",
                "pqc_ss",
                "pqc_ciphertext",
                "session_key",
            ],
        ),
        "حارس التغليف: يجب أن تبقى جميع حقول HybridSessionContext خاصة"
    );

    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);
    let wire = build_valid_packet(
        0x05,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(1_950),
        Some(1_950),
        &pkce,
        b"rotate-session-key",
        &hybrid,
    );

    let verified =
        verify_gateway_packet(&wire, &hybrid, &policy).expect("valid gateway packet must pass");
    assert_eq!(verified.flags(), 0x05);
    assert_eq!(verified.kid(), "gw-key-2026.v1");
    assert_eq!(verified.issuer(), "https://idp.internal");
    assert_eq!(verified.command_payload(), b"rotate-session-key");
    assert_eq!(
        verified.hybrid_transcript_len(),
        2 + hybrid.suite_label().len() + 64 + 4 + ct.len()
    );
}

#[test]
fn milestone_rejects_framing_tlv_and_hybrid_binding_violations() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let (key, pkce) = (SecretBuf::new([0x7Au8; 32]), [0x42u8; 32]);
    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);
    // 1) إطار مقطوع وبايتات زائدة بعد الإطار
    assert_eq!(
        verify_gateway_packet(&[0x01, 0x00], &hybrid, &policy),
        Err(GatewayError::Frame(FrameError::Truncated))
    );
    let mut valid_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        None,
        None,
        &pkce,
        b"ping",
        &hybrid,
    );
    let orig_len = valid_wire.len();
    valid_wire.extend_from_slice(&[0xDE, 0xAD]);
    assert_eq!(
        verify_gateway_packet(&valid_wire, &hybrid, &policy),
        Err(GatewayError::TrailingBytes(2))
    );
    valid_wire.truncate(orig_len);
    // 2) تكرار وسم TLV (Parser Differential defense)
    let mut dup_payload = Vec::new();
    encode_tlv(&mut dup_payload, TAG_COMMAND, b"a");
    encode_tlv(&mut dup_payload, TAG_COMMAND, b"b");
    let dup_wire = encode_frame(PROTOCOL_VERSION, 0, &dup_payload);
    assert_eq!(
        verify_gateway_packet(&dup_wire, &hybrid, &policy),
        Err(GatewayError::DuplicateTag(TAG_COMMAND))
    );
    // 3) سياق هجين غير صالح (نص مشفّر فارغ أو سر مشترك صفري بالكامل [0u8; 32])
    let zero_ss = SecretBuf::new([0u8; 32]);
    for (bad_hybrid, expected) in [
        (
            HybridSessionContext::new(hybrid.suite_label(), &classical, &pqc, b"", &key),
            HybridCombinerError::EmptyCiphertext,
        ),
        (
            HybridSessionContext::new(hybrid.suite_label(), &zero_ss, &pqc, ct, &key),
            HybridCombinerError::ZeroSharedSecret,
        ),
        (
            HybridSessionContext::new(hybrid.suite_label(), &classical, &zero_ss, ct, &key),
            HybridCombinerError::ZeroSharedSecret,
        ),
    ] {
        assert_eq!(
            verify_gateway_packet(&valid_wire, &bad_hybrid, &policy),
            Err(GatewayError::Hybrid(expected))
        );
    }
}

#[test]
fn milestone_rejects_forged_mac_bad_pkce_and_policy_violations() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // 1) قلب بت واحد في وسم المصادقة أو تغيير سياق الربط الهجين يُفشل المصادقة
    let mut tampered_mac = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(1_950),
        Some(1_950),
        &pkce,
        b"transfer",
        &hybrid,
    );
    // أول سجل TLV هو TAG_MAC، وقيمته تبدأ عند الإزاحة 4 (frame hdr) + 3 (tlv hdr) = 7
    tampered_mac[7] ^= 0x01;
    assert_eq!(
        verify_gateway_packet(&tampered_mac, &hybrid, &policy),
        Err(GatewayError::AuthenticationFailed)
    );

    let valid_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(1_950),
        Some(1_950),
        &pkce,
        b"transfer",
        &hybrid,
    );
    let other_ct_hybrid = HybridSessionContext::new(
        hybrid.suite_label(),
        &classical,
        &pqc,
        b"mlkem768-ct-DIFFERENT",
        &key,
    );
    assert_eq!(
        verify_gateway_packet(&valid_wire, &other_ct_hybrid, &policy),
        Err(GatewayError::AuthenticationFailed)
    );

    // 2) بصمة PKCE غير مطابقة رغم صحة MAC
    let mut wrong_pkce = pkce;
    wrong_pkce[31] ^= 0x80;
    let wrong_pkce_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(1_950),
        Some(1_950),
        &wrong_pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&wrong_pkce_wire, &hybrid, &policy),
        Err(GatewayError::PkceMismatch)
    );

    // 3) رفض alg: none والرمز المنتهي الصلاحية حتى مع صحة MAC و PKCE
    let alg_none_wire = build_valid_packet(
        0x01,
        "none",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(1_950),
        Some(1_950),
        &pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&alg_none_wire, &hybrid, &policy),
        Err(GatewayError::Token(
            TokenValidationError::UnsupportedAlgorithm
        ))
    );

    let expired_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        1_970,
        Some(1_900),
        Some(1_900),
        &pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&expired_wire, &hybrid, &policy),
        Err(GatewayError::Token(TokenValidationError::TokenExpired))
    );
}
