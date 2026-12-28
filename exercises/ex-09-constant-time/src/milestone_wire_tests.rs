use super::tests::*;
use super::*;
use crate::{DEFAULT_MAX_TOKEN_AGE_SECS, PROTOCOL_VERSION};

fn find_tlv_value_range(wire_packet: &[u8], target_tag: u8) -> (usize, usize) {
    let mut pos = 4usize; // تخطّي ترويسة الإطار (4 بايتات)
    while pos + 3 <= wire_packet.len() {
        let tag = wire_packet[pos];
        let len = usize::from(u16::from_be_bytes([
            wire_packet[pos + 1],
            wire_packet[pos + 2],
        ]));
        let val_start = pos + 3;
        let val_end = val_start + len;
        if tag == target_tag {
            return (val_start, val_end);
        }
        pos = val_end;
    }
    panic!("expected TLV tag 0x{target_tag:02X} in test packet");
}

#[test]
fn milestone_rejects_wire_tampering_in_jwt_and_pkce_tlv_values() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    let mut valid_wire = build_valid_packet(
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

    // قلب بت واحد داخل كل حقل JWT أو PKCE أو أمر عبر الشبكة يجب أن يفشل في المصادقة
    // (AuthenticationFailed) قبل الوصول إلى فحوصات PKCE أو JWT.
    // استخدام ^= 0x01 يحافظ على صلاحية ASCII UTF-8 لحقول النصوص فلا يتخفّى كـ MalformedField.
    for tag in [
        TAG_JWT_ALG,
        TAG_JWT_KID,
        TAG_JWT_ISS,
        TAG_JWT_AUD,
        TAG_JWT_EXP,
        TAG_JWT_NBF,
        TAG_JWT_IAT,
        TAG_PKCE_DIGEST,
        TAG_COMMAND,
    ] {
        let (val_start, val_end) = find_tlv_value_range(&valid_wire, tag);
        assert!(val_start < val_end, "tag 0x{tag:02X} must be non-empty");
        valid_wire[val_start] ^= 0x01;
        assert_eq!(
            verify_gateway_packet(&valid_wire, &hybrid, &policy),
            Err(GatewayError::AuthenticationFailed),
            "tampering with TLV tag 0x{tag:02X} must fail MAC verification before downstream checks"
        );
        valid_wire[val_start] ^= 0x01;
    }

    // التحقق من عدم تصادم nbf = Some(0) (قطعة PAE بطول 8 بايتات) مع nbf = None (قطعة فارغة)
    let nbf_zero_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(0),
        None,
        &pkce,
        b"transfer",
        &hybrid,
    );
    verify_gateway_packet(&nbf_zero_wire, &hybrid, &policy)
        .expect("nbf = Some(0) must encode as 8-byte BE piece distinct from None");
}

#[test]
fn milestone_rejects_malformed_mac_field_on_complete_packet() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // حزمة مكتملة بجميع الحقول الإلزامية لكن بطول 16 بايت فقط لـ TAG_MAC بدل 32 بايت
    let mut payload = Vec::new();
    encode_tlv(&mut payload, TAG_MAC, &[0xAA; 16]);
    encode_tlv(&mut payload, TAG_JWT_ALG, b"HS256");
    encode_tlv(&mut payload, TAG_JWT_KID, b"gw-key-2026.v1");
    encode_tlv(&mut payload, TAG_JWT_ISS, b"https://idp.internal");
    encode_tlv(&mut payload, TAG_JWT_AUD, b"pqc-gateway");
    encode_tlv(&mut payload, TAG_JWT_EXP, &2_600u64.to_be_bytes());
    encode_tlv(&mut payload, TAG_PKCE_DIGEST, &pkce);
    encode_tlv(&mut payload, TAG_COMMAND, b"ping");

    let wire = encode_frame(PROTOCOL_VERSION, 0, &payload);
    assert_eq!(
        verify_gateway_packet(&wire, &hybrid, &policy),
        Err(GatewayError::MalformedField(TAG_MAC))
    );
}

fn build_complete_packet_with_override(
    pkce: &[u8; 32],
    override_tag: u8,
    override_val: &[u8],
) -> Vec<u8> {
    let exp_be = 2_600u64.to_be_bytes();
    let nbf_be = 1_950u64.to_be_bytes();
    let iat_be = 1_950u64.to_be_bytes();
    let fields: [(u8, &[u8]); 10] = [
        (TAG_MAC, &[0xAA; 32]),
        (TAG_JWT_ALG, b"HS256"),
        (TAG_JWT_KID, b"gw-key-2026.v1"),
        (TAG_JWT_ISS, b"https://idp.internal"),
        (TAG_JWT_AUD, b"pqc-gateway"),
        (TAG_JWT_EXP, &exp_be),
        (TAG_JWT_NBF, &nbf_be),
        (TAG_JWT_IAT, &iat_be),
        (TAG_PKCE_DIGEST, pkce),
        (TAG_COMMAND, b"ping"),
    ];

    let mut payload = Vec::new();
    for (tag, default_val) in fields {
        let val = if tag == override_tag {
            override_val
        } else {
            default_val
        };
        encode_tlv(&mut payload, tag, val);
    }
    encode_frame(PROTOCOL_VERSION, 0, &payload)
}

#[test]
fn milestone_rejects_malformed_utf8_jwt_string_fields_on_complete_packet() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // حزمة مكتملة بجميع الحقول لكن بايتات UTF-8 غير صالحة في كل حقل نصي على حدة
    let invalid_utf8: &[u8] = &[0xFF, 0xFE, 0x80];
    for tag in [TAG_JWT_ALG, TAG_JWT_KID, TAG_JWT_ISS, TAG_JWT_AUD] {
        let wire = build_complete_packet_with_override(&pkce, tag, invalid_utf8);
        assert_eq!(
            verify_gateway_packet(&wire, &hybrid, &policy),
            Err(GatewayError::MalformedField(tag)),
            "invalid UTF-8 in TLV tag 0x{tag:02X} must return MalformedField(0x{tag:02X})"
        );
    }
}

#[test]
fn milestone_rejects_malformed_fixed_length_pkce_and_time_fields_on_complete_packet() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // حزمة مكتملة بجميع الحقول لكن بطول خاطئ لـ TAG_PKCE_DIGEST (ليس 32 بايت)
    // أو لحقول الوقت TAG_JWT_EXP / TAG_JWT_NBF / TAG_JWT_IAT (ليست 8 بايتات)
    let bad_cases: [(u8, &[u8]); 5] = [
        (TAG_PKCE_DIGEST, &[0x42u8; 31]),
        (TAG_PKCE_DIGEST, &[0x42u8; 33]),
        (TAG_JWT_EXP, &[0u8; 4]),
        (TAG_JWT_NBF, &[0u8; 7]),
        (TAG_JWT_IAT, &[0u8; 9]),
    ];
    for (tag, bad_val) in bad_cases {
        let wire = build_complete_packet_with_override(&pkce, tag, bad_val);
        assert_eq!(
            verify_gateway_packet(&wire, &hybrid, &policy),
            Err(GatewayError::MalformedField(tag)),
            "wrong length ({} bytes) for TLV tag 0x{tag:02X} must return MalformedField(0x{tag:02X})",
            bad_val.len()
        );
    }
}

#[test]
fn milestone_rejects_missing_required_tlv_field() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // حزمة سليمة البنية ينقصها الحقل الإلزامي TAG_COMMAND
    let mut payload = Vec::new();
    encode_tlv(&mut payload, TAG_MAC, &[0xAA; 32]);
    encode_tlv(&mut payload, TAG_JWT_ALG, b"HS256");
    encode_tlv(&mut payload, TAG_JWT_KID, b"gw-key-2026.v1");
    encode_tlv(&mut payload, TAG_JWT_ISS, b"https://idp.internal");
    encode_tlv(&mut payload, TAG_JWT_AUD, b"pqc-gateway");
    encode_tlv(&mut payload, TAG_JWT_EXP, &2_600u64.to_be_bytes());
    encode_tlv(&mut payload, TAG_PKCE_DIGEST, &pkce);

    let wire = encode_frame(PROTOCOL_VERSION, 0, &payload);
    assert_eq!(
        verify_gateway_packet(&wire, &hybrid, &policy),
        Err(GatewayError::MissingField(TAG_COMMAND))
    );
}

#[test]
fn milestone_rejects_truncated_tlv_stream() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // إطار ثنائي مكتمل يحمل تيار TLV مقطوعًا (سجل MAC يعلن 32 بايت لكنه لا يضم سوى بايتين)
    let truncated_tlv = [TAG_MAC, 0x00, 0x20, 0xAA, 0xBB];
    let wire = encode_frame(PROTOCOL_VERSION, 0, &truncated_tlv);
    assert_eq!(
        verify_gateway_packet(&wire, &hybrid, &policy),
        Err(GatewayError::Tlv(TlvError::Truncated))
    );
}

#[test]
fn milestone_enforces_jwt_temporal_claims_nbf_iat_and_lifetime() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);

    // 1) nbf بعد now_unix + leeway_secs (2_031 > 2_030) => TokenNotYetValid
    let not_yet_valid_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(2_031),
        Some(1_950),
        &pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&not_yet_valid_wire, &hybrid, &policy),
        Err(GatewayError::Token(TokenValidationError::TokenNotYetValid))
    );

    // 2) نافذة زمنية فارغة أو معكوسة (nbf >= exp) => InvalidTimeWindow
    let invalid_window_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_100,
        Some(2_100),
        Some(1_950),
        &pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&invalid_window_wire, &hybrid, &policy),
        Err(GatewayError::Token(TokenValidationError::InvalidTimeWindow))
    );

    // 3) وقت إصدار في المستقبل (iat > now_unix + leeway_secs) => InvalidIssuedAt
    let invalid_iat_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        2_600,
        Some(1_950),
        Some(2_031),
        &pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&invalid_iat_wire, &hybrid, &policy),
        Err(GatewayError::Token(TokenValidationError::InvalidIssuedAt))
    );

    // 4) عمر الرمز يتجاوز DEFAULT_MAX_TOKEN_AGE_SECS (exp - iat == 3_601 > 3_600) => TokenLifetimeExceeded
    let lifetime_exceeded_wire = build_valid_packet(
        0x01,
        "HS256",
        "gw-key-2026.v1",
        "https://idp.internal",
        "pqc-gateway",
        1_950 + DEFAULT_MAX_TOKEN_AGE_SECS + 1,
        Some(1_950),
        Some(1_950),
        &pkce,
        b"transfer",
        &hybrid,
    );
    assert_eq!(
        verify_gateway_packet(&lifetime_exceeded_wire, &hybrid, &policy),
        Err(GatewayError::Token(
            TokenValidationError::TokenLifetimeExceeded
        ))
    );
}

#[test]
fn milestone_rejects_unknown_tlv_tag() {
    let classical = SecretBuf::new([0x11u8; 32]);
    let pqc = SecretBuf::new([0x22u8; 32]);
    let ct = b"mlkem768-ct-sample";
    let key = SecretBuf::new([0x7Au8; 32]);
    let pkce = [0x42u8; 32];

    let hybrid = fixture_context(&classical, &pqc, ct, &key);
    let policy = fixture_policy(&pkce);
    let unknown_tag: u8 = 0x7F;

    let build_payload_with_unknown = |mac: &[u8; 32]| {
        let mut p = Vec::new();
        encode_tlv(&mut p, TAG_MAC, mac);
        encode_tlv(&mut p, TAG_JWT_ALG, b"HS256");
        encode_tlv(&mut p, TAG_JWT_KID, b"gw-key-2026.v1");
        encode_tlv(&mut p, TAG_JWT_ISS, b"https://idp.internal");
        encode_tlv(&mut p, TAG_JWT_AUD, b"pqc-gateway");
        encode_tlv(&mut p, TAG_JWT_EXP, &2_600u64.to_be_bytes());
        encode_tlv(&mut p, TAG_JWT_NBF, &1_950u64.to_be_bytes());
        encode_tlv(&mut p, TAG_JWT_IAT, &1_950u64.to_be_bytes());
        encode_tlv(&mut p, TAG_PKCE_DIGEST, &pkce);
        encode_tlv(&mut p, TAG_COMMAND, b"transfer");
        encode_tlv(&mut p, unknown_tag, b"smuggled-extension");
        p
    };

    let placeholder = build_payload_with_unknown(&[0u8; 32]);
    let len_be = (placeholder.len() as u16).to_be_bytes();
    let header_wire = [PROTOCOL_VERSION, 0x01, len_be[0], len_be[1]];

    let mut hybrid_transcript = Vec::new();
    hybrid_transcript.extend_from_slice(&(hybrid.suite_label().len() as u16).to_be_bytes());
    hybrid_transcript.extend_from_slice(hybrid.suite_label());
    hybrid_transcript.extend_from_slice(hybrid.classical_ss().as_bytes());
    hybrid_transcript.extend_from_slice(hybrid.pqc_ss().as_bytes());
    hybrid_transcript.extend_from_slice(&(hybrid.pqc_ciphertext().len() as u32).to_be_bytes());
    hybrid_transcript.extend_from_slice(hybrid.pqc_ciphertext());

    let exp_be = 2_600u64.to_be_bytes();
    let nbf_be = 1_950u64.to_be_bytes();
    let iat_be = 1_950u64.to_be_bytes();
    let pieces: [&[u8]; 11] = [
        &hybrid_transcript,
        &header_wire,
        b"HS256",
        b"gw-key-2026.v1",
        b"https://idp.internal",
        b"pqc-gateway",
        &exp_be,
        &nbf_be,
        &iat_be,
        &pkce,
        b"transfer",
    ];
    let mut auth_transcript = Vec::new();
    auth_transcript.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        auth_transcript.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        auth_transcript.extend_from_slice(piece);
    }

    let mac = compute_educational_gateway_tag(hybrid.session_key(), &auth_transcript);
    let payload = build_payload_with_unknown(&mac);
    let wire = encode_frame(PROTOCOL_VERSION, 0x01, &payload);

    assert_eq!(
        verify_gateway_packet(&wire, &hybrid, &policy),
        Err(GatewayError::UnknownTag(unknown_tag))
    );
}
