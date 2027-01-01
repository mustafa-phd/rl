use super::*;

#[test]
fn l92b_extracted_verify_pinned_alg_rejects_none_and_mismatches() {
    l92b_verify_pinned_alg::run();
    assert!(l92b_verify_pinned_alg::verify_pinned_alg("HS256", "HS256"));
    assert!(!l92b_verify_pinned_alg::verify_pinned_alg("none", "none"));
    assert!(!l92b_verify_pinned_alg::verify_pinned_alg("RS256", "HS256"));
    assert!(!l92b_verify_pinned_alg::verify_pinned_alg("", "EdDSA"));
}

#[test]
fn l92b_extracted_is_safe_kid_enforces_length_and_allowlist() {
    l92b_is_safe_kid::run();
    let max_len_kid = "a".repeat(128);
    let too_long_kid = "a".repeat(129);
    assert!(l92b_is_safe_kid::is_safe_kid(&max_len_kid));
    assert!(!l92b_is_safe_kid::is_safe_kid(&too_long_kid));
    assert!(!l92b_is_safe_kid::is_safe_kid("kid..next"));
    assert!(!l92b_is_safe_kid::is_safe_kid("kid\n"));
}

#[test]
fn l92b_extracted_encode_pae_matches_le64_wire_format_and_is_injective() {
    l92b_encode_pae::run();
    let empty = l92b_encode_pae::encode_pae(&[]).expect("empty PAE");
    assert_eq!(empty, 0u64.to_le_bytes());
    let one = l92b_encode_pae::encode_pae(&[b"hi"]).expect("single piece PAE");
    let mut expected = Vec::new();
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(b"hi");
    assert_eq!(one, expected);
    assert_ne!(
        l92b_encode_pae::encode_pae(&[b"", b"x"]),
        l92b_encode_pae::encode_pae(&[b"x", b""])
    );
}

#[test]
fn l92b_extracted_split_paseto_v4_public_enforces_header_and_signature_len() {
    l92b_split_paseto_v4_public::run();
    let empty_msg = [0x11u8; 64];
    let (msg, sig) = l92b_split_paseto_v4_public::split_paseto_v4_public("v4.public.", &empty_msg)
        .expect("64-byte body with empty message is valid");
    assert!(msg.is_empty());
    assert_eq!(sig, &[0x11u8; 64]);
    assert!(
        l92b_split_paseto_v4_public::split_paseto_v4_public("v4.public.", &[0x11u8; 63]).is_none()
    );
    assert!(l92b_split_paseto_v4_public::split_paseto_v4_public("v4.local.", &empty_msg).is_none());
}

#[test]
fn l92b_extracted_is_expired_saturates_and_rejects_exact_boundary() {
    l92b_is_expired::run();
    assert!(!l92b_is_expired::is_expired(1_029, 1_000, 30));
    assert!(l92b_is_expired::is_expired(1_030, 1_000, 30));
    assert!(l92b_is_expired::is_expired(u64::MAX, u64::MAX, 30));
}

#[test]
fn l92b_extracted_normalize_typ_and_verify_sender_bound_enforce_rfc9068() {
    l92b_normalize_typ::run();
    assert_eq!(
        l92b_normalize_typ::normalize_typ("application/at+jwt"),
        "at+jwt"
    );
    assert_eq!(l92b_normalize_typ::normalize_typ("APPLICATION/JWT"), "JWT");
    assert_eq!(
        l92b_normalize_typ::normalize_typ("text/at+jwt"),
        "text/at+jwt"
    );
    assert!(!l92b_normalize_typ::verify_sender_bound("at+jwt", b"", b""));
    assert!(!l92b_normalize_typ::verify_sender_bound(
        "at+jwt", b"ab", b"abc"
    ));
    assert!(l92b_normalize_typ::verify_sender_bound(
        "at+jwt", b"fp-1", b"fp-1"
    ));
}

#[test]
fn l92b_extracted_frame_aad_envelope_prevents_concatenation_ambiguity() {
    l92b_frame_aad_envelope::run();
    let a = l92b_frame_aad_envelope::frame_aad_envelope(1, b"", b"x").expect("valid envelope");
    let b = l92b_frame_aad_envelope::frame_aad_envelope(1, b"x", b"").expect("valid envelope");
    assert_ne!(a, b);
    assert_eq!(a.len(), 2 + 4 + 4 + 1);
}

#[test]
fn l92b_extracted_validated_jwt_header_enforces_kid_and_header_b64() {
    use l92b_validated_jwt_header::{HeaderPolicy, SafeJwtHeader, ValidatedJwtHeader};

    l92b_validated_jwt_header::run();
    assert!(SafeJwtHeader::eddsa().with_kid("").is_none());
    assert!(SafeJwtHeader::eddsa().with_kid(".").is_none());
    assert!(SafeJwtHeader::eddsa().with_kid("a..b").is_none());
    assert!(SafeJwtHeader::eddsa().with_kid("a/b").is_none());
    assert!(SafeJwtHeader::eddsa().with_kid("a b").is_none());
    assert!(SafeJwtHeader::eddsa().with_kid("a\0b").is_none());
    let hdr = SafeJwtHeader::eddsa()
        .with_kid("ed-2026-v2")
        .expect("safe kid accepted");
    assert_eq!(hdr.alg, "EdDSA");
    assert_eq!(hdr.kid, Some("ed-2026-v2"));

    let policy = HeaderPolicy {
        expected_b64: "eyJhbGciOiJFZERTQSJ9",
        pinned_kid: hdr.kid,
    };
    assert!(ValidatedJwtHeader::validate_eddsa("eyJhbGciOiJIUzI1NiJ9", &policy).is_none());
    let proof = ValidatedJwtHeader::validate_eddsa("eyJhbGciOiJFZERTQSJ9", &policy)
        .expect("matching header_b64 accepted");
    assert_eq!(proof.header_b64, "eyJhbGciOiJFZERTQSJ9");
    assert_eq!(proof.kid, Some("ed-2026-v2"));
}

#[test]
fn l92b_extracted_lease_window_enforces_all_five_temporal_gates() {
    use l92b_lease_window::{LeaseErr, LeaseWindow, validate_lease};

    let valid = LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: Some(1_000),
        exp: 1_600,
    };
    assert_eq!(validate_lease(&valid, 1_100), Ok(()));

    let inverted = LeaseWindow {
        principal: "svc-a",
        iat: 1_600,
        nbf: None,
        exp: 1_600,
    };
    assert_eq!(validate_lease(&inverted, 1_500), Err(LeaseErr::Inverted));

    let future = LeaseWindow {
        principal: "svc-a",
        iat: 1_050,
        nbf: None,
        exp: 1_600,
    };
    assert_eq!(validate_lease(&future, 1_000), Err(LeaseErr::Future));

    assert_eq!(validate_lease(&valid, 1_615), Err(LeaseErr::Expired));

    let inactive = LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: Some(1_200),
        exp: 1_600,
    };
    assert_eq!(validate_lease(&inactive, 1_100), Err(LeaseErr::Inactive));

    let too_long = LeaseWindow {
        principal: "svc-a",
        iat: 1_000,
        nbf: None,
        exp: 2_500,
    };
    assert_eq!(validate_lease(&too_long, 1_100), Err(LeaseErr::TtlCap));
}
