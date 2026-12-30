use ex_09_constant_time::{
    DpopProofView, JwtAccessHeaderView, MAX_PASETO_V4_FOOTER_BYTES, PasetoFrameError,
    PasetoV4Purpose, TokenValidationError, parse_paseto_v4_frame, validate_dpop_binding,
    validate_eddsa_access_header,
};

#[test]
fn validate_eddsa_access_header_enforces_eddsa_and_rfc9068_typ() {
    let valid = JwtAccessHeaderView {
        alg: "EdDSA",
        typ: Some("at+jwt"),
        kid: "ed25519-key-01",
    };
    assert_eq!(
        validate_eddsa_access_header(&valid, "ed25519-key-01"),
        Ok(())
    );

    let with_media_prefix = JwtAccessHeaderView {
        alg: "EdDSA",
        typ: Some("APPLICATION/AT+JWT"),
        kid: "ed25519-key-01",
    };
    assert_eq!(
        validate_eddsa_access_header(&with_media_prefix, "ed25519-key-01"),
        Ok(())
    );

    for bad_alg in ["HS256", "RS256", "none", "eddsa", ""] {
        let hdr = JwtAccessHeaderView {
            alg: bad_alg,
            typ: Some("at+jwt"),
            kid: "ed25519-key-01",
        };
        assert_eq!(
            validate_eddsa_access_header(&hdr, "ed25519-key-01"),
            Err(TokenValidationError::UnsupportedAlgorithm)
        );
    }

    for bad_typ in [
        None,
        Some("JWT"),
        Some("application/jwt"),
        Some("dpop+jwt"),
        Some(""),
    ] {
        let hdr = JwtAccessHeaderView {
            alg: "EdDSA",
            typ: bad_typ,
            kid: "ed25519-key-01",
        };
        assert_eq!(
            validate_eddsa_access_header(&hdr, "ed25519-key-01"),
            Err(TokenValidationError::InvalidTokenType)
        );
    }
}

#[test]
fn parse_paseto_v4_frame_validates_prefix_segments_base64url_and_footer() {
    let local = parse_paseto_v4_frame("v4.local.abcDEF012_-").expect("valid v4.local");
    assert_eq!(local.purpose(), PasetoV4Purpose::Local);
    assert_eq!(local.payload(), "abcDEF012_-");
    assert_eq!(local.footer(), None);

    let public_with_footer =
        parse_paseto_v4_frame("v4.public.payload_123.footer-456").expect("valid v4.public");
    assert_eq!(public_with_footer.purpose(), PasetoV4Purpose::Public);
    assert_eq!(public_with_footer.payload(), "payload_123");
    assert_eq!(public_with_footer.footer(), Some("footer-456"));

    assert_eq!(
        parse_paseto_v4_frame("v2.local.abc"),
        Err(PasetoFrameError::InvalidPrefix)
    );
    assert_eq!(
        parse_paseto_v4_frame("v4.local."),
        Err(PasetoFrameError::MissingPayload)
    );
    assert_eq!(
        parse_paseto_v4_frame("v4.local.abc.def.ghi"),
        Err(PasetoFrameError::TooManySegments)
    );
    assert_eq!(
        parse_paseto_v4_frame("v4.local.abc=def"),
        Err(PasetoFrameError::InvalidBase64Url)
    );
    assert_eq!(
        parse_paseto_v4_frame("v4.local.abc."),
        Err(PasetoFrameError::InvalidFooter)
    );
    let huge_footer = format!(
        "v4.public.abc.{}",
        "a".repeat(MAX_PASETO_V4_FOOTER_BYTES + 1)
    );
    assert_eq!(
        parse_paseto_v4_frame(&huge_footer),
        Err(PasetoFrameError::InvalidFooter)
    );
}

#[test]
fn validate_dpop_binding_checks_typ_htm_htu_iat_and_ct_jkt() {
    let jkt = [0x5Au8; 32];
    let proof = DpopProofView {
        typ: "dpop+jwt",
        htm: "POST",
        htu: "https://api.example/orders",
        jkt: &jkt,
        iat: 2_000,
    };
    assert_eq!(
        validate_dpop_binding(
            &proof,
            "POST",
            "https://api.example/orders",
            &jkt,
            2_010,
            30
        ),
        Ok(())
    );
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView {
                typ: "at+jwt",
                ..proof
            },
            "POST",
            "https://api.example/orders",
            &jkt,
            2_010,
            30
        ),
        Err(TokenValidationError::InvalidTokenType)
    );
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView {
                htm: "GET",
                ..proof
            },
            "POST",
            "https://api.example/orders",
            &jkt,
            2_010,
            30
        ),
        Err(TokenValidationError::InvalidDpopProof)
    );
    assert_eq!(
        validate_dpop_binding(
            &proof,
            "POST",
            "https://api.example/orders",
            &jkt,
            2_100,
            30
        ),
        Err(TokenValidationError::InvalidDpopProof)
    );
    let wrong_jkt = [0xA5u8; 32];
    assert_eq!(
        validate_dpop_binding(
            &proof,
            "POST",
            "https://api.example/orders",
            &wrong_jkt,
            2_010,
            30
        ),
        Err(TokenValidationError::DpopBindingMismatch)
    );
}
