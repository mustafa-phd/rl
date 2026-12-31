use ex_09_constant_time::{
    DpopProofView, JwtAccessHeaderView, MAX_PASETO_V4_FOOTER_BYTES, PasetoFrameError,
    PasetoV4Frame, PasetoV4Purpose, TokenValidationError, parse_paseto_v4_frame,
    validate_dpop_binding, validate_eddsa_access_header,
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

    let unpinned = JwtAccessHeaderView {
        alg: "EdDSA",
        typ: Some("at+jwt"),
        kid: "other-key",
    };
    assert_eq!(
        validate_eddsa_access_header(&unpinned, "ed25519-key-01"),
        Err(TokenValidationError::UnpinnedKeyId)
    );

    let overlong_kid = "k".repeat(129);
    for unsafe_kid in [
        "",
        ".",
        "..",
        "../key",
        "key/1",
        "key\\1",
        "key with space",
        "key@1",
        overlong_kid.as_str(),
    ] {
        let hdr = JwtAccessHeaderView {
            alg: "EdDSA",
            typ: Some("at+jwt"),
            kid: unsafe_kid,
        };
        assert_eq!(
            validate_eddsa_access_header(&hdr, unsafe_kid),
            Err(TokenValidationError::UnsafeKid),
            "expected validate_eddsa_access_header to reject unsafe kid {unsafe_kid:?}"
        );
    }
}

#[test]
fn parse_paseto_v4_frame_validates_prefix_segments_base64url_and_footer() {
    // التحقق من حارس البناء المباشر PasetoV4Frame::try_new
    let built = PasetoV4Frame::try_new(PasetoV4Purpose::Local, "abcDEF012_-", None)
        .expect("valid PasetoV4Frame::try_new");
    assert_eq!(built.purpose(), PasetoV4Purpose::Local);
    assert_eq!(built.payload(), "abcDEF012_-");
    assert_eq!(built.footer(), None);
    assert_eq!(
        PasetoV4Frame::try_new(PasetoV4Purpose::Local, "", None),
        Err(PasetoFrameError::MissingPayload)
    );
    assert_eq!(
        PasetoV4Frame::try_new(PasetoV4Purpose::Local, "bad=payload", None),
        Err(PasetoFrameError::InvalidBase64Url)
    );
    assert_eq!(
        PasetoV4Frame::try_new(PasetoV4Purpose::Public, "ok", Some("")),
        Err(PasetoFrameError::InvalidFooter)
    );
    assert_eq!(
        PasetoV4Frame::try_new(PasetoV4Purpose::Public, "ok", Some("bad=footer")),
        Err(PasetoFrameError::InvalidBase64Url)
    );
    let max_footer = "f".repeat(MAX_PASETO_V4_FOOTER_BYTES);
    assert!(PasetoV4Frame::try_new(PasetoV4Purpose::Public, "ok", Some(&max_footer)).is_ok());
    let over_footer = "f".repeat(MAX_PASETO_V4_FOOTER_BYTES + 1);
    assert_eq!(
        PasetoV4Frame::try_new(PasetoV4Purpose::Public, "ok", Some(&over_footer)),
        Err(PasetoFrameError::InvalidFooter)
    );

    let local = parse_paseto_v4_frame("v4.local.abcDEF012_-").expect("valid v4.local");
    assert_eq!(local.purpose(), PasetoV4Purpose::Local);
    assert_eq!(local.payload(), "abcDEF012_-");
    assert_eq!(local.footer(), None);

    let public_with_footer =
        parse_paseto_v4_frame("v4.public.payload_123.footer-456").expect("valid v4.public");
    assert_eq!(public_with_footer.purpose(), PasetoV4Purpose::Public);
    assert_eq!(public_with_footer.payload(), "payload_123");
    assert_eq!(public_with_footer.footer(), Some("footer-456"));

    // الحد الدقيق 4096 بايت للتذييل يجب أن يُقبَل، بينما 4097 بايت يُرفض
    let exact_max_footer_token = format!("v4.public.abc.{max_footer}");
    let exact_frame =
        parse_paseto_v4_frame(&exact_max_footer_token).expect("exact 4096-byte footer must pass");
    assert_eq!(exact_frame.footer(), Some(max_footer.as_str()));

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
        parse_paseto_v4_frame("v4.local.abc.bad=footer"),
        Err(PasetoFrameError::InvalidBase64Url)
    );
    assert_eq!(
        parse_paseto_v4_frame("v4.public.abc.bad+footer"),
        Err(PasetoFrameError::InvalidBase64Url)
    );
    assert_eq!(
        parse_paseto_v4_frame("v4.local.abc."),
        Err(PasetoFrameError::InvalidFooter)
    );
    let huge_footer = format!("v4.public.abc.{over_footer}");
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
    // مطابقة `typ` بلا حساسية لحالة أحرف ASCII
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView {
                typ: "DPoP+JWT",
                ..proof
            },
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
    // عدم تطابق `htu`
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView {
                htu: "https://api.example/admin",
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
    // `iat` قديم جدًا (خارج نافذة الانحراف في الماضي)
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
    // `iat` مستقبلي يتجاوز `now_unix + max_skew_secs`
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView {
                iat: 2_041,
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
    // تشبّع حدود `u64` دون فيضان عند `0` و`u64::MAX`
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView { iat: 0, ..proof },
            "POST",
            "https://api.example/orders",
            &jkt,
            5,
            30
        ),
        Ok(())
    );
    assert_eq!(
        validate_dpop_binding(
            &DpopProofView {
                iat: u64::MAX,
                ..proof
            },
            "POST",
            "https://api.example/orders",
            &jkt,
            u64::MAX - 5,
            30
        ),
        Ok(())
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
