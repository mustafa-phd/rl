use super::*;

#[test]
fn validate_jwt_header_rejects_trimmed_none_empty_whitespace_and_control_alg() {
    let empty_allowlist = JwtHeaderPolicy::with_allowlist(&[], Some("JWT"));
    let allowlist = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("JWT"));

    for none_variant in ["none", "None", " none ", "\tnone\n", " NONE\r"] {
        let hdr = JwtHeader {
            alg: none_variant.to_string(),
            typ: Some("JWT".to_string()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&hdr, &empty_allowlist),
            Err(JwtError::AlgNoneForbidden(none_variant.into())),
            "expected empty AllowList to reject '{none_variant:?}' as AlgNoneForbidden"
        );
        assert_eq!(
            validate_jwt_header(&hdr, &allowlist),
            Err(JwtError::AlgNoneForbidden(none_variant.into())),
            "expected AllowList to reject '{none_variant:?}' as AlgNoneForbidden"
        );
    }

    for bad_alg in [
        "",
        " ",
        "\t\n",
        " HS256",
        "HS256 ",
        "HS 256",
        "HS256\n",
        "HS256\0",
        "\x1bEdDSA",
        "\0none",
    ] {
        let hdr = JwtHeader {
            alg: bad_alg.to_string(),
            typ: Some("JWT".to_string()),
            kid: None,
            jku: None,
            x5u: None,
            crit: None,
        };
        assert_eq!(
            validate_jwt_header(&hdr, &empty_allowlist),
            Err(JwtError::DisallowedAlgorithm(bad_alg.into())),
            "expected empty AllowList to reject malformed alg '{bad_alg:?}'"
        );
        assert_eq!(
            validate_jwt_header(&hdr, &allowlist),
            Err(JwtError::DisallowedAlgorithm(bad_alg.into())),
            "expected AllowList to reject malformed alg '{bad_alg:?}'"
        );
    }
}

#[test]
fn safe_jwt_header_pins_hs256_and_rejects_unsafe_fields() {
    let safe = SafeJwtHeader::hs256()
        .with_typ("JWT")
        .unwrap()
        .with_kid("k-2026-01")
        .unwrap();
    assert_eq!(safe.alg(), "HS256");
    assert_eq!(safe.typ(), Some("JWT"));
    assert_eq!(safe.kid(), Some("k-2026-01"));

    let key = Hs256Key::new([0x5Au8; 32]);
    let claims = sample_hs256_claims();
    let policy = JwtValidationPolicy::try_strict(
        "https://auth.example.test",
        "api.example.test",
        Some("JWT"),
        1_700_000_100,
        0,
        DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
    )
    .unwrap()
    .try_with_pinned_kid("k-2026-01")
    .unwrap();
    let signed = sign_jwt_hs256_with_header(&key, &safe, &claims).unwrap();
    assert_eq!(format!("{signed:?}"), "SecretString([REDACTED])");
    assert_eq!(
        verify_jwt_hs256(signed.as_str(), &key, &policy),
        Ok(claims.clone())
    );

    // Malformed typ rejected by both SafeJwtHeader::with_typ and sign_jwt_hs256
    for bad_typ in ["", "text/plain", "application/", "application/a/b", "/jwt"] {
        assert!(
            matches!(
                SafeJwtHeader::hs256().with_typ(bad_typ),
                Err(JwtError::InvalidTokenType { .. })
            ),
            "expected SafeJwtHeader::with_typ to reject {bad_typ:?}"
        );
        assert!(
            matches!(
                sign_jwt_hs256(&key, Some("k-2026-01"), Some(bad_typ), &claims),
                Err(JwtError::InvalidTokenType { .. })
            ),
            "expected sign_jwt_hs256 to reject {bad_typ:?}"
        );
    }

    // Unsafe kid via builder
    assert_eq!(
        SafeJwtHeader::hs256().with_kid("../etc/passwd"),
        Err(JwtError::UnsafeKid)
    );

    // Owned TryFrom<JwtHeader> succeeds without cloning and matches try_from_header
    let owned_valid = JwtHeader {
        alg: "HS256".to_string(),
        typ: Some("JWT".to_string()),
        kid: Some("k-2026-01".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    assert_eq!(SafeJwtHeader::try_from(owned_valid), Ok(safe));

    // Non-HS256 algorithm via try_from_header
    let alg_none = JwtHeader {
        alg: "none".to_string(),
        typ: Some("JWT".to_string()),
        kid: None,
        jku: None,
        x5u: None,
        crit: None,
    };
    assert_eq!(
        SafeJwtHeader::try_from_header(alg_none),
        Err(JwtError::AlgNoneForbidden("none".into()))
    );

    let rs256 = JwtHeader {
        alg: "RS256".to_string(),
        typ: Some("JWT".to_string()),
        kid: None,
        jku: None,
        x5u: None,
        crit: None,
    };
    assert_eq!(
        SafeJwtHeader::try_from_header(rs256),
        Err(JwtError::DisallowedAlgorithm("RS256".into()))
    );

    // jku / x5u / crit rejected
    let with_jku = JwtHeader {
        alg: "HS256".to_string(),
        typ: None,
        kid: None,
        jku: Some("https://auth.example.test/jwks.json".to_string()),
        x5u: None,
        crit: None,
    };
    assert_eq!(
        SafeJwtHeader::try_from_header(with_jku),
        Err(JwtError::UntrustedKeyUrl)
    );

    let with_x5u = JwtHeader {
        alg: "HS256".to_string(),
        typ: None,
        kid: None,
        jku: None,
        x5u: Some("https://auth.example.test/cert.pem".to_string()),
        crit: None,
    };
    assert_eq!(
        SafeJwtHeader::try_from_header(with_x5u),
        Err(JwtError::UntrustedKeyUrl)
    );

    let with_crit = JwtHeader {
        alg: "HS256".to_string(),
        typ: None,
        kid: None,
        jku: None,
        x5u: None,
        crit: Some(vec!["b64".to_string()]),
    };
    assert_eq!(
        SafeJwtHeader::try_from_header(with_crit),
        Err(JwtError::UnsupportedCriticalHeader("b64".into()))
    );

    let with_bad_kid = JwtHeader {
        alg: "HS256".to_string(),
        typ: None,
        kid: Some("a/b".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    assert_eq!(
        SafeJwtHeader::try_from_header(with_bad_kid),
        Err(JwtError::UnsafeKid)
    );
}

#[test]
fn safe_jwt_header_validate_ref_and_fields_match_owned() {
    let borrowed_valid = token_primitives::JwtHeaderRef::try_new(
        Cow::Borrowed("EdDSA"),
        Some(Cow::Borrowed("application/at+jwt")),
        Some(Cow::Borrowed("k-2026-01")),
        None,
        None,
        None,
    )
    .expect("valid borrowed header");
    assert_eq!(borrowed_valid.crit(), None);
    assert_eq!(SafeJwtHeader::validate_ref(&borrowed_valid), Ok("EdDSA"));
    assert_eq!(
        SafeJwtHeader::validate_fields(
            "HS256",
            Some("JWT"),
            Some("k-2026-01"),
            None,
            None,
            Some(&["b64"]),
        ),
        Err(JwtError::UnsupportedCriticalHeader("b64".into()))
    );
    assert_eq!(
        SafeJwtHeader::validate_fields("none", Some("JWT"), None, None, None, None),
        Err(JwtError::AlgNoneForbidden("none".into()))
    );
    assert!(matches!(
        SafeJwtHeader::validate_fields("HS256", Some("bad/typ/extra"), None, None, None, None),
        Err(JwtError::InvalidTokenType { .. })
    ));
}

#[test]
fn decode_jwt_header_into_borrows_unescaped_handles_escapes_and_rejects_nulls() {
    let mut buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];

    // Unescaped JSON borrows directly from the stack buffer
    let plain_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
    let buf_range = buf.as_ptr_range();
    let plain = decode_jwt_header_into(&plain_b64, &mut buf).unwrap();
    assert_eq!(plain.alg(), "HS256");
    assert_eq!(plain.typ(), Some("JWT"));
    assert_eq!(plain.kid(), Some("k1"));
    assert_eq!(plain.crit(), None);
    assert!(buf_range.contains(&plain.alg().as_ptr()));
    assert!(buf_range.contains(&plain.typ().unwrap().as_ptr()));
    assert!(buf_range.contains(&plain.kid().unwrap().as_ptr()));

    // Escaped JSON strings still deserialize cleanly
    let escaped_b64 = base64url_encode(br#"{"alg":"HS256","typ":"\u004aWT"}"#);
    let escaped = decode_jwt_header_into(&escaped_b64, &mut buf).unwrap();
    assert_eq!(escaped.alg(), "HS256");
    assert_eq!(escaped.typ(), Some("JWT"));

    // Explicit nulls and unknown fields fail closed
    for bad in [
        br#"{"alg":"HS256","crit":null}"#.as_slice(),
        br#"{"alg":"HS256","typ":null}"#.as_slice(),
        br#"{"alg":"HS256","unknown":"x"}"#.as_slice(),
    ] {
        let b64 = base64url_encode(bad);
        assert_eq!(
            decode_jwt_header_into(&b64, &mut buf),
            Err(JwtError::InvalidJson)
        );
    }
}

#[test]
fn is_allowed_https_url_with_ports_matches_bare_hosts_and_rejects_invalid_entries() {
    assert!(is_allowed_https_url_with_ports(
        "https://auth.example.com:8443/jwks.json",
        &["auth.example.com"],
        &[443, 8443]
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://auth.example.com/jwks.json",
        &["auth.example.com"],
        &[443]
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:db8::1]:8443/jwks.json",
        &["[2001:0db8::1]"],
        &[8443]
    ));
    // Port 0 in allowlist must be ignored
    assert!(!is_allowed_https_url_with_ports(
        "https://auth.example.com:0/jwks.json",
        &["auth.example.com"],
        &[0, 443]
    ));
    // Host entry with embedded port is rejected as non-bare
    assert!(!is_allowed_https_url_with_ports(
        "https://auth.example.com:8443/jwks.json",
        &["auth.example.com:8443"],
        &[8443]
    ));

    // Canonical IPv6 matching ([2001:db8::01] == [2001:db8::1])
    let ipv6_allow = [ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]").unwrap()];
    assert!(is_allowed_https_url(
        "https://[2001:db8::01]/jwks.json",
        &ipv6_allow
    ));
    assert!(is_allowed_https_url_with_ports(
        "https://[2001:db8::01]:8443/jwks.json",
        &["[2001:db8::1]"],
        &[8443]
    ));

    // RFC 1035 DNS label and stray bracket rejection
    let overlong_label = "a".repeat(64);
    let bad_dns_hosts = [
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        ".example.com",
        "example.com.",
        "bad_label.example.com",
        "auth[1].example.com",
        "auth.example.com]",
        &overlong_label,
    ];
    for bad_host in bad_dns_hosts {
        let url = format!("https://{bad_host}/jwks.json");
        assert!(
            ValidatedAuthority::<HttpsUrl>::parse_authority(bad_host).is_err(),
            "expected invalid DNS/bracket host to be rejected at parse time: {bad_host}"
        );
        assert!(
            !is_allowed_https_url(&url, &ipv6_allow),
            "expected invalid DNS/bracket URL to be rejected: {bad_host}"
        );
        assert!(
            !is_allowed_https_url_with_ports(&url, &[bad_host], &[443]),
            "expected invalid DNS/bracket host to be rejected with ports: {bad_host}"
        );
    }
}
