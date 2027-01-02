#![cfg(test)]
#![forbid(unsafe_code)]

use std::borrow::Cow;
use token_primitives::jwt::normalize_jwt_typ;
use token_primitives::{
    DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_TOKEN_AGE_SECS, Hs256Key, HttpsUrl, JwtAudience,
    JwtClaims, JwtError, JwtHeader, JwtHeaderPolicy, JwtValidationPolicy,
    MAX_DECODED_JWT_HEADER_BYTES, MIN_OAUTH_STATE_ENTROPY_BITS, SafeJwtHeader, ValidatedAuthority,
    base64url_encode, decode_jwt_header, decode_jwt_header_into, is_allowed_https_url,
    is_allowed_https_url_with_ports, parse_strict_port, sign_jwt_hs256, sign_jwt_hs256_with_header,
    validate_jwt_header, validate_safe_kid, verify_jwt_hs256,
};

fn sample_hs256_claims() -> JwtClaims {
    JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.test".to_string(),
        aud: JwtAudience::from("api.example.test"),
        jti: Some("jti-001".to_string()),
        iat: Some(1_700_000_000),
        exp: 1_700_000_900,
        nbf: Some(1_700_000_000),
    }
}

#[test]
fn constants_match_canonical_security_baseline() {
    assert_eq!(DEFAULT_JWT_MAX_LEEWAY_SECS, 30);
    assert_eq!(DEFAULT_JWT_MAX_TOKEN_AGE_SECS, 3_600);
    assert_eq!(MIN_OAUTH_STATE_ENTROPY_BITS, 256);
}

#[test]
fn decode_and_validate_rejects_crit_null_and_empty_crit() {
    // Explicit `crit: null` must fail closed at JSON deserialization (RFC 7515 §4.1.11)
    let null_crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":null}"#);
    assert_eq!(
        decode_jwt_header(&null_crit_b64),
        Err(JwtError::InvalidJson)
    );

    // Explicit `crit: []` must fail closed during header validation
    let empty_crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":[]}"#);
    let empty_hdr = decode_jwt_header(&empty_crit_b64).unwrap();
    let policy = JwtHeaderPolicy::strict_single_alg(&["HS256"], Some("JWT"));
    assert_eq!(
        validate_jwt_header(&empty_hdr, &policy),
        Err(JwtError::UnsupportedCriticalHeader("".into()))
    );

    // Unsupported `crit` extension must fail closed
    let b64_crit_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","crit":["b64"]}"#);
    let b64_hdr = decode_jwt_header(&b64_crit_b64).unwrap();
    assert_eq!(
        validate_jwt_header(&b64_hdr, &policy),
        Err(JwtError::UnsupportedCriticalHeader("b64".into()))
    );

    // Absent `crit` deserializes to None and passes
    let ok_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let ok_hdr = decode_jwt_header(&ok_b64).unwrap();
    assert_eq!(ok_hdr.crit, None);
    assert_eq!(validate_jwt_header(&ok_hdr, &policy), Ok(()));
}

#[test]
fn validate_typ_is_case_insensitive_at_jwt() {
    let policy = JwtHeaderPolicy::strict_single_alg(&["HS256"], Some("at+jwt"));
    for typ in ["at+jwt", "AT+JWT", "At+Jwt"] {
        let hdr_json = format!(r#"{{"alg":"HS256","typ":"{typ}"}}"#);
        let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
        assert_eq!(validate_jwt_header(&hdr, &policy), Ok(()));
    }

    let wrong_hdr =
        decode_jwt_header(&base64url_encode(br#"{"alg":"HS256","typ":"id_token"}"#)).unwrap();
    assert_eq!(
        validate_jwt_header(&wrong_hdr, &policy),
        Err(JwtError::InvalidTokenType {
            expected: "at+jwt".into(),
            actual: Some("id_token".into()),
        })
    );
}

#[test]
fn validate_rejects_jku_x5u_unknown_fields_and_unsafe_kid() {
    let policy = JwtHeaderPolicy::strict_single_alg(&["HS256"], Some("JWT"));

    // jku rejected by default
    let jku_hdr = decode_jwt_header(&base64url_encode(
        br#"{"alg":"HS256","typ":"JWT","jku":"https://evil.example/jwks.json"}"#,
    ))
    .unwrap();
    assert_eq!(
        validate_jwt_header(&jku_hdr, &policy),
        Err(JwtError::UntrustedKeyUrl)
    );

    // x5u rejected by default
    let x5u_hdr = decode_jwt_header(&base64url_encode(
        br#"{"alg":"HS256","typ":"JWT","x5u":"https://evil.example/cert.pem"}"#,
    ))
    .unwrap();
    assert_eq!(
        validate_jwt_header(&x5u_hdr, &policy),
        Err(JwtError::UntrustedKeyUrl)
    );

    // Unknown header fields (e.g. embedded `jwk`) rejected by deny_unknown_fields
    let jwk_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","jwk":{"kty":"oct"}}"#);
    assert_eq!(decode_jwt_header(&jwk_b64), Err(JwtError::InvalidJson));

    // Unsafe kid path traversal rejected
    let kid_hdr = decode_jwt_header(&base64url_encode(
        br#"{"alg":"HS256","typ":"JWT","kid":"../../etc/passwd"}"#,
    ))
    .unwrap();
    assert_eq!(
        validate_jwt_header(&kid_hdr, &policy),
        Err(JwtError::UnsafeKid)
    );
}

#[test]
fn algorithm_policy_empty_allowlist_fails_closed_and_blocks_none_first() {
    let empty_policy = JwtHeaderPolicy::with_allowlist(&[], Some("JWT"));

    // Empty allowlist must fail closed for all algorithms, with alg: none checked first
    for alg in ["HS256", "RS256", ""] {
        let hdr_json = format!(r#"{{"alg":"{alg}","typ":"JWT"}}"#);
        let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
        assert_eq!(
            validate_jwt_header(&hdr, &empty_policy),
            Err(JwtError::DisallowedAlgorithm(alg.into()))
        );
    }

    let none_hdr = decode_jwt_header(&base64url_encode(br#"{"alg":"none","typ":"JWT"}"#)).unwrap();
    assert_eq!(
        validate_jwt_header(&none_hdr, &empty_policy),
        Err(JwtError::AlgNoneForbidden("none".into()))
    );
}

#[test]
fn validate_typ_normalizes_application_media_type_prefix() {
    let policy = JwtHeaderPolicy::with_allowlist(&["HS256"], Some("at+jwt"));
    for typ in [
        "at+jwt",
        "AT+JWT",
        "application/at+jwt",
        "APPLICATION/AT+JWT",
        "Application/At+Jwt",
    ] {
        let hdr_json = format!(r#"{{"alg":"HS256","typ":"{typ}"}}"#);
        let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
        assert_eq!(
            validate_jwt_header(&hdr, &policy),
            Ok(()),
            "expected typ '{typ}' to be accepted"
        );
    }

    for bad_typ in [
        "text/at+jwt",
        "application/a/b",
        "application/",
        "id_token",
        "",
    ] {
        let hdr_json = format!(r#"{{"alg":"HS256","typ":"{bad_typ}"}}"#);
        let hdr = decode_jwt_header(&base64url_encode(hdr_json.as_bytes())).unwrap();
        assert_eq!(
            validate_jwt_header(&hdr, &policy),
            Err(JwtError::InvalidTokenType {
                expected: "at+jwt".into(),
                actual: Some(bad_typ.into()),
            }),
            "expected typ '{bad_typ}' to be rejected"
        );
    }
}

#[test]
fn is_allowed_https_url_pins_ports_and_rejects_leading_zeros() {
    let host_only = [ValidatedAuthority::<HttpsUrl>::parse_authority("auth.example.com").unwrap()];
    assert!(is_allowed_https_url(
        "https://auth.example.com/jwks.json",
        &host_only
    ));
    assert!(is_allowed_https_url(
        "https://auth.example.com:443/jwks.json",
        &host_only
    ));
    assert!(is_allowed_https_url(
        "https://AUTH.EXAMPLE.COM:443/jwks.json",
        &host_only
    ));

    for bad in [
        "https://auth.example.com:8443/jwks.json",
        "https://auth.example.com:6379/jwks.json",
        "https://auth.example.com:000443/jwks.json",
        "https://auth.example.com:0443/jwks.json",
        "https://auth.example.com:0/jwks.json",
        "https://auth.example.com:/jwks.json",
    ] {
        assert!(
            !is_allowed_https_url(bad, &host_only),
            "expected host-only allowlist to reject {bad}"
        );
    }

    let explicit_port =
        [ValidatedAuthority::<HttpsUrl>::parse_authority("auth.example.com:8443").unwrap()];
    assert!(is_allowed_https_url(
        "https://auth.example.com:8443/jwks.json",
        &explicit_port
    ));
    assert!(!is_allowed_https_url(
        "https://auth.example.com/jwks.json",
        &explicit_port
    ));
    assert!(!is_allowed_https_url(
        "https://auth.example.com:443/jwks.json",
        &explicit_port
    ));
    assert!(!is_allowed_https_url(
        "https://auth.example.com:08443/jwks.json",
        &explicit_port
    ));
}

#[test]
fn parse_strict_port_enforces_canonical_range_and_format() {
    assert_eq!(parse_strict_port("1"), Some(1));
    assert_eq!(parse_strict_port("80"), Some(80));
    assert_eq!(parse_strict_port("443"), Some(443));
    assert_eq!(parse_strict_port("65535"), Some(65535));

    for invalid in [
        "", "0", "00", "0443", "00080", "+443", "-443", "65536", "99999", "443a", " 443", "443 ",
        "٤٤٣",
    ] {
        assert_eq!(
            parse_strict_port(invalid),
            None,
            "expected invalid port '{invalid}' to return None"
        );
    }
}

#[test]
fn validate_safe_kid_rejects_single_dot() {
    assert_eq!(validate_safe_kid("."), Err(JwtError::UnsafeKid));
    assert_eq!(validate_safe_kid(".."), Err(JwtError::UnsafeKid));
    assert_eq!(validate_safe_kid("key-2026.01"), Ok(()));
}

#[test]
fn decode_jwt_header_rejects_explicit_null_string_fields() {
    for raw in [
        br#"{"alg":"HS256","typ":null}"#.as_slice(),
        br#"{"alg":"HS256","kid":null}"#.as_slice(),
        br#"{"alg":"HS256","jku":null}"#.as_slice(),
        br#"{"alg":"HS256","x5u":null}"#.as_slice(),
    ] {
        let b64 = base64url_encode(raw);
        assert_eq!(
            decode_jwt_header(&b64),
            Err(JwtError::InvalidJson),
            "expected explicit null header to fail: {}",
            String::from_utf8_lossy(raw)
        );
    }

    // Omitted optional string fields still deserialize to None
    let minimal = decode_jwt_header(&base64url_encode(br#"{"alg":"HS256"}"#)).unwrap();
    assert_eq!(minimal.typ, None);
    assert_eq!(minimal.kid, None);
    assert_eq!(minimal.jku, None);
    assert_eq!(minimal.x5u, None);
    assert_eq!(minimal.crit, None);
}

#[test]
fn normalize_jwt_typ_strips_application_prefix_and_rejects_malformed_values() {
    assert_eq!(normalize_jwt_typ("at+jwt"), Some("at+jwt"));
    assert_eq!(normalize_jwt_typ("AT+JWT"), Some("AT+JWT"));
    assert_eq!(normalize_jwt_typ("application/at+jwt"), Some("at+jwt"));
    assert_eq!(normalize_jwt_typ("APPLICATION/AT+JWT"), Some("AT+JWT"));
    assert_eq!(normalize_jwt_typ("Application/jwt"), Some("jwt"));

    for invalid in [
        "",
        "application/",
        "APPLICATION/",
        "application/a/b",
        "text/at+jwt",
        "/at+jwt",
        "/",
    ] {
        assert_eq!(
            normalize_jwt_typ(invalid),
            None,
            "expected malformed typ '{invalid}' to return None"
        );
    }
}

#[test]
fn is_allowed_https_url_supports_canonical_ipv6_literals_and_rejects_malformed_brackets() {
    let ipv6_default = [ValidatedAuthority::<HttpsUrl>::parse_authority(
        "[2001:0db8:0000:0000:0000:0000:0000:0001]",
    )
    .unwrap()];
    assert!(is_allowed_https_url(
        "https://[2001:db8::1]/jwks.json",
        &ipv6_default
    ));
    assert!(is_allowed_https_url(
        "https://[2001:DB8::1]:443/jwks.json",
        &ipv6_default
    ));
    assert!(!is_allowed_https_url(
        "https://[2001:db8::1]:8443/jwks.json",
        &ipv6_default
    ));

    let ipv6_explicit_port =
        [ValidatedAuthority::<HttpsUrl>::parse_authority("[2001:db8::1]:8443").unwrap()];
    assert!(is_allowed_https_url(
        "https://[2001:0db8::1]:8443/jwks.json",
        &ipv6_explicit_port
    ));
    assert!(!is_allowed_https_url(
        "https://[2001:db8::1]/jwks.json",
        &ipv6_explicit_port
    ));
    assert!(!is_allowed_https_url(
        "https://[2001:db8::1]:443/jwks.json",
        &ipv6_explicit_port
    ));

    let loopback_allowed =
        [ValidatedAuthority::<HttpsUrl>::parse_authority("[0:0:0:0:0:0:0:1]").unwrap()];
    assert!(is_allowed_https_url(
        "https://[::1]/jwks.json",
        &loopback_allowed
    ));

    for malformed in [
        "https://[2001:db8::1/jwks.json",
        "https://[]/jwks.json",
        "https://[fe80::1%eth0]/jwks.json",
        "https://[fe80::1%25eth0]/jwks.json",
        "https://[2001:db8::1]::443/jwks.json",
        "https://[2001:db8::1]:443:8443/jwks.json",
        "https://[2001:db8::1]:/jwks.json",
        "https://[2001:db8::1]:0443/jwks.json",
        "https://[2001:db8::1]extra/jwks.json",
        "https://[[2001:db8::1]]/jwks.json",
        "https://[2001:db8::1]]/jwks.json",
        "https://2001:db8::1/jwks.json",
        "https://auth[1].example.com/jwks.json",
        "https://auth.example.com]/jwks.json",
    ] {
        assert!(
            !is_allowed_https_url(malformed, &ipv6_default),
            "expected malformed IPv6/bracket URL to be rejected: {malformed}"
        );
    }

    // Malformed allowlist entries with brackets in non-IPv6 hosts are rejected at parse time
    for bad_entry in [
        "auth[1].example.com",
        "auth.example.com]",
        "[2001:db8::1",
        "[fe80::1%eth0]",
    ] {
        assert!(
            ValidatedAuthority::<HttpsUrl>::parse_authority(bad_entry).is_err(),
            "expected malformed allowlist entry to be rejected at parse time: {bad_entry}"
        );
    }
}

#[test]
fn validate_jwt_header_enforces_typ_bounds_even_when_expected_typ_is_none() {
    let policy = JwtHeaderPolicy::with_allowlist(&["HS256"], None);

    // Omitted typ and 64-byte typ are accepted when expected_typ is None
    for ok_json in [
        r#"{"alg":"HS256"}"#.to_string(),
        format!(r#"{{"alg":"HS256","typ":"{}"}}"#, "a".repeat(64)),
    ] {
        let b64 = base64url_encode(ok_json.as_bytes());
        let hdr = decode_jwt_header(&b64).unwrap();
        assert_eq!(validate_jwt_header(&hdr, &policy), Ok(()));

        let mut buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];
        let hdr_ref = decode_jwt_header_into(&b64, &mut buf).unwrap();
        assert_eq!(
            token_primitives::validate_jwt_header_ref(&hdr_ref, &policy),
            Ok(())
        );
    }

    // Empty typ and 65-byte typ are rejected with InvalidTokenType even when expected_typ is None
    for bad_typ in [String::new(), "a".repeat(65)] {
        let hdr_json = format!(r#"{{"alg":"HS256","typ":"{bad_typ}"}}"#);
        let b64 = base64url_encode(hdr_json.as_bytes());
        let hdr = decode_jwt_header(&b64).unwrap();
        let expected_err = Err(JwtError::InvalidTokenType {
            expected: "valid RFC 7515/9068 typ".into(),
            actual: Some(bad_typ.as_str().into()),
        });
        assert_eq!(validate_jwt_header(&hdr, &policy), expected_err);

        let mut buf = [0u8; MAX_DECODED_JWT_HEADER_BYTES];
        let hdr_ref = decode_jwt_header_into(&b64, &mut buf).unwrap();
        assert_eq!(
            token_primitives::validate_jwt_header_ref(&hdr_ref, &policy),
            expected_err
        );
    }
}

#[path = "jwt_header/urls_and_safe.rs"]
mod urls_and_safe;
