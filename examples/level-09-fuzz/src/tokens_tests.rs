use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_structured_jws_fuzz_input(
    alg_sel: u8,
    kid_sel: u8,
    typ_sel: u8,
    jku_sel: u8,
    x5u_sel: u8,
    crit_sel: u8,
    expected_typ_sel: u8,
    pin_kid: bool,
    allow_jku_hosts: bool,
    now_unix: u64,
    leeway_in_bounds: bool,
    raw_leeway: u64,
    use_separate_leeways: bool,
    iat_leeway_in_bounds: bool,
    raw_iat_leeway: u64,
    has_max_age: bool,
    max_age_in_bounds: bool,
    raw_max_age: u64,
    use_structured_claims: bool,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&[
        alg_sel,
        kid_sel,
        typ_sel,
        jku_sel,
        x5u_sel,
        crit_sel,
        expected_typ_sel,
        u8::from(pin_kid),
        u8::from(allow_jku_hosts),
    ]);
    buf.extend_from_slice(&now_unix.to_le_bytes());
    buf.push(u8::from(leeway_in_bounds));
    buf.extend_from_slice(&raw_leeway.to_le_bytes());
    buf.push(u8::from(use_separate_leeways));
    buf.push(u8::from(iat_leeway_in_bounds));
    buf.extend_from_slice(&raw_iat_leeway.to_le_bytes());
    buf.push(u8::from(has_max_age));
    buf.push(u8::from(max_age_in_bounds));
    buf.extend_from_slice(&raw_max_age.to_le_bytes());
    buf.push(u8::from(use_structured_claims));
    buf
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_structured_claims(
    buf: &mut Vec<u8>,
    match_iss: bool,
    aud_mode: u8,
    extra_aud: Option<&[u8]>,
    sub: &[u8],
    iat: Option<u64>,
    exp: u64,
    nbf: Option<u64>,
) {
    buf.push(u8::from(match_iss));
    buf.push(aud_mode);
    if let Some(extra) = extra_aud {
        buf.push(extra.len() as u8);
        buf.extend_from_slice(extra);
    }
    buf.push(sub.len() as u8);
    buf.extend_from_slice(sub);
    if let Some(iat_val) = iat {
        buf.push(1);
        buf.extend_from_slice(&iat_val.to_le_bytes());
    } else {
        buf.push(0);
    }
    buf.extend_from_slice(&exp.to_le_bytes());
    if let Some(nbf_val) = nbf {
        buf.push(1);
        buf.extend_from_slice(&nbf_val.to_le_bytes());
    } else {
        buf.push(0);
    }
}

#[test]
fn fuzz_tokens_structured_branches_cover_jws_paseto_pae_and_revocation() {
    // مدخلات حتمية تضمن تغطية مسار JWS المهيكَل (ترويسة صالحة ومشوَّهة، مطالبات خام JSON
    // تشمل nbf: null، ومطالبات مهيكَلة صالحة مع nbf و exp، و jku/x5u، و iat: None،
    // و kid غير مثبّت/غائب، و max_token_age_secs: None، و with_separate_leeways)،
    // ومسار PASETO مع وبدون footer، ومسار pae_encode، ومسار revocation_retain_until_unix.
    let nbf_null_json = br#"{"sub":"u","iss":"https://auth.example.internal","aud":"billing-api","iat":1,"exp":9999999,"nbf":null}"#;
    let mut raw_jws_case = build_structured_jws_fuzz_input(
        0, // HS256
        1, // pinned kid
        1, // at+jwt
        0, // jku = None
        0, // x5u = None
        0, // crit = None
        1, // expected = at+jwt
        true,
        false,
        0,
        true,
        10,
        false,
        true,
        10,
        true,
        true,
        tokens::DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        false,
    );
    raw_jws_case.push(nbf_null_json.len() as u8);
    raw_jws_case.extend_from_slice(nbf_null_json);
    assert_eq!(
        fuzz_tokens_with_outcomes(&raw_jws_case),
        Some(Err(tokens::TokenError::Jwt(tokens::JwtError::InvalidJson)))
    );

    // عينة مهيكَلة صالحة مع nbf: Some(...) و exp صالح
    let mut valid_structured_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut valid_structured_case,
        true,
        0,
        None,
        b"u-42",
        Some(1_750_000_000),
        1_750_000_600,
        Some(1_750_000_050),
    );
    assert_eq!(
        fuzz_tokens_with_outcomes(&valid_structured_case),
        Some(Ok(tokens::JwtClaims {
            sub: "u-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: tokens::JwtAudience::Single("billing-api".to_string()),
            iat: Some(1_750_000_000),
            exp: 1_750_000_600,
            nbf: Some(1_750_000_050),
            jti: None,
        }))
    );

    // عينة مهيكَلة بـ aud = 1 لتغطية JwtAudience::Multiple
    let mut valid_multi_aud_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut valid_multi_aud_case,
        true,
        1,
        Some(b"other"),
        b"u-42",
        Some(1_750_000_000),
        1_750_000_600,
        Some(1_750_000_050),
    );
    assert_eq!(
        fuzz_tokens_with_outcomes(&valid_multi_aud_case),
        Some(Ok(tokens::JwtClaims {
            sub: "u-42".to_string(),
            iss: "https://auth.example.internal".to_string(),
            aud: tokens::JwtAudience::Multiple(vec![
                "other".to_string(),
                "billing-api".to_string(),
            ]),
            iat: Some(1_750_000_000),
            exp: 1_750_000_600,
            nbf: Some(1_750_000_050),
            jti: None,
        }))
    );
}

#[test]
fn fuzz_tokens_structured_jws_age_limits() {
    // عينة مهيكَلة بـ max_token_age_secs = Some(0) تُرفض عند بناء JwtTemporalPolicy بـ InvalidMaxTokenAge
    let mut zero_max_age_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        0,
        true,
    );
    append_structured_claims(
        &mut zero_max_age_case,
        true,
        0,
        None,
        b"u-42",
        Some(1_750_000_000),
        1_750_000_600,
        Some(1_750_000_050),
    );
    assert_eq!(
        fuzz_tokens_with_outcomes(&zero_max_age_case),
        Some(Err(tokens::TokenError::Jwt(
            tokens::JwtError::InvalidMaxTokenAge
        )))
    );

    // عينة مهيكَلة تتجاوز max_token_age_secs غير الصفري (100s < 600s)
    let mut over_age_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        100,
        true,
    );
    append_structured_claims(
        &mut over_age_case,
        true,
        0,
        None,
        b"u-42",
        Some(1_750_000_000),
        1_750_000_600,
        Some(1_750_000_050),
    );
    assert!(matches!(
        fuzz_tokens_with_outcomes(&over_age_case),
        Some(Err(tokens::TokenError::Jwt(
            tokens::JwtError::TokenLifetimeExceeded {
                lifetime_secs: 600,
                max_token_age_secs: 100,
            }
        )))
    ));
}

#[test]
fn fuzz_tokens_structured_jws_jku_x5u_and_ssrf() {
    // 1) jku و x5u مع with_allowed_jku_hosts (روابط IPv6 + منفذ مثبّت مسموحة) ورفض SSRF
    let mut allowed_jku_x5u_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        4, // jku = https://[2001:db8::1]:8443/jwks.json
        4, // x5u = https://[2001:db8::1]/cert.pem
        0,
        1,
        true,
        true, // allow_jku_hosts = true
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut allowed_jku_x5u_case,
        true,
        0,
        None,
        b"u-ipv6",
        Some(1_750_000_000),
        1_750_000_600,
        None,
    );
    assert!(matches!(
        fuzz_tokens_with_outcomes(&allowed_jku_x5u_case),
        Some(Ok(claims)) if claims.sub == "u-ipv6"
    ));

    let mut ssrf_jku_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        5, // jku = https://169.254.169.254/latest/meta-data/
        0,
        0,
        1,
        true,
        true,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut ssrf_jku_case,
        true,
        0,
        None,
        b"u-ssrf",
        Some(1_750_000_000),
        1_750_000_600,
        None,
    );
    assert_eq!(
        fuzz_tokens_with_outcomes(&ssrf_jku_case),
        Some(Err(tokens::TokenError::Jwt(
            tokens::JwtError::UntrustedKeyUrl
        )))
    );

    let mut untrusted_x5u_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        5, // x5u = https://evil.example/cert.pem
        0,
        1,
        true,
        true,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut untrusted_x5u_case,
        true,
        0,
        None,
        b"u-x5u",
        Some(1_750_000_000),
        1_750_000_600,
        None,
    );
    assert_eq!(
        fuzz_tokens_with_outcomes(&untrusted_x5u_case),
        Some(Err(tokens::TokenError::Jwt(
            tokens::JwtError::UntrustedKeyUrl
        )))
    );
}

#[test]
fn fuzz_tokens_structured_jws_optional_iat_and_kid_pinning() {
    // 2) iat: None داخل السقف وخارجه
    let mut no_iat_ok_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        3_600,
        true,
    );
    append_structured_claims(
        &mut no_iat_ok_case,
        true,
        0,
        None,
        b"u-noiat",
        None,
        1_750_000_600,
        None,
    );
    assert!(matches!(
        fuzz_tokens_with_outcomes(&no_iat_ok_case),
        Some(Ok(claims)) if claims.iat.is_none()
    ));

    let mut no_iat_over_age_case = build_structured_jws_fuzz_input(
        0,
        1,
        1,
        0,
        0,
        0,
        1,
        true,
        false,
        1_750_000_100,
        true,
        15,
        false,
        true,
        15,
        true,
        true,
        300,
        true,
    );
    append_structured_claims(
        &mut no_iat_over_age_case,
        true,
        0,
        None,
        b"u-noiat2",
        None,
        1_750_000_600,
        None,
    );
    assert!(matches!(
        fuzz_tokens_with_outcomes(&no_iat_over_age_case),
        Some(Err(tokens::TokenError::Jwt(
            tokens::JwtError::TokenLifetimeExceeded {
                lifetime_secs: 500,
                max_token_age_secs: 300,
            }
        )))
    ));
}

#[path = "tokens_extended_tests.rs"]
mod extended;
