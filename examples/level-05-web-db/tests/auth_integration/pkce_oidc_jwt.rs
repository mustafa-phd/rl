#[allow(unused_imports)]
use super::*;

#[test]
fn pkce_s256_matches_rfc7636_test_vector_and_rejects_bad_inputs() {
    // متجه اختبار RFC 7636 الملحق B
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    let derived = derive_pkce_s256_challenge(verifier).unwrap();
    assert_eq!(derived, expected);
    assert_eq!(verify_pkce_s256(verifier, expected), Ok(()));

    assert_eq!(
        verify_pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl", expected),
        Err(PkceError::ChallengeMismatch)
    );
    assert_eq!(
        validate_pkce_verifier("too-short"),
        Err(PkceError::Primitive(
            PrimitiveError::InvalidPkceVerifierLength(9)
        ))
    );
    assert_eq!(
        validate_pkce_verifier(&"a".repeat(129)),
        Err(PkceError::Primitive(
            PrimitiveError::InvalidPkceVerifierLength(129)
        ))
    );
    let with_space = format!("{} ", "a".repeat(43));
    assert_eq!(
        validate_pkce_verifier(&with_space),
        Err(PkceError::Primitive(
            PrimitiveError::InvalidPkceVerifierChar(b' ')
        ))
    );
}

#[test]
fn oidc_validation_enforces_state_nonce_iss_aud_exp_and_nbf() {
    let claims = OidcIdClaims {
        sub: "user-99".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: Audience::Single("client-web".to_string()),
        azp: None,
        nonce: "nonce-xyz-123".to_string(),
        iat: 1_700_000_000,
        exp: 1_700_000_600,
        nbf: Some(1_700_000_010),
    };
    let policy = OidcValidationPolicy::strict(
        "state-abc-789",
        "nonce-xyz-123",
        "https://idp.example.test",
        "client-web",
        1_700_000_100,
        0,
        3_600,
    )
    .unwrap();

    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &policy),
        Ok(())
    );
    assert_eq!(
        validate_oidc_claims("", &claims, &policy),
        Err(OidcError::EmptyState)
    );
    assert_eq!(
        validate_oidc_claims("wrong-state", &claims, &policy),
        Err(OidcError::StateMismatch)
    );

    let mut bad_nonce = claims.clone();
    bad_nonce.nonce = "other-nonce".to_string();
    assert_eq!(
        validate_oidc_claims("state-abc-789", &bad_nonce, &policy),
        Err(OidcError::NonceMismatch)
    );

    let mut bad_iss = claims.clone();
    bad_iss.iss = "https://evil.example.test".to_string();
    assert_eq!(
        validate_oidc_claims("state-abc-789", &bad_iss, &policy),
        Err(OidcError::Jwt(JwtError::InvalidIssuer {
            expected: policy.expected_iss().into(),
            actual: "https://evil.example.test".into(),
        }))
    );

    let mut bad_aud = claims.clone();
    bad_aud.aud = Audience::Single("other-client".to_string());
    assert_eq!(
        validate_oidc_claims("state-abc-789", &bad_aud, &policy),
        Err(OidcError::Jwt(JwtError::InvalidAudience {
            expected: policy.expected_aud().into(),
            actual: "other-client".into(),
        }))
    );

    let policy_at = |now_unix: u64, leeway_secs: u64| {
        OidcValidationPolicy::strict(
            policy.expected_state(),
            policy.expected_nonce(),
            policy.expected_iss(),
            policy.expected_aud(),
            now_unix,
            leeway_secs,
            policy.max_ttl_secs(),
        )
        .unwrap()
    };

    // مقبول قبل الحد الدقيق بثانية واحدة (now_unix == exp + leeway_secs - 1)
    let before_exp_policy = policy_at(claims.exp + policy.leeway_secs() - 1, policy.leeway_secs());
    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &before_exp_policy),
        Ok(())
    );

    // منتهي الصلاحية عند الحد الدقيق (now_unix == exp + leeway_secs) وفق RFC 7519 §4.1.4
    let exact_exp_policy = policy_at(claims.exp + policy.leeway_secs(), policy.leeway_secs());
    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &exact_exp_policy),
        Err(OidcError::Jwt(JwtError::TokenExpired {
            exp: 1_700_000_600,
            now: 1_700_000_600,
        }))
    );

    // التحقق من الحد الدقيق مع هامش سماح غير صفري (leeway_secs = 5)
    let leeway_before_exp = policy_at(claims.exp + 5 - 1, 5);
    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &leeway_before_exp),
        Ok(())
    );
    let leeway_at_exp = policy_at(claims.exp + 5, 5);
    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &leeway_at_exp),
        Err(OidcError::Jwt(JwtError::TokenExpired {
            exp: 1_700_000_600,
            now: 1_700_000_605,
        }))
    );

    let expired_policy = policy_at(1_700_000_601, policy.leeway_secs());
    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &expired_policy),
        Err(OidcError::Jwt(JwtError::TokenExpired {
            exp: 1_700_000_600,
            now: 1_700_000_601,
        }))
    );

    let early_policy = policy_at(1_700_000_005, policy.leeway_secs());
    assert_eq!(
        validate_oidc_claims("state-abc-789", &claims, &early_policy),
        Err(OidcError::Jwt(JwtError::TokenNotYetValid {
            nbf: 1_700_000_010,
            now: 1_700_000_005,
        }))
    );
}

#[test]
fn jwt_hs256_roundtrip_and_attack_rejections() {
    let key = Hs256Key::new([0x42; 32]);
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);

    let token = sign_jwt_hs256(&key, &claims).unwrap();
    let verified = verify_jwt_hs256(token.as_str(), &key, &policy).unwrap();
    assert_eq!(verified, claims);

    // 1. رفض alg: none: الرمز المزوّر/غير الموقَّع يُرفض بأولوية MAC قبل تحليل الترويسة،
    // بينما الرمز الموقَّع بوسم HMAC صالح وترويسة alg: none يُرفض بـ AlgNoneForbidden.
    let none_header = token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
    let payload_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let none_token = format!("{none_header}.{payload_b64}.sig");
    assert_eq!(
        verify_jwt_hs256(&none_token, &key, &policy),
        Err(JwtError::InvalidSignature)
    );
    let none_signing_input = format!("{none_header}.{payload_b64}");
    let none_mac = token_primitives::base64url_encode(
        token_primitives::compute_hs256_mac(&key, none_signing_input.as_bytes()).as_slice(),
    );
    let signed_none_token = format!("{none_signing_input}.{none_mac}");
    assert_eq!(
        verify_jwt_hs256(&signed_none_token, &key, &policy),
        Err(JwtError::AlgNoneForbidden("none".into()))
    );

    // 2. رفض خوارزمية مغايرة (RS256): المزوّر يُرفض بـ InvalidSignature والموقَّع بـ DisallowedAlgorithm
    let rs256_header = token_primitives::base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let rs256_token = format!("{rs256_header}.{payload_b64}.sig");
    assert_eq!(
        verify_jwt_hs256(&rs256_token, &key, &policy),
        Err(JwtError::InvalidSignature)
    );
    let rs256_signing_input = format!("{rs256_header}.{payload_b64}");
    let rs256_mac = token_primitives::base64url_encode(
        token_primitives::compute_hs256_mac(&key, rs256_signing_input.as_bytes()).as_slice(),
    );
    let signed_rs256_token = format!("{rs256_signing_input}.{rs256_mac}");
    assert_eq!(
        verify_jwt_hs256(&signed_rs256_token, &key, &policy),
        Err(JwtError::DisallowedAlgorithm("RS256".into()))
    );

    // 3. رفض توقيع مفتاح مختلف أو حمولة معدّلة
    let wrong_key = Hs256Key::new([0x99; 32]);
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &wrong_key, &policy),
        Err(JwtError::InvalidSignature)
    );

    // 4. رفض انتهاء الصلاحية
    let exact_exp_policy = sample_jwt_policy(1_700_000_900);
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &key, &exact_exp_policy),
        Err(JwtError::TokenExpired {
            exp: 1_700_000_900,
            now: 1_700_000_900,
        })
    );

    // 5. رفض iss / aud غير متطابقين
    let wrong_iss_policy = policy
        .try_with_expected_iss("https://other.example.test")
        .unwrap();
    assert!(matches!(
        verify_jwt_hs256(token.as_str(), &key, &wrong_iss_policy),
        Err(JwtError::InvalidIssuer { .. })
    ));

    let wrong_aud_policy = policy.try_with_expected_aud("other-api").unwrap();
    assert!(matches!(
        verify_jwt_hs256(token.as_str(), &key, &wrong_aud_policy),
        Err(JwtError::InvalidAudience { .. })
    ));
}

#[test]
fn paseto_v4_local_roundtrip_domain_separation_and_tamper_rejection() {
    assert_eq!(PASETO_LOCAL_NONCE_LEN, 32);
    let key = PasetoLocalKey::new([0x11; 32]);
    let nonce = [0x22; PASETO_LOCAL_NONCE_LEN];
    let plaintext = br#"{"sub":"user-42","scope":"read:items"}"#;
    let footer = br#"{"kid":"k1"}"#;
    let implicit = b"tenant=acme";

    let token = seal_paseto_v4_local(
        &key,
        level_05_web_db::auth::PasetoLocalOutboundNonce::from_bytes(nonce),
        plaintext,
        footer,
        implicit,
    )
    .unwrap();
    assert!(token.as_str().starts_with(PASETO_V4_LOCAL_HEADER));

    let (opened, opened_footer) = open_paseto_v4_local(&key, token.as_str(), implicit).unwrap();
    assert_eq!(opened.as_bytes(), plaintext);
    assert_eq!(format!("{opened:?}"), "SecretBuffer([REDACTED])");
    assert_eq!(opened_footer, footer);

    // بدون تذييل
    let no_footer_token = seal_paseto_v4_local(
        &key,
        level_05_web_db::auth::PasetoLocalOutboundNonce::from_bytes([0x23; PASETO_LOCAL_NONCE_LEN]),
        plaintext,
        b"",
        implicit,
    )
    .unwrap();
    let (opened2, opened_footer2) =
        open_paseto_v4_local(&key, no_footer_token.as_str(), implicit).unwrap();
    assert_eq!(opened2.as_bytes(), plaintext);
    assert!(opened_footer2.is_empty());

    // رفض ادعاء ضمني مختلف
    assert_eq!(
        open_paseto_v4_local(&key, token.as_str(), b"tenant=other").unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    // رفض تذييل معدّل
    let parts: Vec<&str> = token.as_str().split('.').collect();
    let forged_footer = token_primitives::base64url_encode(br#"{"kid":"k2"}"#);
    let tampered_footer_token = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], forged_footer);
    assert_eq!(
        open_paseto_v4_local(&key, &tampered_footer_token, implicit).unwrap_err(),
        PrimitiveError::PasetoDecryptionFailed
    );

    // رفض ترويسة غير v4.local.
    let wrong_header = token.as_str().replacen("v4.local.", "v4.public.", 1);
    assert_eq!(
        open_paseto_v4_local(&key, &wrong_header, implicit).unwrap_err(),
        PrimitiveError::InvalidPasetoHeader
    );

    // فصل النطاق في PAE يمنع غموض اللصق
    assert_ne!(
        pae_encode(&[b"ab", b"c"]).unwrap(),
        pae_encode(&[b"a", b"bc"]).unwrap()
    );
}

#[test]
fn revocation_list_tracks_revoked_jtis_and_keys_redact_debug() {
    let list = RevocationList::try_new().unwrap();
    assert!(list.is_empty());
    assert_eq!(list.is_revoked("jti-1"), Ok(false));

    list.revoke("jti-1").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list.is_revoked("jti-1"), Ok(true));
    assert_eq!(list.is_revoked("jti-2"), Ok(false));

    let hs_key = Hs256Key::new([0xAA; 32]);
    let paseto_key = PasetoLocalKey::new([0xBB; 32]);
    assert_eq!(format!("{hs_key:?}"), "Hs256Key([REDACTED])");
    assert_eq!(format!("{paseto_key:?}"), "PasetoLocalKey([REDACTED])");
}

#[test]
fn jti_revocation_check_enforces_denylist_empty_jti_and_ttl_pruning() {
    let key = Hs256Key::new([0x33; 32]);
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);
    let revocations = RevocationList::try_new().unwrap();

    // 1. رمز صالح بـ jti غير ملغى ينجح
    let valid_token = sign_jwt_hs256(&key, &claims).unwrap();
    assert_eq!(
        verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &revocations),
        Ok(claims.clone())
    );

    // 2. رمز بـ jti غائب أو فارغ أو مسافات يُرفض بفشل مغلق رغم صحة التوقيع والمطالبات
    for bad_jti in [None, Some(""), Some("   ")] {
        let empty_jti_claims = JwtClaims {
            jti: bad_jti.map(str::to_string),
            ..claims.clone()
        };
        let empty_jti_token = sign_jwt_hs256(&key, &empty_jti_claims).unwrap();
        assert_eq!(
            verify_jwt_hs256_with_revocation(empty_jti_token.as_str(), &key, &policy, &revocations),
            Err(AuthError::Revocation(RevocationError::MissingJti))
        );
    }

    // 3. رمز ملغى بـ TTL يُرفض رغم صحة التوقيع و iss/aud/nbf/exp
    let jti = claims.jti.as_deref().unwrap();
    revocations.revoke_until(jti, claims.exp).unwrap();
    revocations
        .revoke_until("jti-short-lived", 1_700_000_150)
        .unwrap();
    revocations.revoke("jti-permanent").unwrap();
    assert_eq!(revocations.len(), 3);
    assert_eq!(
        verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &revocations),
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            jti.into()
        )))
    );

    // 4. تقليم القيود المنتهية يحافظ على القيود طوال نافذة هامش الساعة (30 ثانية افتراضيًا)
    //    ويزيلها فور انقضاء `expires_at_unix + DEFAULT_JWT_MAX_LEEWAY_SECS`
    assert_eq!(revocations.prune_expired(1_700_000_150), Ok(0));
    assert_eq!(
        revocations.prune_expired(1_700_000_150 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
        Ok(0)
    );
    assert_eq!(
        revocations.prune_expired(1_700_000_150 + DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(1)
    );
    assert_eq!(revocations.is_revoked("jti-short-lived"), Ok(false));
    assert_eq!(revocations.is_revoked_at(jti, 1_700_000_150), Ok(true));
    assert_eq!(
        revocations.is_revoked_at("jti-permanent", 9_999_999_999),
        Ok(true)
    );

    // لا يُقلَّم قيد claims.jti عند claims.exp وحده بل بعد انتهاء نافذة التسامح الزمني (`leeway`) الكاملة
    assert_eq!(revocations.prune_expired(claims.exp), Ok(0));
    assert_eq!(
        revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(1)
    );
    assert_eq!(revocations.len(), 1);
    assert_eq!(revocations.is_revoked("jti-permanent"), Ok(true));
}
