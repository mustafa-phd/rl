#[allow(unused_imports)]
use super::*;

#[tokio::test]
async fn jwks_verifier_rejects_invalid_initial_kids_and_preserves_cache_on_unsafe_refresh() {
    let sk_valid = SigningKey::from_bytes(&[0x8C; 32]);
    let sk_unsafe = SigningKey::from_bytes(&[0x9D; 32]);
    let sk_missing = SigningKey::from_bytes(&[0xAE; 32]);
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);

    // الباني المفحوص JwkEntry::try_ed25519 يرفض kid الفارغ أو غير الآمن والمفاتيح الضعيفة/غير القياسية فور البناء.
    let clock = Arc::new(ManualClock::new());
    assert_eq!(
        JwkEntry::try_ed25519("", sk_unsafe.verifying_key()),
        Err(JwksError::MissingKeyId)
    );
    for unsafe_kid in [".", "../../etc/passwd", "bad kid"] {
        assert_eq!(
            JwkEntry::try_ed25519(unsafe_kid, sk_unsafe.verifying_key()),
            Err(JwksError::InvalidKeyId(JwtError::UnsafeKid)),
            "JwkEntry::try_ed25519 must reject unsafe kid {unsafe_kid:?}"
        );
    }
    let weak_vk = ed25519_dalek::VerifyingKey::from_bytes(&[0u8; 32]).unwrap();
    assert!(weak_vk.is_weak());
    assert_eq!(
        JwkEntry::try_ed25519("kid-weak", weak_vk),
        Err(JwksError::InvalidPublicKey)
    );
    assert_eq!(
        JwkEntry::try_ed25519_bytes("kid-weak-bytes", &[0u8; 32]),
        Err(JwksError::InvalidPublicKey)
    );
    assert_eq!(
        JwkEntry::try_ed25519_bytes("kid-noncanon", &[0xFF; 32]),
        Err(JwksError::InvalidPublicKey)
    );
    assert_eq!(
        JwksVerifier::new(
            vec![
                JwkEntry::try_ed25519("kid-dup", sk_valid.verifying_key()).unwrap(),
                JwkEntry::try_ed25519("kid-dup", sk_unsafe.verifying_key()).unwrap(),
            ],
            60,
            MockJwksProvider::new(vec![]),
        )
        .err(),
        Some(JwksError::DuplicateKeyId("kid-dup".into()))
    );

    // القائمة المبدئية الفارغة مقبولة لبدء التشغيل الكسول.
    let lazy_verifier = JwksVerifier::with_clock(
        vec![],
        60,
        MockJwksProvider::new(vec![]),
        Arc::clone(&clock),
    )
    .unwrap();
    assert_eq!(lazy_verifier.cached_key_count(), 0);

    let verifier = JwksVerifier::with_clock(
        vec![JwkEntry::try_ed25519("kid-valid", sk_valid.verifying_key()).unwrap()],
        60,
        MockJwksProvider::new(vec![
            (sk_missing.verifying_key(), "kid-new".to_string()),
            (sk_unsafe.verifying_key(), ".".to_string()),
        ]),
        Arc::clone(&clock),
    )
    .unwrap();
    assert_eq!(verifier.cached_key_count(), 1);

    let valid_tok = sign_jwt_eddsa_with_kid(&sk_valid, "kid-valid", &claims).unwrap();
    assert_eq!(
        verifier.verify_jwt(valid_tok.as_str(), &policy, None).await,
        Ok(claims.clone())
    );

    // تحديث JWKS يحوي `kid` غير آمن (".") إلى جانب مفتاح صالح يُرفض بالكامل ولا يمسح التخزين المؤقت الصالح.
    let missing_tok = sign_jwt_eddsa_with_kid(&sk_missing, "kid-new", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(missing_tok.as_str(), &policy, None)
            .await,
        Err(AuthError::Jwks(JwksError::InvalidKeyId(
            JwtError::UnsafeKid
        )))
    );
    assert_eq!(verifier.cached_key_count(), 1);
    assert_eq!(
        verifier.verify_jwt(valid_tok.as_str(), &policy, None).await,
        Ok(claims)
    );
}

#[test]
fn revocation_list_fails_closed_when_capacity_is_exceeded() {
    let revocations = RevocationList::try_with_max_entries(2).unwrap();
    revocations.revoke_until("jti-1", 1_000).unwrap();
    revocations.revoke_until("jti-2", 1_100).unwrap();
    assert!(!revocations.is_saturated());
    assert_eq!(revocations.is_revoked_at("jti-unseen", 900), Ok(false));

    // Exceeding max_entries triggers fail-closed saturation so no revoked token can slip through.
    revocations.revoke_until("jti-3", 1_200).unwrap();
    assert!(revocations.is_saturated());
    assert_eq!(revocations.is_revoked("jti-unseen"), Ok(true));
    assert_eq!(revocations.is_revoked_at("jti-unseen", 900), Ok(true));
}

#[tokio::test]
async fn jwks_verifier_enforces_pinned_kid_before_cache_lookup_and_refresh() {
    let sk_v1 = SigningKey::from_bytes(&[0xA1; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0xB2; 32]);
    let sk_v3 = SigningKey::from_bytes(&[0xC3; 32]);

    let clock = Arc::new(ManualClock::new());
    let provider = MockJwksProvider::new(vec![
        (sk_v1.verifying_key(), "kid-v1".to_string()),
        (sk_v2.verifying_key(), "kid-v2".to_string()),
        (sk_v3.verifying_key(), "kid-v3".to_string()),
    ]);
    let verifier = JwksVerifier::with_clock(
        vec![
            JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap(),
            JwkEntry::try_ed25519("kid-v2", sk_v2.verifying_key()).unwrap(),
        ],
        60,
        provider,
        Arc::clone(&clock),
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let pinned_policy = sample_jwt_policy(1_700_000_100)
        .try_with_pinned_kid("kid-v1")
        .unwrap();

    // 1. الرمز الموقّع بالمفتاح المثبّت ينجح.
    let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_v1.as_str(), &pinned_policy, None)
            .await,
        Ok(claims.clone())
    );

    // 2. رمز صالح موقّع بمفتاح آخر موجود في ذاكرة التخزين المؤقت يُرفض بـ UnpinnedKeyId دون استدعاء المزوّد.
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_v2.as_str(), &pinned_policy, None)
            .await,
        Err(AuthError::Jwt(JwtError::UnpinnedKeyId {
            expected: "kid-v1".into(),
            actual: "kid-v2".into(),
        }))
    );
    assert_eq!(verifier.provider().fetch_count(), 0);

    // 3. رمز بـ kid مجهول يُرفض بـ UnpinnedKeyId قبل قفل التحديث ودون أي جلب أو تفعيل تبريد.
    let tok_unknown = sign_jwt_eddsa_with_kid(&sk_v3, "kid-unknown", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_unknown.as_str(), &pinned_policy, None)
            .await,
        Err(AuthError::Jwt(JwtError::UnpinnedKeyId {
            expected: "kid-v1".into(),
            actual: "kid-unknown".into(),
        }))
    );
    assert_eq!(verifier.provider().fetch_count(), 0);

    // 4. kid غير آمن لا يطابق pinned_kid يعيد UnpinnedKeyId أولًا، بينما pinned_kid غير الآمن المطابق يعيد UnsafeKid.
    let unsafe_hdr = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid: Some("../evil".to_string()),
        jku: None,
        x5u: None,
        crit: None,
    };
    let tok_unsafe = sign_eddsa_with_custom_header(&sk_v1, &unsafe_hdr, &claims);
    assert_eq!(
        verifier.verify_jwt(&tok_unsafe, &pinned_policy, None).await,
        Err(AuthError::Jwt(JwtError::UnpinnedKeyId {
            expected: "kid-v1".into(),
            actual: "../evil".into(),
        }))
    );
    assert_eq!(
        sample_jwt_policy(1_700_000_100).try_with_pinned_kid("../evil"),
        Err(JwtError::UnsafeKid)
    );
    let unpinned_check = sample_jwt_policy(1_700_000_100);
    assert_eq!(
        verifier
            .verify_jwt(&tok_unsafe, &unpinned_check, None)
            .await,
        Err(AuthError::Jwt(JwtError::UnsafeKid))
    );
    assert_eq!(verifier.provider().fetch_count(), 0);

    // 5. بما أن التبريد لم يُفعَّل، ينجح تدوير kid-v3 فورًا دون تقديم الساعة الرتيبة.
    let tok_v3 = sign_jwt_eddsa_with_kid(&sk_v3, "kid-v3", &claims).unwrap();
    let unpinned_policy = sample_jwt_policy(1_700_000_100);
    assert_eq!(
        verifier
            .verify_jwt(tok_v3.as_str(), &unpinned_policy, None)
            .await,
        Ok(claims)
    );
    assert_eq!(verifier.provider().fetch_count(), 1);
}

#[tokio::test]
async fn jwks_verifier_enforces_allowed_jku_hosts_policy() {
    let sk = SigningKey::from_bytes(&[0xD4; 32]);
    let verifier = JwksVerifier::new(
        vec![JwkEntry::try_ed25519("kid-jku", sk.verifying_key()).unwrap()],
        60,
        MockJwksProvider::new(vec![]),
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let allowed_hosts = [
        token_primitives::ValidatedAuthority::<token_primitives::HttpsUrl>::parse_authority(
            "jwks.example.test",
        )
        .unwrap(),
    ];
    let policy_with_jku = sample_jwt_policy(1_700_000_100).with_allowed_jku_hosts(&allowed_hosts);

    // 1. مضيف jku مدرج في القائمة المسموحة عبر HTTPS يُقبل.
    let allowed_hdr = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: Some("JWT".to_string()),
        kid: Some("kid-jku".to_string()),
        jku: Some("https://jwks.example.test/.well-known/jwks.json".to_string()),
        x5u: None,
        crit: None,
    };
    let allowed_tok = sign_eddsa_with_custom_header(&sk, &allowed_hdr, &claims);
    assert_eq!(
        verifier
            .verify_jwt(&allowed_tok, &policy_with_jku, None)
            .await,
        Ok(claims.clone())
    );

    // 2. نفس الرمز يُرفض عند استخدام السياسة الافتراضية (قائمة allowed_jku_hosts فارغة).
    let default_policy = sample_jwt_policy(1_700_000_100);
    assert_eq!(
        verifier
            .verify_jwt(&allowed_tok, &default_policy, None)
            .await,
        Err(AuthError::Jwt(JwtError::UntrustedKeyUrl))
    );

    // 3. مضيف jku غير موثوق أو بروتوكول HTTP غير آمن يُرفض بفشل مغلق ودون استدعاء المزوّد.
    for untrusted_url in [
        "https://evil.example.test/.well-known/jwks.json",
        "http://jwks.example.test/.well-known/jwks.json",
    ] {
        let untrusted_hdr = JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("JWT".to_string()),
            kid: Some("kid-unknown".to_string()),
            jku: Some(untrusted_url.to_string()),
            x5u: None,
            crit: None,
        };
        let untrusted_tok = sign_eddsa_with_custom_header(&sk, &untrusted_hdr, &claims);
        assert_eq!(
            verifier
                .verify_jwt(&untrusted_tok, &policy_with_jku, None)
                .await,
            Err(AuthError::Jwt(JwtError::UntrustedKeyUrl))
        );
    }
    assert_eq!(verifier.provider().fetch_count(), 0);
}

#[test]
fn revocation_list_expired_jti_does_not_block_valid_jwt_and_recovers_via_write_path() {
    let key = Hs256Key::new([0x42; 32]);
    let list = RevocationList::try_with_max_entries(1).unwrap();
    let leeway = DEFAULT_JWT_MAX_LEEWAY_SECS;
    let now = 1_700_000_500;

    let valid_claims = JwtClaims {
        sub: "alice".to_string(),
        iss: "https://auth.example.test".to_string(),
        aud: Audience::Single("level-05-api".to_string()),
        jti: Some("jti-valid-live".to_string()),
        iat: Some(now - 10),
        exp: now + 300,
        nbf: Some(now - 10),
    };
    let valid_token = sign_jwt_hs256(&key, &valid_claims).unwrap();
    let policy = sample_jwt_policy(now);

    // Fill the 1-slot revocation store with an active jti.
    list.revoke_until_at("jti-active", now + 200, now).unwrap();
    // Revoking an already-expired jti must not saturate the list or reject valid_token.
    list.revoke_until_at("jti-already-expired", now - leeway, now)
        .unwrap();
    assert!(!list.is_saturated());
    assert!(verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &list).is_ok());

    // Overflow with a live jti -> temporarily saturates until watermark, rejecting valid_token.
    let overflow_exp = now + 100;
    list.revoke_until_at("jti-overflow", overflow_exp, now)
        .unwrap();
    assert!(list.is_saturated());
    assert!(verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &list).is_err());

    // Once now advances to overflow_exp + leeway, a subsequent revoke_until_at clears saturation.
    let after_watermark = overflow_exp + leeway;
    list.revoke_until_at("jti-active", after_watermark + 50, after_watermark)
        .unwrap();
    assert!(!list.is_saturated());
    let later_policy = sample_jwt_policy(after_watermark);
    assert!(
        verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &later_policy, &list).is_ok()
    );
}
