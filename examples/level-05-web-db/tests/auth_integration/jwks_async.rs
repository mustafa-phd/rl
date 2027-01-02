#[allow(unused_imports)]
use super::*;

#[tokio::test]
async fn jwks_verifier_rotates_on_unknown_kid_enforces_cooldown_and_rejects_alg_confusion() {
    let sk_v1 = SigningKey::from_bytes(&[0x11; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0x22; 32]);
    let sk_v3 = SigningKey::from_bytes(&[0x33; 32]);

    let provider = MockJwksProvider::new(vec![
        (sk_v1.verifying_key(), "kid-v1".to_string()),
        (sk_v2.verifying_key(), "kid-v2".to_string()),
    ]);
    let clock = Arc::new(ManualClock::new());
    let verifier = JwksVerifier::with_clock(
        vec![JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap()],
        30,
        provider,
        Arc::clone(&clock),
    )
    .unwrap();
    let revocations = RevocationList::try_new().unwrap();
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);

    // 1. kid موجود في ذاكرة التخزين المؤقت ينجح دون استدعاء upstream
    let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_v1.as_str(), &policy, Some(&revocations))
            .await,
        Ok(claims.clone())
    );
    assert_eq!(verifier.provider().fetch_count(), 0);

    // 2. تدوير مفتاح جديد (kid-v2): يطلق تحديثًا واحدًا وينجح التحقق
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_v2.as_str(), &policy, Some(&revocations))
            .await,
        Ok(claims.clone())
    );
    assert_eq!(verifier.provider().fetch_count(), 1);
    assert_eq!(verifier.cached_key_count(), 2);

    // 3. إغراق بـ kid عشوائية أثناء فترة التبريد (30 ثانية رتيبة) لا يطلق أي تحديث إضافي (Anti-DoS)
    // حتى لو قفزت ساعة الحائط (now_unix) للأمام، تبقى الساعة الرتيبة (Instant) حاكمة للتبريد!
    clock.advance_secs(10);
    for i in 0..5 {
        let flood_tok =
            sign_jwt_eddsa_with_kid(&sk_v3, format!("random-attacker-kid-{i}"), &claims).unwrap();
        let flood_policy = sample_jwt_policy(1_700_000_110 + i);
        let expected_kid = format!("random-attacker-kid-{i}");
        assert_eq!(
            verifier
                .verify_jwt(flood_tok.as_str(), &flood_policy, Some(&revocations))
                .await,
            Err(AuthError::Jwks(JwksError::UnknownKeyId(
                expected_kid.as_str().into()
            )))
        );
    }
    assert_eq!(verifier.provider().fetch_count(), 1);

    // 4. بعد انقضاء التبريد الرتيب (30 ثانية): kid غير موجود حتى بعد التحديث يُرفض بفشل مغلق
    clock.advance_secs(20);
    let after_cooldown = sample_jwt_policy(1_700_000_130);
    let missing_tok = sign_jwt_eddsa_with_kid(&sk_v3, "kid-ghost", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(missing_tok.as_str(), &after_cooldown, Some(&revocations))
            .await,
        Err(AuthError::Jwks(JwksError::UnknownKeyId("kid-ghost".into())))
    );
    assert_eq!(verifier.provider().fetch_count(), 2);

    // 5. نشر kid-v3 وبعد انقضاء التبريد التالي ينجح التدوير
    verifier.provider().set_keys(vec![
        (sk_v2.verifying_key(), "kid-v2".to_string()),
        (sk_v3.verifying_key(), "kid-v3".to_string()),
    ]);
    clock.advance_secs(30);
    let tok_v3 = sign_jwt_eddsa_with_kid(&sk_v3, "kid-v3", &claims).unwrap();
    let next_window = sample_jwt_policy(1_700_000_160);
    assert_eq!(
        verifier
            .verify_jwt(tok_v3.as_str(), &next_window, Some(&revocations))
            .await,
        Ok(claims.clone())
    );
    assert_eq!(verifier.provider().fetch_count(), 3);

    // 6. رفض هجوم خلط الخوارزميات EdDSA -> HS256 (توقيع HS256 باستخدام بايتات المفتاح العام Ed25519)
    let confused_hs_key = Hs256Key::new(sk_v3.verifying_key().to_bytes());
    let confused_hs_token = sign_jwt_hs256_with_kid(&confused_hs_key, "kid-v3", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(confused_hs_token.as_str(), &next_window, Some(&revocations))
            .await,
        Err(AuthError::Jwt(JwtError::DisallowedAlgorithm(
            "HS256".into()
        )))
    );

    // 7. تثبيت الخوارزمية: رفض RS256 و alg: none حتى لـ kid معروف
    let rs256_hdr =
        token_primitives::base64url_encode(br#"{"alg":"RS256","typ":"JWT","kid":"kid-v3"}"#);
    let payload_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let forged_alg = format!("{rs256_hdr}.{payload_b64}.sig");
    assert_eq!(
        verifier
            .verify_jwt(&forged_alg, &next_window, Some(&revocations))
            .await,
        Err(AuthError::Jwt(JwtError::DisallowedAlgorithm(
            "RS256".into()
        )))
    );

    let none_hdr =
        token_primitives::base64url_encode(br#"{"alg":"None","typ":"JWT","kid":"kid-unknown"}"#);
    let forged_none = format!("{none_hdr}.{payload_b64}.sig");
    assert_eq!(
        verifier
            .verify_jwt(&forged_none, &next_window, Some(&revocations))
            .await,
        Err(AuthError::Jwt(JwtError::AlgNoneForbidden("None".into())))
    );
    // رفض alg: None مبكرًا لا يستهلك تحديث JWKS
    assert_eq!(verifier.provider().fetch_count(), 3);
}

#[tokio::test]
async fn jwks_verifier_rejects_unsupported_algs_before_refresh_without_cooldown() {
    let sk_v1 = SigningKey::from_bytes(&[0x19; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0x29; 32]);

    let provider = MockJwksProvider::new(vec![
        (sk_v1.verifying_key(), "kid-v1".to_string()),
        (sk_v2.verifying_key(), "kid-v2".to_string()),
    ]);
    let clock = Arc::new(ManualClock::new());
    let verifier = JwksVerifier::with_clock(
        vec![JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap()],
        30,
        provider,
        Arc::clone(&clock),
    )
    .unwrap();
    let revocations = RevocationList::try_new().unwrap();
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);

    // 1. رمز HS256 بـ kid مجهول يُرفض مبكرًا قبل البحث في ذاكرة التخزين المؤقت أو جلب JWKS
    let hs_key = Hs256Key::new([0xAA; 32]);
    let hs256_unknown_kid = sign_jwt_hs256_with_kid(&hs_key, "kid-unknown-hs256", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(hs256_unknown_kid.as_str(), &policy, Some(&revocations))
            .await,
        Err(AuthError::Jwt(JwtError::DisallowedAlgorithm(
            "HS256".into()
        )))
    );
    assert_eq!(verifier.provider().fetch_count(), 0);

    // 2. رمز RS256 بـ kid مجهول يُرفض مبكرًا قبل البحث في ذاكرة التخزين المؤقت أو جلب JWKS
    let rs256_hdr = token_primitives::base64url_encode(
        br#"{"alg":"RS256","typ":"JWT","kid":"kid-unknown-rs256"}"#,
    );
    let payload_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let rs256_unknown_kid = format!("{rs256_hdr}.{payload_b64}.sig");
    assert_eq!(
        verifier
            .verify_jwt(&rs256_unknown_kid, &policy, Some(&revocations))
            .await,
        Err(AuthError::Jwt(JwtError::DisallowedAlgorithm(
            "RS256".into()
        )))
    );
    assert_eq!(verifier.provider().fetch_count(), 0);

    // 3. دون تقديم الساعة الرتيبة: التبريد لم يُستهلك، فينجح تدوير مفتاح EdDSA صالح فورًا
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_v2.as_str(), &policy, Some(&revocations))
            .await,
        Ok(claims)
    );
    assert_eq!(verifier.provider().fetch_count(), 1);
}

#[tokio::test]
async fn jwks_verifier_deduplicates_concurrent_refresh_and_does_not_block_cached_reads() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct SlowGatedJwksProvider {
        fetch_count: AtomicUsize,
        fetch_started: Arc<Notify>,
        release_fetch: Arc<Notify>,
        keys: Vec<(VerifyingKey, String)>,
    }

    impl JwksProvider for SlowGatedJwksProvider {
        async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            self.fetch_started.notify_one();
            self.release_fetch.notified().await;
            self.keys
                .iter()
                .map(|(vk, kid)| JwkEntry::try_ed25519(kid.clone(), *vk))
                .collect()
        }
    }

    let sk_v1 = SigningKey::from_bytes(&[0x41; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0x42; 32]);
    let fetch_started = Arc::new(Notify::new());
    let release_fetch = Arc::new(Notify::new());

    let verifier = Arc::new(
        JwksVerifier::new(
            vec![JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap()],
            30,
            SlowGatedJwksProvider {
                fetch_count: AtomicUsize::new(0),
                fetch_started: Arc::clone(&fetch_started),
                release_fetch: Arc::clone(&release_fetch),
                keys: vec![
                    (sk_v1.verifying_key(), "kid-v1".to_string()),
                    (sk_v2.verifying_key(), "kid-v2".to_string()),
                ],
            },
        )
        .unwrap(),
    );

    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);
    let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

    // مهمتان متزامنتان تطلبان المفتاح المدوَّر kid-v2 غير الموجود بعد في ذاكرة التخزين المؤقت.
    let v_a = Arc::clone(&verifier);
    let t_a = tok_v2.as_str().to_owned();
    let p_a = policy;
    let miss_a = tokio::spawn(async move { v_a.verify_jwt(&t_a, &p_a, None).await });

    // انتظر حتى تبدأ عملية الجلب البطيئة وتبقى معلّقة على release_fetch.
    fetch_started.notified().await;

    let v_b = Arc::clone(&verifier);
    let t_b = tok_v2.as_str().to_owned();
    let p_b = policy;
    let miss_b = tokio::spawn(async move { v_b.verify_jwt(&t_b, &p_b, None).await });
    tokio::task::yield_now().await;

    // أثناء تعليق الجلب البطيء، يجب أن يكتمل التحقق من المفتاح المخزَّن kid-v1 فورًا دون انتظار!
    let cached_result = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        verifier.verify_jwt(tok_v1.as_str(), &policy, None),
    )
    .await
    .expect("cached key read must not block while refresh is in-flight");
    assert_eq!(cached_result, Ok(claims.clone()));

    // أطلق الجلب البطيء وتحقّق من نجاح المهمتَين معًا بعد استدعاء fetch_jwks مرة واحدة فقط.
    release_fetch.notify_one();
    assert_eq!(miss_a.await.unwrap(), Ok(claims.clone()));
    assert_eq!(miss_b.await.unwrap(), Ok(claims));
    assert_eq!(verifier.provider().fetch_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn sealed_auth_token_typestate_transitions_cleanly_and_is_send_sync() {
    use rl_test_utils::assert_send_sync;
    assert_send_sync::<AuthToken<Unverified>>();
    assert_send_sync::<AuthToken<Verified>>();
    assert_eq!(std::mem::size_of::<Unverified>(), 0);
    assert_eq!(std::mem::size_of::<Verified>(), 0);

    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-1".to_string())]);
    let verifier = JwksVerifier::new(vec![], 15, provider).unwrap();
    let revocations = RevocationList::try_new().unwrap();
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);

    let raw = sign_jwt_eddsa_with_kid(&sk, "kid-1", &claims).unwrap();
    let verified = AuthToken::from_raw(raw.as_str())
        .verify_with_jwks(&verifier, &policy, Some(&revocations))
        .await
        .unwrap();
    assert_eq!(verified.claims(), &claims);

    // بعد إلغاء jti يفشل الانتقال إلى AuthToken<Verified>
    let jti = claims.jti.as_deref().unwrap().to_string();
    revocations.revoke_until(&jti, claims.exp).unwrap();
    let err = AuthToken::from_raw(raw.as_str())
        .verify_with_jwks(&verifier, &policy, Some(&revocations))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        AuthError::Revocation(RevocationError::TokenRevoked(jti.as_str().into()))
    );
}

#[tokio::test]
async fn auth_token_debug_redacts_raw_jwt_and_formats_verified_claims() {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-1".to_string())]);
    let verifier = JwksVerifier::new(vec![], 15, provider).unwrap();
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);

    let raw = sign_jwt_eddsa_with_kid(&sk, "kid-1", &claims).unwrap();

    let unverified = AuthToken::from_raw(raw.as_str());
    let unverified_dbg = format!("{unverified:?}");
    assert_eq!(unverified_dbg, "AuthToken<Unverified>([REDACTED])");
    assert!(!unverified_dbg.contains(raw.as_str()));
    for segment in raw.as_str().split('.') {
        assert!(!unverified_dbg.contains(segment));
    }

    let verified = unverified
        .verify_with_jwks(&verifier, &policy, None)
        .await
        .unwrap();
    let verified_dbg = format!("{verified:?}");
    assert!(verified_dbg.contains(&claims.sub));
    assert!(verified_dbg.contains(claims.jti.as_deref().unwrap()));
    assert!(!verified_dbg.contains(raw.as_str()));
}

#[test]
fn rfc7519_multi_audience_jwt_and_oidc_azp_validation() {
    let key = Hs256Key::new([0x66; 32]);
    let mut claims = sample_jwt_claims();
    claims.aud = Audience::Multiple(vec!["api-a".to_string(), "api-b".to_string()]);

    let token = sign_jwt_hs256(&key, &claims).unwrap();
    let policy = sample_jwt_policy(1_700_000_100)
        .try_with_expected_aud("api-b")
        .unwrap();
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &key, &policy),
        Ok(claims.clone())
    );

    let wrong_aud_policy = policy.try_with_expected_aud("api-c").unwrap();
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &key, &wrong_aud_policy),
        Err(JwtError::InvalidAudience {
            expected: "api-c".into(),
            actual: "api-a,api-b".into(),
        })
    );

    // OIDC: تعدد الجماهير يتطلب azp مطابقًا (OIDC Core §3.1.3.7)
    let mut oidc_claims = OidcIdClaims {
        sub: "user-99".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: Audience::Multiple(vec!["client-web".to_string(), "partner-api".to_string()]),
        azp: Some("client-web".to_string()),
        nonce: "nonce-xyz".to_string(),
        iat: 1_700_000_000,
        exp: 1_700_000_600,
        nbf: Some(1_700_000_000),
    };
    let oidc_policy = OidcValidationPolicy::strict(
        "state-ok",
        "nonce-xyz",
        "https://idp.example.test",
        "client-web",
        1_700_000_100,
        0,
        3_600,
    )
    .unwrap();
    assert_eq!(
        validate_oidc_claims("state-ok", &oidc_claims, &oidc_policy),
        Ok(())
    );

    // غياب azp مع تعدد الجماهير -> MissingAuthorizedParty
    oidc_claims.azp = None;
    assert_eq!(
        validate_oidc_claims("state-ok", &oidc_claims, &oidc_policy),
        Err(OidcError::MissingAuthorizedParty)
    );

    // azp لا يطابق العميل -> InvalidAuthorizedParty
    oidc_claims.azp = Some("other-client".to_string());
    assert_eq!(
        validate_oidc_claims("state-ok", &oidc_claims, &oidc_policy),
        Err(OidcError::InvalidAuthorizedParty {
            expected: "client-web".into(),
            actual: "other-client".into(),
        })
    );
}

#[tokio::test]
async fn jwks_verifier_rejects_empty_and_duplicate_kid_without_wiping_cache() {
    let sk_v1 = SigningKey::from_bytes(&[0x1A; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0x2B; 32]);

    let clock = Arc::new(ManualClock::new());
    let provider = MockJwksProvider::new(vec![]);
    let verifier = JwksVerifier::with_clock(
        vec![JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap()],
        60,
        provider,
        Arc::clone(&clock),
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);
    let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

    // 1. استلام قائمة فارغة [] يُرفض دون مسح المفتاح الصالح kid-v1
    assert_eq!(
        verifier.verify_jwt(tok_v2.as_str(), &policy, None).await,
        Err(AuthError::Jwks(JwksError::EmptyJwks))
    );
    assert_eq!(verifier.cached_key_count(), 1);
    assert_eq!(
        verifier.verify_jwt(tok_v1.as_str(), &policy, None).await,
        Ok(claims.clone())
    );

    // 2. بعد انقضاء التبريد: استلام قائمة تحوي kid مكررًا يُرفض دون مسح المفتاح الصالح kid-v1
    clock.advance_secs(60);
    verifier.provider().set_keys(vec![
        (sk_v1.verifying_key(), "kid-dup".to_string()),
        (sk_v2.verifying_key(), "kid-dup".to_string()),
    ]);
    assert_eq!(
        verifier.verify_jwt(tok_v2.as_str(), &policy, None).await,
        Err(AuthError::Jwks(JwksError::DuplicateKeyId("kid-dup".into())))
    );
    assert_eq!(verifier.cached_key_count(), 1);
    assert_eq!(
        verifier.verify_jwt(tok_v1.as_str(), &policy, None).await,
        Ok(claims)
    );
}
