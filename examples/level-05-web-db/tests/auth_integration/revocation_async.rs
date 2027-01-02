#[allow(unused_imports)]
use super::*;

#[tokio::test]
async fn revoked_jwt_never_resurrects_across_leeway_window_even_after_pruning_at_exp() {
    let hs_key = Hs256Key::new([0x44; 32]);
    let sk = SigningKey::from_bytes(&[0x45; 32]);
    let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-leeway".to_string())]);
    let jwks_verifier = JwksVerifier::new(
        vec![JwkEntry::try_ed25519("kid-leeway", sk.verifying_key()).unwrap()],
        30,
        provider,
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
    let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-leeway", &claims).unwrap();

    let revocations = RevocationList::try_new().unwrap();
    assert_eq!(revocations.max_leeway_secs(), DEFAULT_JWT_MAX_LEEWAY_SECS);
    let jti = claims.jti.as_deref().unwrap();
    revocations.revoke_until(jti, claims.exp).unwrap();

    // تقليم عند claims.exp أو قبل نهاية نافذة التسامح الزمني (`leeway`) بثانية لا يحذف القيد
    assert_eq!(revocations.prune_expired(claims.exp), Ok(0));
    assert_eq!(
        revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
        Ok(0)
    );

    // طوال [claims.exp, claims.exp + 30) يظل الرمز الملغى مرفوضًا بـ TokenRevoked
    for now in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
        let policy = sample_jwt_policy(now)
            .try_with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS)
            .unwrap();

        assert_eq!(
            verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &policy, &revocations),
            Err(AuthError::Revocation(RevocationError::TokenRevoked(
                jti.into()
            )))
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(ed_token.as_str(), &policy, Some(&revocations))
                .await,
            Err(AuthError::Revocation(RevocationError::TokenRevoked(
                jti.into()
            )))
        );
    }

    // عند claims.exp + 30 تنتهي الصلاحية كليًا ويُقلَّم القيد بأمان
    let expired_policy = sample_jwt_policy(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS)
        .try_with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS)
        .unwrap();
    assert_eq!(
        verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &expired_policy, &revocations),
        Err(AuthError::Jwt(JwtError::TokenExpired {
            exp: claims.exp,
            now: claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS,
        }))
    );
    assert_eq!(
        jwks_verifier
            .verify_jwt(ed_token.as_str(), &expired_policy, Some(&revocations))
            .await,
        Err(AuthError::Jwt(JwtError::TokenExpired {
            exp: claims.exp,
            now: claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS,
        }))
    );
    assert_eq!(
        revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(1)
    );
    assert!(revocations.is_empty());
}

#[tokio::test]
async fn custom_revocation_store_with_raw_exp_still_rejects_during_leeway_via_lookback() {
    struct RawExpStore {
        entries: HashMap<String, u64>,
    }

    impl RevocationStore for RawExpStore {
        fn is_revoked_at(&self, jti: &str, now_unix: u64) -> Result<bool, RevocationError> {
            Ok(self.entries.get(jti).is_some_and(|&exp| now_unix < exp))
        }

        fn retention_leeway_secs(&self) -> u64 {
            DEFAULT_JWT_MAX_LEEWAY_SECS
        }
    }

    let hs_key = Hs256Key::new([0x46; 32]);
    let sk = SigningKey::from_bytes(&[0x47; 32]);
    let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-raw".to_string())]);
    let jwks_verifier = JwksVerifier::new(
        vec![JwkEntry::try_ed25519("kid-raw", sk.verifying_key()).unwrap()],
        30,
        provider,
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
    let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-raw", &claims).unwrap();

    let jti = claims.jti.as_deref().unwrap().to_string();
    let mut entries = HashMap::new();
    entries.insert(jti.clone(), claims.exp);
    let raw_store = RawExpStore { entries };

    for now in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
        let policy = sample_jwt_policy(now)
            .try_with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS)
            .unwrap();

        assert_eq!(
            verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &policy, &raw_store),
            Err(AuthError::Revocation(RevocationError::TokenRevoked(
                jti.as_str().into()
            )))
        );
        assert_eq!(
            jwks_verifier
                .verify_jwt(ed_token.as_str(), &policy, Some(&raw_store))
                .await,
            Err(AuthError::Revocation(RevocationError::TokenRevoked(
                jti.as_str().into()
            )))
        );
    }

    // التحقق من الطرح المشبع عند now_unix < leeway_secs (لا فيضان سالب)
    let small_claims = JwtClaims {
        iat: Some(0),
        exp: 20,
        nbf: Some(0),
        jti: Some("jti-near-epoch".to_string()),
        ..claims
    };
    let small_tok = sign_jwt_hs256(&hs_key, &small_claims).unwrap();
    let mut small_entries = HashMap::new();
    small_entries.insert(
        small_claims.jti.as_deref().unwrap().to_string(),
        small_claims.exp,
    );
    let small_store = RawExpStore {
        entries: small_entries,
    };
    let small_policy = sample_jwt_policy(10)
        .try_with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS)
        .unwrap();
    assert_eq!(
        verify_jwt_hs256_with_revocation(small_tok.as_str(), &hs_key, &small_policy, &small_store),
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            "jti-near-epoch".into()
        )))
    );
}

#[test]
fn revocation_list_with_max_leeway_validates_ceiling_and_saturates_u64_max() {
    let zero = RevocationList::with_max_leeway(0).unwrap();
    assert_eq!(zero.max_leeway_secs(), 0);
    zero.revoke_until("jti-zero", 1_000).unwrap();
    assert_eq!(zero.prune_expired(999), Ok(0));
    assert_eq!(zero.prune_expired(1_000), Ok(1));

    assert_eq!(
        RevocationList::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS + 1).unwrap_err(),
        RevocationError::InvalidLeeway(JwtError::ExcessiveLeeway {
            leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        })
    );

    let bounded = RevocationList::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS).unwrap();
    bounded.revoke_until("jti-max", u64::MAX - 5).unwrap();
    assert_eq!(bounded.is_revoked_at("jti-max", u64::MAX - 1), Ok(true));
    assert_eq!(bounded.prune_expired(u64::MAX - 1), Ok(0));
    assert_eq!(bounded.prune_expired(u64::MAX), Ok(0));
    assert_eq!(bounded.is_revoked_at("jti-max", u64::MAX), Ok(true));
    assert_eq!(bounded.is_revoked("jti-max"), Ok(true));
}

#[tokio::test]
async fn verifier_fails_closed_when_revocation_store_leeway_is_shorter_than_policy() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SpyRevocationStore {
        leeway_secs: u64,
        lookup_calls: AtomicUsize,
    }

    impl RevocationStore for SpyRevocationStore {
        fn is_revoked_at(&self, _jti: &str, _now_unix: u64) -> Result<bool, RevocationError> {
            self.lookup_calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }

        fn retention_leeway_secs(&self) -> u64 {
            self.leeway_secs
        }
    }

    let hs_key = Hs256Key::new([0x51; 32]);
    let sk = SigningKey::from_bytes(&[0x52; 32]);
    let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-mismatch".to_string())]);
    let jwks_verifier = JwksVerifier::new(
        vec![JwkEntry::try_ed25519("kid-mismatch", sk.verifying_key()).unwrap()],
        30,
        provider,
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
    let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-mismatch", &claims).unwrap();

    // 1. مخزن بهامش 0 مع سياسة بهامش 30: يفشل بفشل مغلق حتى بعد تقليم القيد عند exp
    // ويمنع بعث الرمز الملغى أثناء نافذة انحراف الساعة (claims.exp + 10)
    let zero_store = RevocationList::with_max_leeway(0).unwrap();
    assert_eq!(zero_store.retention_leeway_secs(), 0);
    zero_store
        .revoke_until(claims.jti.as_deref().unwrap(), claims.exp)
        .unwrap();
    assert_eq!(zero_store.prune_expired(claims.exp), Ok(1));

    let leeway_policy = sample_jwt_policy(claims.exp + 10)
        .try_with_separate_leeways(30, 30)
        .unwrap();
    let expected_err = Err(AuthError::Revocation(RevocationError::LeewayMismatch {
        store_leeway_secs: 0,
        policy_leeway_secs: 30,
    }));

    assert_eq!(
        verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &leeway_policy, &zero_store),
        expected_err
    );
    assert_eq!(
        jwks_verifier
            .verify_jwt(ed_token.as_str(), &leeway_policy, Some(&zero_store))
            .await,
        expected_err
    );

    // 2. حتى للرموز السليمة غير الملغاة، يجب أن يفشل التكوين غير المتطابق بفشل مغلق قبل استدعاء is_revoked_at
    let spy_store = SpyRevocationStore {
        leeway_secs: 5,
        lookup_calls: AtomicUsize::new(0),
    };
    let active_policy = sample_jwt_policy(1_700_000_100)
        .try_with_separate_leeways(10, 10)
        .unwrap();
    let expected_spy_err = Err(AuthError::Revocation(RevocationError::LeewayMismatch {
        store_leeway_secs: 5,
        policy_leeway_secs: 10,
    }));

    assert_eq!(
        verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &active_policy, &spy_store),
        expected_spy_err
    );
    assert_eq!(
        jwks_verifier
            .verify_jwt(ed_token.as_str(), &active_policy, Some(&spy_store))
            .await,
        expected_spy_err
    );
    assert_eq!(spy_store.lookup_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn verifier_accepts_matching_or_larger_revocation_store_leeway() {
    let hs_key = Hs256Key::new([0x53; 32]);
    let sk = SigningKey::from_bytes(&[0x54; 32]);
    let provider = MockJwksProvider::new(vec![(sk.verifying_key(), "kid-match".to_string())]);
    let jwks_verifier = JwksVerifier::new(
        vec![JwkEntry::try_ed25519("kid-match", sk.verifying_key()).unwrap()],
        30,
        provider,
    )
    .unwrap();

    let claims = sample_jwt_claims();
    let hs_token = sign_jwt_hs256(&hs_key, &claims).unwrap();
    let ed_token = sign_jwt_eddsa_with_kid(&sk, "kid-match", &claims).unwrap();

    // تطابق تام: store_leeway_secs == policy.exp_nbf_leeway_secs == 5
    let exact_store = RevocationList::with_max_leeway(5).unwrap();
    assert_eq!(exact_store.retention_leeway_secs(), 5);
    let active_policy = sample_jwt_policy(1_700_000_100)
        .try_with_separate_leeways(5, 5)
        .unwrap();

    assert_eq!(
        verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &active_policy, &exact_store),
        Ok(claims.clone())
    );
    assert_eq!(
        jwks_verifier
            .verify_jwt(ed_token.as_str(), &active_policy, Some(&exact_store))
            .await,
        Ok(claims.clone())
    );

    // إلغاء الرمز ثم التقليم عند exp لا يزيل القيد قبل exp + 5، فيظل مرفوضًا أثناء نافذة التسامح الزمني (`leeway`)
    let jti = claims.jti.as_deref().unwrap();
    exact_store.revoke_until(jti, claims.exp).unwrap();
    assert_eq!(exact_store.prune_expired(claims.exp), Ok(0));
    let leeway_policy = sample_jwt_policy(claims.exp + 4)
        .try_with_separate_leeways(5, 5)
        .unwrap();

    assert_eq!(
        verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &leeway_policy, &exact_store),
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            jti.into()
        )))
    );
    assert_eq!(
        jwks_verifier
            .verify_jwt(ed_token.as_str(), &leeway_policy, Some(&exact_store))
            .await,
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            jti.into()
        )))
    );

    // مخزن أكبر من هامش السياسة: store_leeway_secs (10) > policy.leeway_secs (5)
    let wider_store = RevocationList::with_max_leeway(10).unwrap();
    assert_eq!(
        verify_jwt_hs256_with_revocation(hs_token.as_str(), &hs_key, &active_policy, &wider_store),
        Ok(claims.clone())
    );
    assert_eq!(
        jwks_verifier
            .verify_jwt(ed_token.as_str(), &active_policy, Some(&wider_store))
            .await,
        Ok(claims)
    );
}
