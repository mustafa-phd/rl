#[allow(unused_imports)]
use super::*;

#[tokio::test]
async fn jwks_verifier_enforces_cooldown_after_failed_or_malformed_refresh() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    enum RefreshOutcome {
        Failed,
        Empty,
        MissingKid(VerifyingKey),
        UnsafeKid(VerifyingKey),
        DuplicateKid(VerifyingKey, VerifyingKey),
    }

    struct FaultyJwksProvider {
        fetch_count: AtomicUsize,
        outcome: RefreshOutcome,
    }

    impl FaultyJwksProvider {
        fn new(outcome: RefreshOutcome) -> Self {
            Self {
                fetch_count: AtomicUsize::new(0),
                outcome,
            }
        }

        fn fetch_count(&self) -> usize {
            self.fetch_count.load(Ordering::SeqCst)
        }
    }

    impl JwksProvider for FaultyJwksProvider {
        async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            match &self.outcome {
                RefreshOutcome::Failed => Err(JwksError::RefreshFailed("upstream 503".into())),
                RefreshOutcome::Empty => Ok(vec![]),
                RefreshOutcome::MissingKid(vk) => Ok(vec![JwkEntry::try_ed25519("", *vk)?]),
                RefreshOutcome::UnsafeKid(vk) => {
                    Ok(vec![JwkEntry::try_ed25519("../etc/passwd", *vk)?])
                }
                RefreshOutcome::DuplicateKid(vk1, vk2) => Ok(vec![
                    JwkEntry::try_ed25519("kid-dup", *vk1)?,
                    JwkEntry::try_ed25519("kid-dup", *vk2)?,
                ]),
            }
        }
    }

    let sk_v1 = SigningKey::from_bytes(&[0x5E; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0x6F; 32]);
    let claims = sample_jwt_claims();
    let policy = sample_jwt_policy(1_700_000_100);
    let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

    let cases = [
        (
            RefreshOutcome::Failed,
            AuthError::Jwks(JwksError::RefreshFailed("upstream 503".into())),
        ),
        (RefreshOutcome::Empty, AuthError::Jwks(JwksError::EmptyJwks)),
        (
            RefreshOutcome::MissingKid(sk_v2.verifying_key()),
            AuthError::Jwks(JwksError::MissingKeyId),
        ),
        (
            RefreshOutcome::UnsafeKid(sk_v2.verifying_key()),
            AuthError::Jwks(JwksError::InvalidKeyId(JwtError::UnsafeKid)),
        ),
        (
            RefreshOutcome::DuplicateKid(sk_v1.verifying_key(), sk_v2.verifying_key()),
            AuthError::Jwks(JwksError::DuplicateKeyId("kid-dup".into())),
        ),
    ];

    for (outcome, expected_first_err) in cases {
        let clock = Arc::new(ManualClock::new());
        let verifier = JwksVerifier::with_clock(
            vec![JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap()],
            60,
            FaultyJwksProvider::new(outcome),
            Arc::clone(&clock),
        )
        .unwrap();

        // 5 طلبات متتالية بـ kid مجهول تحت ساعة مجمَّدة وفترة تبريد 60 ثانية -> استدعاء واحد فقط.
        assert_eq!(
            verifier.verify_jwt(tok_v2.as_str(), &policy, None).await,
            Err(expected_first_err.clone())
        );
        for _ in 0..4 {
            assert_eq!(
                verifier.verify_jwt(tok_v2.as_str(), &policy, None).await,
                Err(AuthError::Jwks(JwksError::UnknownKeyId("kid-v2".into())))
            );
        }
        assert_eq!(verifier.provider().fetch_count(), 1);

        // ذاكرة التخزين المؤقت الصالح يظل فعّالًا بعد كل فشل أو حمولة مشوَّهة.
        assert_eq!(verifier.cached_key_count(), 1);
        assert_eq!(
            verifier.verify_jwt(tok_v1.as_str(), &policy, None).await,
            Ok(claims.clone())
        );

        // بعد انقضاء التبريد (60s) يُسمح بمحاولة جديدة.
        clock.advance_secs(60);
        assert_eq!(
            verifier.verify_jwt(tok_v2.as_str(), &policy, None).await,
            Err(expected_first_err)
        );
        assert_eq!(verifier.provider().fetch_count(), 2);
    }
}

#[tokio::test]
async fn jwks_verifier_refresh_is_cancel_safe_and_does_not_lock_out_cooldown() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct CancellableProvider {
        attempts: AtomicUsize,
        first_started: Arc<Notify>,
        keys: Vec<(VerifyingKey, String)>,
    }

    impl JwksProvider for CancellableProvider {
        async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                // المحاولة الأولى تتوقف إلى ما لا نهاية لمحاكاة إلغاء تحت TimeoutLayer.
                self.first_started.notify_one();
                std::future::pending::<()>().await;
            }
            self.keys
                .iter()
                .map(|(vk, kid)| JwkEntry::try_ed25519(kid.clone(), *vk))
                .collect()
        }
    }

    let sk_v1 = SigningKey::from_bytes(&[0x3C; 32]);
    let sk_v2 = SigningKey::from_bytes(&[0x4D; 32]);
    let first_started = Arc::new(Notify::new());

    let verifier = Arc::new(
        JwksVerifier::new(
            vec![JwkEntry::try_ed25519("kid-v1", sk_v1.verifying_key()).unwrap()],
            60,
            CancellableProvider {
                attempts: AtomicUsize::new(0),
                first_started: Arc::clone(&first_started),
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
    let tok_v2 = sign_jwt_eddsa_with_kid(&sk_v2, "kid-v2", &claims).unwrap();

    // نطلق محاولة التحديث الأولى ثم نلغيها بعد بدئها (محاكاة TimeoutLayer).
    let v_first = Arc::clone(&verifier);
    let t_first = tok_v2.as_str().to_owned();
    let p_first = policy;
    let handle = tokio::spawn(async move { v_first.verify_jwt(&t_first, &p_first, None).await });
    first_started.notified().await;
    handle.abort();
    let _ = handle.await;

    // الطلب التالي يجب أن ينجح فورًا دون حظره لمدة 60 ثانية بسبب التبريد!
    assert_eq!(
        verifier.verify_jwt(tok_v2.as_str(), &policy, None).await,
        Ok(claims)
    );
    assert_eq!(verifier.provider().attempts.load(Ordering::SeqCst), 2);
}

#[test]
fn oidc_rejects_future_iat_null_fields_and_inverted_windows() {
    let now = 1_700_000_100;
    let oidc_policy = OidcValidationPolicy::strict(
        "state-iat",
        "nonce-iat",
        "https://idp.example.test",
        "client-web",
        now,
        5,
        900,
    )
    .unwrap();
    let mut oidc_claims = OidcIdClaims {
        sub: "user-iat".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: Audience::Single("client-web".to_string()),
        azp: None,
        nonce: "nonce-iat".to_string(),
        iat: now + oidc_policy.leeway_secs(),
        exp: now + oidc_policy.leeway_secs() + 60,
        nbf: None,
    };
    assert_eq!(
        validate_oidc_claims("state-iat", &oidc_claims, &oidc_policy),
        Ok(())
    );

    oidc_claims.iat = now + oidc_policy.leeway_secs() + 1;
    oidc_claims.exp = oidc_claims.iat + 60;
    assert_eq!(
        validate_oidc_claims("state-iat", &oidc_claims, &oidc_policy),
        Err(OidcError::Jwt(JwtError::InvalidIssuedAt {
            iat: now + oidc_policy.leeway_secs() + 1,
            exp: oidc_claims.exp,
            now,
        }))
    );

    let max_oidc_policy = OidcValidationPolicy::strict(
        oidc_policy.expected_state(),
        oidc_policy.expected_nonce(),
        oidc_policy.expected_iss(),
        oidc_policy.expected_aud(),
        u64::MAX - 5,
        10,
        oidc_policy.max_ttl_secs(),
    )
    .unwrap();
    let max_oidc_claims = OidcIdClaims {
        iat: u64::MAX - 1,
        exp: u64::MAX,
        ..oidc_claims.clone()
    };
    assert_eq!(
        validate_oidc_claims("state-iat", &max_oidc_claims, &max_oidc_policy),
        Ok(())
    );

    // OidcIdClaims: حذف `azp` و `nbf` مقبول بينما القيمة الصريحة `null` لأي منهما تُرفض
    let omitted_oidc: OidcIdClaims = serde_json::from_str(
        r#"{"sub":"u1","iss":"https://idp.example.com","aud":"client-1","nonce":"n1","iat":100,"exp":200}"#,
    )
    .expect("omitted azp and nbf should deserialize as None");
    assert_eq!(omitted_oidc.azp, None);
    assert_eq!(omitted_oidc.nbf, None);
    let serialized_oidc = serde_json::to_string(&omitted_oidc).unwrap();
    assert!(!serialized_oidc.contains("azp"));
    assert!(!serialized_oidc.contains("nbf"));

    assert!(serde_json::from_str::<OidcIdClaims>(
        r#"{"sub":"u1","iss":"https://idp.example.com","aud":"client-1","azp":null,"nonce":"n1","iat":100,"exp":200}"#,
    )
    .is_err());

    assert!(serde_json::from_str::<OidcIdClaims>(
        r#"{"sub":"u1","iss":"https://idp.example.com","aud":"client-1","nonce":"n1","iat":100,"exp":200,"nbf":null}"#,
    )
    .is_err());

    // رفض النوافذ المقلوبة أو الفارغة عبر validate_oidc_claims
    let leeway_policy = OidcValidationPolicy::strict(
        oidc_policy.expected_state(),
        oidc_policy.expected_nonce(),
        oidc_policy.expected_iss(),
        oidc_policy.expected_aud(),
        oidc_policy.now_unix(),
        DEFAULT_JWT_MAX_LEEWAY_SECS,
        3_600,
    )
    .unwrap();
    let inverted_oidc_claims = OidcIdClaims {
        iat: now - 100,
        exp: now - 20,
        nbf: Some(now + 20),
        ..oidc_claims
    };
    assert_eq!(
        validate_oidc_claims("state-iat", &inverted_oidc_claims, &leeway_policy),
        Err(OidcError::Jwt(JwtError::InvalidTimeWindow {
            nbf: now + 20,
            exp: now - 20,
        }))
    );
}

#[test]
fn oidc_validation_policy_rejects_empty_fields_zero_ttl_and_excessive_leeway() {
    let now = 1_700_000_100;
    assert_eq!(
        OidcValidationPolicy::strict("", "nonce", "https://idp.test", "client", now, 5, 900),
        Err(OidcError::EmptyState)
    );
    assert_eq!(
        OidcValidationPolicy::strict("   ", "nonce", "https://idp.test", "client", now, 5, 900),
        Err(OidcError::EmptyState)
    );
    assert_eq!(
        OidcValidationPolicy::strict("state", "", "https://idp.test", "client", now, 5, 900),
        Err(OidcError::EmptyNonce)
    );
    assert_eq!(
        OidcValidationPolicy::strict("state", "nonce", "", "client", now, 5, 900),
        Err(OidcError::EmptyIssuer)
    );
    assert_eq!(
        OidcValidationPolicy::strict("state", "nonce", "https://idp.test", "", now, 5, 900),
        Err(OidcError::EmptyAudience)
    );
    assert_eq!(
        OidcValidationPolicy::strict(
            "state",
            "nonce",
            "https://idp.test",
            "client",
            now,
            DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            900
        ),
        Err(OidcError::ExcessiveLeeway {
            leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        })
    );
    assert_eq!(
        OidcValidationPolicy::strict("state", "nonce", "https://idp.test", "client", now, 5, 0),
        Err(OidcError::ZeroMaxTtl)
    );
    assert_eq!(
        OidcValidationPolicy::strict(
            "state",
            "nonce",
            "https://idp.test",
            "client",
            now,
            5,
            token_primitives::MAX_ALLOWED_JWT_TOKEN_AGE_SECS + 1,
        ),
        Err(OidcError::ExcessiveMaxTtl {
            max_ttl_secs: 86_401,
            max_allowed_secs: 86_400,
        })
    );

    let max_ttl_policy = OidcValidationPolicy::strict(
        "state",
        "nonce",
        "https://idp.test",
        "client",
        now,
        5,
        token_primitives::MAX_ALLOWED_JWT_TOKEN_AGE_SECS,
    )
    .expect("exact 86_400s max_ttl_secs ceiling must be accepted");
    assert_eq!(max_ttl_policy.max_ttl_secs(), 86_400);

    let valid =
        OidcValidationPolicy::strict("state", "nonce", "https://idp.test", "client", now, 5, 900)
            .unwrap();
    assert_eq!(
        valid.with_expected_azp(""),
        Err(OidcError::EmptyAuthorizedParty)
    );
    assert_eq!(
        valid.with_expected_azp("   "),
        Err(OidcError::EmptyAuthorizedParty)
    );
    let with_azp = valid.with_expected_azp("azp-client").unwrap();
    assert_eq!(with_azp.expected_azp(), Some("azp-client"));

    // Standalone state verification rejects whitespace-only values and preserves untrimmed mismatch checks.
    assert_eq!(verify_oidc_state("   ", "   "), Err(OidcError::EmptyState));
    assert_eq!(
        verify_oidc_state("\t\n", "\t\n"),
        Err(OidcError::EmptyState)
    );
    assert_eq!(
        verify_oidc_state("state", " state "),
        Err(OidcError::StateMismatch)
    );

    let base_claims = OidcIdClaims {
        sub: "user-sub-123".to_string(),
        iss: "https://idp.test".to_string(),
        aud: Audience::Single("client".to_string()),
        azp: None,
        nonce: "nonce".to_string(),
        iat: now,
        exp: now + 60,
        nbf: None,
    };
    assert_eq!(
        validate_oidc_claims("state", &base_claims, &max_ttl_policy),
        Ok(())
    );
    for blank_nonce in ["   ", "\t\n"] {
        let claims = OidcIdClaims {
            nonce: blank_nonce.to_string(),
            ..base_claims.clone()
        };
        assert_eq!(
            validate_oidc_claims("state", &claims, &valid),
            Err(OidcError::EmptyNonce)
        );
    }
    let padded_nonce_claims = OidcIdClaims {
        nonce: " nonce ".to_string(),
        ..base_claims
    };
    assert_eq!(
        validate_oidc_claims("state", &padded_nonce_claims, &valid),
        Err(OidcError::NonceMismatch)
    );
}

#[tokio::test]
async fn jwks_verifier_rejects_future_iat_and_hardened_header_rules() {
    let sk = SigningKey::from_bytes(&[0x5E; 32]);
    let verifier = JwksVerifier::new(
        vec![JwkEntry::try_ed25519("kid-future", sk.verifying_key()).unwrap()],
        60,
        MockJwksProvider::new(vec![]),
    )
    .unwrap();

    let now = 1_700_000_100;
    let policy = sample_jwt_policy(now)
        .try_with_separate_leeways(5, 5)
        .unwrap();

    let future_iat = now + 6;
    let claims = JwtClaims {
        iat: Some(future_iat),
        exp: future_iat + 60,
        nbf: None,
        ..sample_jwt_claims()
    };
    let tok = sign_jwt_eddsa_with_kid(&sk, "kid-future", &claims).unwrap();

    assert_eq!(
        verifier.verify_jwt(tok.as_str(), &policy, None).await,
        Err(AuthError::Jwt(JwtError::InvalidIssuedAt {
            iat: future_iat,
            exp: future_iat + 60,
            now,
        }))
    );

    // JWKS مع AllowList يرفض `alg: none` و `kid: "."` قبل البحث في ذاكرة التخزين المؤقت
    let claims_b64 = token_primitives::base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let none_hdr =
        token_primitives::base64url_encode(br#"{"alg":"none","typ":"JWT","kid":"kid-future"}"#);
    let none_tok = format!("{none_hdr}.{claims_b64}.sig");
    assert_eq!(
        verifier.verify_jwt(&none_tok, &policy, None).await,
        Err(AuthError::Jwt(JwtError::AlgNoneForbidden("none".into())))
    );

    let dot_kid_hdr =
        token_primitives::base64url_encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"."}"#);
    let dot_kid_input = format!("{dot_kid_hdr}.{claims_b64}");
    let dot_kid_sig =
        token_primitives::base64url_encode(&sk.sign(dot_kid_input.as_bytes()).to_bytes());
    let dot_kid_tok = format!("{dot_kid_input}.{dot_kid_sig}");
    assert_eq!(
        verifier.verify_jwt(&dot_kid_tok, &policy, None).await,
        Err(AuthError::Jwt(JwtError::UnsafeKid))
    );
}

#[test]
fn jwt_signers_reject_unsafe_kid_values() {
    let hs_key = Hs256Key::new(*b"0123456789abcdef0123456789abcdef");
    let ed_key = SigningKey::from_bytes(&[0x7B; 32]);
    let claims = sample_jwt_claims();

    for unsafe_kid in [
        "",
        ".",
        "..",
        "../etc/passwd",
        "dir/key",
        "key\0null",
        "bad kid",
    ] {
        assert_eq!(
            sign_jwt_hs256_with_kid(&hs_key, unsafe_kid, &claims).unwrap_err(),
            JwtError::UnsafeKid,
            "HS256 signer must reject unsafe kid {unsafe_kid:?}"
        );
        assert_eq!(
            sign_jwt_eddsa_with_kid(&ed_key, unsafe_kid, &claims).unwrap_err(),
            JwtError::UnsafeKid,
            "EdDSA signer must reject unsafe kid {unsafe_kid:?}"
        );
    }
}

#[test]
fn oidc_validates_subject_non_empty_ascii_and_max_255_bytes() {
    let now = 1_700_000_100;
    let policy = OidcValidationPolicy::strict(
        "state-sub",
        "nonce-sub",
        "https://idp.example.test",
        "client-web",
        now,
        5,
        900,
    )
    .unwrap();
    let base_claims = OidcIdClaims {
        sub: "user-sub-123".to_string(),
        iss: "https://idp.example.test".to_string(),
        aud: Audience::Single("client-web".to_string()),
        azp: None,
        nonce: "nonce-sub".to_string(),
        iat: now,
        exp: now + 60,
        nbf: None,
    };

    for empty_sub in ["", "   ", "\t\n "] {
        let claims = OidcIdClaims {
            sub: empty_sub.to_string(),
            ..base_claims.clone()
        };
        assert_eq!(
            validate_oidc_claims("state-sub", &claims, &policy),
            Err(OidcError::EmptySubject),
            "empty/whitespace sub {empty_sub:?} must be rejected"
        );
    }

    let max_valid_claims = OidcIdClaims {
        sub: "a".repeat(255),
        ..base_claims.clone()
    };
    assert_eq!(
        validate_oidc_claims("state-sub", &max_valid_claims, &policy),
        Ok(())
    );

    let too_long_claims = OidcIdClaims {
        sub: "a".repeat(256),
        ..base_claims.clone()
    };
    assert_eq!(
        validate_oidc_claims("state-sub", &too_long_claims, &policy),
        Err(OidcError::InvalidSubject)
    );

    for non_ascii_sub in ["user-مستخدم", "user-é"] {
        let claims = OidcIdClaims {
            sub: non_ascii_sub.to_string(),
            ..base_claims.clone()
        };
        assert_eq!(
            validate_oidc_claims("state-sub", &claims, &policy),
            Err(OidcError::InvalidSubject),
            "non-ASCII sub {non_ascii_sub:?} must be rejected"
        );
    }
}
