#![forbid(unsafe_code)]

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use level_05_web_db::auth::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use token_primitives::{JwtError, PrimitiveError};

fn sample_jwt_claims() -> JwtClaims {
    JwtClaims {
        sub: "user-42".to_string(),
        iss: "https://auth.example.test".to_string(),
        aud: Audience::Single("level-05-api".to_string()),
        jti: Some("jti-001".to_string()),
        iat: Some(1_700_000_000),
        exp: 1_700_000_900,
        nbf: Some(1_700_000_000),
    }
}

fn sample_jwt_policy(now_unix: u64) -> JwtValidationPolicy<'static> {
    JwtValidationPolicy::strict(
        "https://auth.example.test",
        "level-05-api",
        Some("JWT"),
        now_unix,
        0,
        Some(3_600),
    )
}

struct ManualClock {
    base: Instant,
    offset_secs: std::sync::atomic::AtomicU64,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            offset_secs: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn advance_secs(&self, secs: u64) {
        self.offset_secs
            .fetch_add(secs, std::sync::atomic::Ordering::SeqCst);
    }
}

impl MonotonicClock for ManualClock {
    fn now(&self) -> Instant {
        let secs = self.offset_secs.load(std::sync::atomic::Ordering::SeqCst);
        self.base + Duration::from_secs(secs)
    }
}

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
    let wrong_iss_policy = policy.with_expected_iss("https://other.example.test");
    assert!(matches!(
        verify_jwt_hs256(token.as_str(), &key, &wrong_iss_policy),
        Err(JwtError::InvalidIssuer { .. })
    ));

    let wrong_aud_policy = policy.with_expected_aud("other-api");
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
    assert!(!list.is_revoked("jti-1"));

    list.revoke("jti-1");
    assert_eq!(list.len(), 1);
    assert!(list.is_revoked("jti-1"));
    assert!(!list.is_revoked("jti-2"));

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
    revocations.revoke_until(jti, claims.exp);
    revocations.revoke_until("jti-short-lived", 1_700_000_150);
    revocations.revoke("jti-permanent");
    assert_eq!(revocations.len(), 3);
    assert_eq!(
        verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &revocations),
        Err(AuthError::Revocation(RevocationError::TokenRevoked(
            jti.into()
        )))
    );

    // 4. تقليم القيود المنتهية يحافظ على القيود طوال نافذة هامش الساعة (30 ثانية افتراضيًا)
    //    ويزيلها فور انقضاء `expires_at_unix + DEFAULT_JWT_MAX_LEEWAY_SECS`
    assert_eq!(revocations.prune_expired(1_700_000_150), 0);
    assert_eq!(
        revocations.prune_expired(1_700_000_150 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
        0
    );
    assert_eq!(
        revocations.prune_expired(1_700_000_150 + DEFAULT_JWT_MAX_LEEWAY_SECS),
        1
    );
    assert!(!revocations.is_revoked("jti-short-lived"));
    assert!(revocations.is_revoked_at(jti, 1_700_000_150));
    assert!(revocations.is_revoked_at("jti-permanent", 9_999_999_999));

    // لا يُقلَّم قيد claims.jti عند claims.exp وحده بل بعد انتهاء نافذة الـ leeway الكاملة
    assert_eq!(revocations.prune_expired(claims.exp), 0);
    assert_eq!(
        revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS),
        1
    );
    assert_eq!(revocations.len(), 1);
    assert!(revocations.is_revoked("jti-permanent"));
}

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
    revocations.revoke_until(jti, claims.exp);

    // تقليم عند claims.exp أو قبل نهاية نافذة الـ leeway بثانية لا يحذف القيد
    assert_eq!(revocations.prune_expired(claims.exp), 0);
    assert_eq!(
        revocations.prune_expired(claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
        0
    );

    // طوال [claims.exp, claims.exp + 30) يظل الرمز الملغى مرفوضًا بـ TokenRevoked
    for now in [claims.exp, claims.exp + DEFAULT_JWT_MAX_LEEWAY_SECS - 1] {
        let policy = sample_jwt_policy(now)
            .with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS);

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
        .with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS);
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
        1
    );
    assert!(revocations.is_empty());
}

#[tokio::test]
async fn custom_revocation_store_with_raw_exp_still_rejects_during_leeway_via_lookback() {
    struct RawExpStore {
        entries: HashMap<String, u64>,
    }

    impl RevocationStore for RawExpStore {
        fn is_revoked_at(&self, jti: &str, now_unix: u64) -> bool {
            self.entries.get(jti).is_some_and(|&exp| now_unix < exp)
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
            .with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS);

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
        .with_separate_leeways(DEFAULT_JWT_MAX_LEEWAY_SECS, DEFAULT_JWT_MAX_LEEWAY_SECS);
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
    zero.revoke_until("jti-zero", 1_000);
    assert_eq!(zero.prune_expired(999), 0);
    assert_eq!(zero.prune_expired(1_000), 1);

    assert_eq!(
        RevocationList::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS + 1).unwrap_err(),
        RevocationError::InvalidLeeway(JwtError::ExcessiveLeeway {
            leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS + 1,
            max_leeway_secs: DEFAULT_JWT_MAX_LEEWAY_SECS,
        })
    );

    let bounded = RevocationList::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS).unwrap();
    bounded.revoke_until("jti-max", u64::MAX - 5);
    assert!(bounded.is_revoked_at("jti-max", u64::MAX - 1));
    assert_eq!(bounded.prune_expired(u64::MAX - 1), 0);
    assert_eq!(bounded.prune_expired(u64::MAX), 1);
}

#[tokio::test]
async fn verifier_fails_closed_when_revocation_store_leeway_is_shorter_than_policy() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SpyRevocationStore {
        leeway_secs: u64,
        lookup_calls: AtomicUsize,
    }

    impl RevocationStore for SpyRevocationStore {
        fn is_revoked_at(&self, _jti: &str, _now_unix: u64) -> bool {
            self.lookup_calls.fetch_add(1, Ordering::SeqCst);
            false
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
    zero_store.revoke_until(claims.jti.as_deref().unwrap(), claims.exp);
    assert_eq!(zero_store.prune_expired(claims.exp), 1);

    let leeway_policy = sample_jwt_policy(claims.exp + 10).with_separate_leeways(30, 30);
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
    let active_policy = sample_jwt_policy(1_700_000_100).with_separate_leeways(10, 10);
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
    let active_policy = sample_jwt_policy(1_700_000_100).with_separate_leeways(5, 5);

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

    // إلغاء الرمز ثم التقليم عند exp لا يزيل القيد قبل exp + 5، فيظل مرفوضًا أثناء نافذة الـ leeway
    let jti = claims.jti.as_deref().unwrap();
    exact_store.revoke_until(jti, claims.exp);
    assert_eq!(exact_store.prune_expired(claims.exp), 0);
    let leeway_policy = sample_jwt_policy(claims.exp + 4).with_separate_leeways(5, 5);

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

struct MockJwksProvider {
    fetch_count: std::sync::atomic::AtomicUsize,
    next_keys: std::sync::Mutex<Vec<(VerifyingKey, String)>>,
}

impl MockJwksProvider {
    fn new(keys: Vec<(VerifyingKey, String)>) -> Self {
        Self {
            fetch_count: std::sync::atomic::AtomicUsize::new(0),
            next_keys: std::sync::Mutex::new(keys),
        }
    }

    fn set_keys(&self, keys: Vec<(VerifyingKey, String)>) {
        *self.next_keys.lock().unwrap() = keys;
    }

    fn fetch_count(&self) -> usize {
        self.fetch_count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl JwksProvider for MockJwksProvider {
    async fn fetch_jwks(&self) -> Result<Vec<JwkEntry>, JwksError> {
        self.fetch_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let entries = self
            .next_keys
            .lock()
            .unwrap()
            .iter()
            .map(|(vk, kid)| JwkEntry::try_ed25519(kid.clone(), *vk))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(entries)
    }
}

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

    // 1. kid موجود في الكاش ينجح دون استدعاء upstream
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

    // 1. رمز HS256 بـ kid مجهول يُرفض مبكرًا قبل البحث في الكاش أو جلب JWKS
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

    // 2. رمز RS256 بـ kid مجهول يُرفض مبكرًا قبل البحث في الكاش أو جلب JWKS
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

    // مهمتان متزامنتان تطلبان المفتاح المدوَّر kid-v2 غير الموجود بعد في الكاش.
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
    revocations.revoke_until(&jti, claims.exp);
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
    let policy = sample_jwt_policy(1_700_000_100).with_expected_aud("api-b");
    assert_eq!(
        verify_jwt_hs256(token.as_str(), &key, &policy),
        Ok(claims.clone())
    );

    let wrong_aud_policy = policy.with_expected_aud("api-c");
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

        // الكاش الصالح يظل فعّالًا بعد كل فشل أو حمولة مشوَّهة.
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
    let policy = sample_jwt_policy(now).with_separate_leeways(5, 5);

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

    // JWKS مع AllowList يرفض `alg: none` و `kid: "."` قبل البحث في الكاش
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

    // تحديث JWKS يحوي `kid` غير آمن (".") إلى جانب مفتاح صالح يُرفض بالكامل ولا يمسح الكاش الصالح.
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
    revocations.revoke_until("jti-1", 1_000);
    revocations.revoke_until("jti-2", 1_100);
    assert!(!revocations.is_saturated());
    assert!(!revocations.is_revoked_at("jti-unseen", 900));

    // Exceeding max_entries triggers fail-closed saturation so no revoked token can slip through.
    revocations.revoke_until("jti-3", 1_200);
    assert!(revocations.is_saturated());
    assert!(revocations.is_revoked("jti-unseen"));
    assert!(revocations.is_revoked_at("jti-unseen", 900));
}

fn sign_eddsa_with_custom_header(
    key: &SigningKey,
    header: &JwtHeader,
    claims: &JwtClaims,
) -> String {
    let header_b64 = token_primitives::base64url_encode(&serde_json::to_vec(header).unwrap());
    let claims_b64 = token_primitives::base64url_encode(&serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig_b64 =
        token_primitives::base64url_encode(&key.sign(signing_input.as_bytes()).to_bytes());
    format!("{signing_input}.{sig_b64}")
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
    let pinned_policy = sample_jwt_policy(1_700_000_100).with_pinned_kid("kid-v1");

    // 1. الرمز الموقّع بالمفتاح المثبّت ينجح.
    let tok_v1 = sign_jwt_eddsa_with_kid(&sk_v1, "kid-v1", &claims).unwrap();
    assert_eq!(
        verifier
            .verify_jwt(tok_v1.as_str(), &pinned_policy, None)
            .await,
        Ok(claims.clone())
    );

    // 2. رمز صالح موقّع بمفتاح آخر موجود في الكاش يُرفض بـ UnpinnedKeyId دون استدعاء المزوّد.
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
    let unsafe_pinned_policy = sample_jwt_policy(1_700_000_100).with_pinned_kid("../evil");
    assert_eq!(
        verifier
            .verify_jwt(&tok_unsafe, &unsafe_pinned_policy, None)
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
    list.revoke_until_at("jti-active", now + 200, now);
    // Revoking an already-expired jti must not saturate the list or reject valid_token.
    list.revoke_until_at("jti-already-expired", now - leeway, now);
    assert!(!list.is_saturated());
    assert!(verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &list).is_ok());

    // Overflow with a live jti -> temporarily saturates until watermark, rejecting valid_token.
    let overflow_exp = now + 100;
    list.revoke_until_at("jti-overflow", overflow_exp, now);
    assert!(list.is_saturated());
    assert!(verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &policy, &list).is_err());

    // Once now advances to overflow_exp + leeway, a subsequent revoke_until_at clears saturation.
    let after_watermark = overflow_exp + leeway;
    list.revoke_until_at("jti-active", after_watermark + 50, after_watermark);
    assert!(!list.is_saturated());
    let later_policy = sample_jwt_policy(after_watermark);
    assert!(
        verify_jwt_hs256_with_revocation(valid_token.as_str(), &key, &later_policy, &list).is_ok()
    );
}
