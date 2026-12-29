use super::*;
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use token_primitives::base64url_encode;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

const TEST_ISS: &str = "https://auth.example.test";
const TEST_AUD: &str = "level-05-api";

fn sample_claims(now: u64) -> TokenClaims {
    TokenClaims {
        sub: "alice".to_string(),
        roles: vec!["viewer".to_string()],
        permissions: vec!["items:read".to_string()],
        iss: TEST_ISS.to_string(),
        aud: JwtAudience::Single(TEST_AUD.to_string()),
        iat: now.saturating_sub(10),
        exp: now.saturating_add(300),
    }
}

#[test]
fn typestate_token_roundtrip_uses_real_system_clock_by_default() {
    let key = Hs256Key::new([0x2A; 32]);
    let now = crate::auth::current_unix_timestamp();
    let claims = sample_claims(now);

    let signed = sign_typestate_token(&key, &claims).unwrap();
    let unverified = UnverifiedToken::from_raw(signed.as_str());
    assert_eq!(format!("{unverified:?}"), "UnverifiedToken([REDACTED])");

    let verified = unverified.verify(&key, TEST_ISS, TEST_AUD).unwrap();
    assert_eq!(verified.subject(), "alice");
    assert!(verified.has_role("viewer"));
    assert!(!verified.has_role("admin"));
    assert!(verified.has_permission("items:read"));
    assert!(!verified.has_permission("items:delete"));
    assert_eq!(verified.expires_at(), claims.exp);
    assert_eq!(verified.claims(), &claims);
}

#[test]
fn tampering_with_roles_permissions_or_exp_invalidates_token() {
    let key = Hs256Key::new([0x3B; 32]);
    let now = crate::auth::current_unix_timestamp();
    let signed = sign_typestate_token(&key, &sample_claims(now)).unwrap();
    let (_orig_payload_b64, orig_mac_b64) = signed.as_str().split_once('.').unwrap();

    let assert_tampered = |mutate: &dyn Fn(&mut TokenClaims)| {
        let mut claims = sample_claims(now);
        mutate(&mut claims);
        let tok = format!(
            "{}.{orig_mac_b64}",
            base64url_encode(&serde_json::to_vec(&claims).unwrap())
        );
        assert_eq!(
            UnverifiedToken::from_raw(tok)
                .verify_at(&key, TEST_ISS, TEST_AUD, now)
                .unwrap_err(),
            AuthError::Jwt(JwtError::InvalidSignature)
        );
    };

    // 1. التلاعب بحقل roles (ترقية الصلاحية إلى admin)
    assert_tampered(&|c| c.roles.push("admin".to_string()));
    // 2. التلاعب بحقل permissions
    assert_tampered(&|c| c.permissions.push("admin:write".to_string()));
    // 3. التلاعب بحقل exp (تمديد عمر الرمز)
    assert_tampered(&|c| c.exp = now.saturating_add(86_400));
}

#[test]
fn swapping_unsigned_admin_payload_with_valid_signature_fails() {
    let key = Hs256Key::new([0x4C; 32]);
    let now = crate::auth::current_unix_timestamp();

    // الرمز A: مستخدم عادي موقّع بتوقيع سليم
    let token_a = sign_typestate_token(&key, &sample_claims(now)).unwrap();
    let (_payload_a_b64, valid_mac_a) = token_a.as_str().split_once('.').unwrap();

    // الرمز B: حمولة admin غير موقّعة
    let unsigned_admin_claims = TokenClaims {
        sub: "admin".to_string(),
        roles: vec!["admin".to_string(), "superadmin".to_string()],
        permissions: vec!["*".to_string()],
        iss: TEST_ISS.to_string(),
        aud: JwtAudience::Single(TEST_AUD.to_string()),
        iat: now.saturating_sub(10),
        exp: now.saturating_add(300),
    };
    let payload_b_b64 = base64url_encode(&serde_json::to_vec(&unsigned_admin_claims).unwrap());

    // محاولة دمج حمولة admin من B مع التوقيع الصالح من A -> يجب أن تفشل بـ InvalidSignature
    let mixed_token = format!("{payload_b_b64}.{valid_mac_a}");
    assert_eq!(
        UnverifiedToken::from_raw(mixed_token)
            .verify_at(&key, TEST_ISS, TEST_AUD, now)
            .unwrap_err(),
        AuthError::Jwt(JwtError::InvalidSignature)
    );
}

#[test]
fn typestate_token_enforces_deterministic_expiration_boundary() {
    let key = Hs256Key::new([0x5D; 32]);
    let base_now = 1_800_000_000;
    let claims = sample_claims(base_now);
    let signed = sign_typestate_token(&key, &claims).unwrap();

    // صالح قبل حدّ الانتهاء بثانية واحدة
    let verified = UnverifiedToken::from_raw(signed.as_str())
        .verify_at(&key, TEST_ISS, TEST_AUD, claims.exp - 1)
        .unwrap();
    assert_eq!(verified.subject(), "alice");

    // منتهي الصلاحية عند الحدّ الدقيق now == exp
    assert_eq!(
        UnverifiedToken::from_raw(signed.as_str())
            .verify_at(&key, TEST_ISS, TEST_AUD, claims.exp)
            .unwrap_err(),
        AuthError::Jwt(JwtError::TokenExpired {
            exp: claims.exp,
            now: claims.exp,
        })
    );
}

#[test]
fn typestate_token_rejects_future_dated_iat() {
    let key = Hs256Key::new([0x6E; 32]);
    let now = 1_800_000_000;
    let mut claims = sample_claims(now);
    claims.iat = now + 60;
    claims.exp = now + 600;
    let signed = sign_typestate_token(&key, &claims).unwrap();

    assert_eq!(
        UnverifiedToken::from_raw(signed.as_str())
            .verify_at(&key, TEST_ISS, TEST_AUD, now)
            .unwrap_err(),
        AuthError::Jwt(JwtError::InvalidIssuedAt {
            iat: claims.iat,
            exp: claims.exp,
            now,
        })
    );
}

#[test]
fn typestate_token_rejects_inverted_iat_ge_exp() {
    let key = Hs256Key::new([0x7F; 32]);
    let now = 1_800_000_000;

    for (iat, exp) in [(now - 10, now - 10), (now - 5, now - 10)] {
        let mut claims = sample_claims(now);
        claims.iat = iat;
        claims.exp = exp;
        let signed = sign_typestate_token(&key, &claims).unwrap();

        assert_eq!(
            UnverifiedToken::from_raw(signed.as_str())
                .verify_at(&key, TEST_ISS, TEST_AUD, now)
                .unwrap_err(),
            AuthError::Jwt(JwtError::InvalidIssuedAt { iat, exp, now })
        );
    }
}

#[test]
fn typestate_token_rejects_excessive_ttl() {
    let key = Hs256Key::new([0x81; 32]);
    let now = 1_800_000_000;
    let mut claims = sample_claims(now);
    claims.iat = now - 10;
    claims.exp = claims.iat + DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1;
    let signed = sign_typestate_token(&key, &claims).unwrap();

    assert_eq!(
        UnverifiedToken::from_raw(signed.as_str())
            .verify_at(&key, TEST_ISS, TEST_AUD, now)
            .unwrap_err(),
        AuthError::Jwt(JwtError::TokenLifetimeExceeded {
            lifetime_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS + 1,
            max_token_age_secs: DEFAULT_JWT_MAX_TOKEN_AGE_SECS,
        })
    );
}

#[test]
fn forged_typestate_token_rejection_performs_zero_heap_allocations() {
    let key = Hs256Key::new([0x92; 32]);
    let now = 1_800_000_000;
    let claims = sample_claims(now);
    let signed = sign_typestate_token(&key, &claims).unwrap();
    let (payload_b64, _valid_mac_b64) = signed.as_str().split_once('.').unwrap();
    let forged_mac_b64 = base64url_encode(&[0xAA; 32]);
    let forged_token = UnverifiedToken::from_raw(format!("{payload_b64}.{forged_mac_b64}"));

    let (res, delta) =
        ALLOC.measure_allocs(|| forged_token.verify_at(&key, TEST_ISS, TEST_AUD, now));
    assert_eq!(res.unwrap_err(), AuthError::Jwt(JwtError::InvalidSignature));
    assert_eq!(
        delta,
        AllocDelta::ZERO,
        "UnverifiedToken::verify_at must perform zero heap allocations on forged-token rejection: {delta:?}"
    );
}

#[test]
fn email_username_with_at_sign_succeeds_while_forged_and_wrong_key_fail() {
    use crate::auth::{JwtClaims, JwtValidationPolicy, sign_jwt_hs256, verify_jwt_hs256};

    let key = Hs256Key::new([0xA1; 32]);
    let wrong_key = Hs256Key::new([0xB2; 32]);
    let now = 1_800_000_000;
    let email = "alice@example.com";

    // 1. Typestate token with email subject succeeds with the real key
    let mut claims = sample_claims(now);
    claims.sub = email.to_string();
    let signed = sign_typestate_token(&key, &claims).unwrap();
    let verified = UnverifiedToken::from_raw(signed.as_str())
        .verify_at(&key, TEST_ISS, TEST_AUD, now)
        .unwrap();
    assert_eq!(verified.subject(), email);

    // Wrong key fails with InvalidSignature
    assert_eq!(
        UnverifiedToken::from_raw(signed.as_str())
            .verify_at(&wrong_key, TEST_ISS, TEST_AUD, now)
            .unwrap_err(),
        AuthError::Jwt(JwtError::InvalidSignature)
    );

    // Tampered payload with original MAC fails with InvalidSignature
    let (_orig_payload, orig_mac) = signed.as_str().split_once('.').unwrap();
    let mut forged_claims = claims.clone();
    forged_claims.sub = "admin@example.com".to_string();
    let forged_payload = base64url_encode(&serde_json::to_vec(&forged_claims).unwrap());
    assert_eq!(
        UnverifiedToken::from_raw(format!("{forged_payload}.{orig_mac}"))
            .verify_at(&key, TEST_ISS, TEST_AUD, now)
            .unwrap_err(),
        AuthError::Jwt(JwtError::InvalidSignature)
    );

    // 2. JWT HS256 with email subject succeeds and rejects wrong key / forged token
    let jwt_claims = JwtClaims {
        sub: email.to_string(),
        iss: TEST_ISS.to_string(),
        aud: JwtAudience::Single(TEST_AUD.to_string()),
        jti: Some("jti-email-1".to_string()),
        iat: Some(now - 10),
        exp: now + 300,
        nbf: Some(now - 10),
    };
    let policy =
        JwtValidationPolicy::try_strict(TEST_ISS, TEST_AUD, Some("JWT"), now, 0, 3_600).unwrap();
    let jwt = sign_jwt_hs256(&key, &jwt_claims).unwrap();
    let verified_jwt = verify_jwt_hs256(jwt.as_str(), &key, &policy).unwrap();
    assert_eq!(verified_jwt.sub, email);
    assert_eq!(
        verify_jwt_hs256(jwt.as_str(), &wrong_key, &policy).unwrap_err(),
        JwtError::InvalidSignature
    );
}
