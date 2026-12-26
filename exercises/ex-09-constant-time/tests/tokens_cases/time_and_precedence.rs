use ex_09_constant_time::{
    DEFAULT_MAX_TOKEN_AGE_SECS, JwtAudienceView, JwtClaimsView, JwtPolicy, MAX_LEEWAY_SECS,
    TokenValidationError, validate_jwt_claims,
};

use super::super::{default_claims, default_policy};

#[test]
fn validate_jwt_claims_enforces_leeway_and_time_windows() {
    check_leeway_ceiling_and_zero_leeway();
    check_invalid_time_windows();
    check_invalid_iat_and_window_precedence();
}

fn check_leeway_ceiling_and_zero_leeway() {
    let policy = default_policy();
    let ok_claims = default_claims();

    // الحد الأقصى المسموح به لهامش السماح (30 ثانية) مقبول، بينما 31 ثانية تُرفض قبل حساب exp/nbf
    let max_leeway_policy = JwtPolicy {
        leeway_secs: MAX_LEEWAY_SECS,
        ..policy
    };
    assert_eq!(validate_jwt_claims(&ok_claims, &max_leeway_policy), Ok(()));

    let excessive_leeway_policy = JwtPolicy {
        leeway_secs: MAX_LEEWAY_SECS + 1,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(&ok_claims, &excessive_leeway_policy),
        Err(TokenValidationError::ExcessiveLeeway)
    );
    // حتى لو كان الرمز منتهيًا ضمن 31 ثانية، يجب رفض السياسة بـ ExcessiveLeeway لا قبوله
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 1_970,
                ..ok_claims
            },
            &excessive_leeway_policy
        ),
        Err(TokenValidationError::ExcessiveLeeway)
    );

    // حدود دقيقة عند leeway_secs == 0 (دون أي هامش انحراف ساعة)
    let zero_leeway_policy = JwtPolicy {
        leeway_secs: 0,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_000,
                nbf: Some(1_950),
                iat: Some(1_950),
                ..ok_claims
            },
            &zero_leeway_policy
        ),
        Err(TokenValidationError::TokenExpired)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_001,
                nbf: Some(2_000),
                iat: Some(2_000),
                ..ok_claims
            },
            &zero_leeway_policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_100,
                nbf: Some(2_001),
                iat: Some(2_000),
                ..ok_claims
            },
            &zero_leeway_policy
        ),
        Err(TokenValidationError::TokenNotYetValid)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_100,
                nbf: Some(1_950),
                iat: Some(2_001),
                ..ok_claims
            },
            &zero_leeway_policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );
}

fn check_invalid_time_windows() {
    let policy = default_policy();
    let ok_claims = default_claims();

    // رفض نافذة معكوسة (nbf > exp) حتى لو وقع كلاهما داخل هامش 2 * leeway
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 1_971,
                nbf: Some(2_030),
                iat: Some(1_900),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidTimeWindow)
    );

    // رفض النوافذ الفارغة (exp == nbf)، بما في ذلك عند u64::MAX
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_000,
                nbf: Some(2_000),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidTimeWindow)
    );

    let near_max_policy = JwtPolicy {
        now_unix: u64::MAX - 10,
        leeway_secs: 30,
        ..policy
    };
    let max_now_policy = JwtPolicy {
        now_unix: u64::MAX,
        leeway_secs: 30,
        ..policy
    };
    for max_policy in [&near_max_policy, &max_now_policy] {
        assert_eq!(
            validate_jwt_claims(
                &JwtClaimsView {
                    exp: u64::MAX,
                    nbf: Some(u64::MAX),
                    iat: None,
                    ..ok_claims
                },
                max_policy
            ),
            Err(TokenValidationError::InvalidTimeWindow)
        );
    }
}

fn check_invalid_iat_and_window_precedence() {
    let policy = default_policy();
    let ok_claims = default_claims();

    // قبول iat عند الحد الدقيق (now_unix + leeway_secs) ورفضه بعده بثانية واحدة
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(2_030),
                ..ok_claims
            },
            &policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(2_031),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );

    // رفض iat >= exp سواء تجاوز now_unix + leeway_secs أم كان ضمنه
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_100,
                iat: Some(2_100),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_010,
                iat: Some(2_010),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_010,
                iat: Some(2_020),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );

    // أولوية الأخطاء: ExcessiveLeeway قبل InvalidTimeWindow
    let excessive_leeway_policy = JwtPolicy {
        leeway_secs: MAX_LEEWAY_SECS + 1,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 1_971,
                nbf: Some(2_030),
                ..ok_claims
            },
            &excessive_leeway_policy
        ),
        Err(TokenValidationError::ExcessiveLeeway)
    );

    // أولوية الأخطاء: InvalidTimeWindow قبل InvalidIssuedAt و TokenExpired و TokenNotYetValid
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 1_971,
                nbf: Some(2_030),
                iat: Some(2_031),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidTimeWindow)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 1_900,
                nbf: Some(1_950),
                iat: Some(1_800),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidTimeWindow)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 2_050,
                nbf: Some(2_060),
                iat: Some(1_950),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidTimeWindow)
    );
}

#[test]
fn validate_jwt_claims_enforces_max_token_age_and_error_precedence() {
    check_max_token_age_bounds();
    check_full_error_precedence_chain();
}

fn check_max_token_age_bounds() {
    assert_eq!(DEFAULT_MAX_TOKEN_AGE_SECS, 3_600);

    let policy = default_policy();
    let base_claims = default_claims();

    // مع iat: Some(_): قبول الحد الدقيق exp - iat == max_token_age_secs ورفض الزيادة بثانية واحدة
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(1_950),
                exp: 1_950 + DEFAULT_MAX_TOKEN_AGE_SECS,
                ..base_claims
            },
            &policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(1_950),
                exp: 1_950 + DEFAULT_MAX_TOKEN_AGE_SECS + 1,
                ..base_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenLifetimeExceeded)
    );

    // مع iat: Some(_): قبول الحد الدقيق now_unix - iat == max_token_age_secs ورفض تجاوز عمر الرمز
    let short_age_policy = JwtPolicy {
        now_unix: 2_000,
        leeway_secs: 30,
        max_token_age_secs: 100,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(1_900),
                nbf: Some(1_900),
                exp: 2_000,
                ..base_claims
            },
            &short_age_policy
        ),
        Ok(())
    );
    // exp - iat == 100 (ضمن السقف) و exp + leeway > now (غير منتهٍ)، لكن now_unix - iat == 101 > 100
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(1_899),
                nbf: Some(1_899),
                exp: 1_999,
                ..base_claims
            },
            &short_age_policy
        ),
        Err(TokenValidationError::TokenLifetimeExceeded)
    );

    // مع iat: None: قبول الحد الدقيق exp - now_unix == max_token_age_secs ورفض الزيادة بثانية أو u64::MAX
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: None,
                nbf: None,
                exp: 2_000 + DEFAULT_MAX_TOKEN_AGE_SECS,
                ..base_claims
            },
            &policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: None,
                nbf: None,
                exp: 2_000 + DEFAULT_MAX_TOKEN_AGE_SECS + 1,
                ..base_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenLifetimeExceeded)
    );
    // مع iat: None ضمن هامش السماح (exp < now_unix و exp + leeway > now_unix): فرض saturating_sub دون طرح سالب
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: None,
                nbf: None,
                exp: 1_971,
                ..base_claims
            },
            &policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: None,
                nbf: None,
                exp: u64::MAX,
                ..base_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenLifetimeExceeded)
    );
}

fn check_full_error_precedence_chain() {
    let policy = default_policy();
    let base_claims = default_claims();
    let short_age_policy = JwtPolicy {
        now_unix: 2_000,
        leeway_secs: 30,
        max_token_age_secs: 100,
        ..policy
    };

    // أولوية الأخطاء: TokenExpired و TokenNotYetValid و InvalidIssuedAt قبل TokenLifetimeExceeded
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(1_000),
                nbf: None,
                exp: 1_970,
                ..base_claims
            },
            &short_age_policy
        ),
        Err(TokenValidationError::TokenExpired)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(1_950),
                nbf: Some(2_031),
                exp: 10_000,
                ..base_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenNotYetValid)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: Some(2_031),
                nbf: None,
                exp: 10_000,
                ..base_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );

    // أولوية الأخطاء متعددة الأعطال عبر سلسلة التحقق الكاملة:
    // ExcessiveLeeway -> InvalidIssuer -> InvalidAudience -> InvalidTimeWindow -> InvalidIssuedAt -> TokenExpired
    let excessive_leeway_policy = JwtPolicy {
        leeway_secs: MAX_LEEWAY_SECS + 1,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://evil.example",
                aud: JwtAudienceView::Single("other-api"),
                exp: 1_900,
                nbf: Some(2_100),
                iat: Some(2_200),
            },
            &excessive_leeway_policy
        ),
        Err(TokenValidationError::ExcessiveLeeway)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://evil.example",
                aud: JwtAudienceView::Single("other-api"),
                exp: 1_900,
                nbf: Some(2_100),
                iat: Some(2_200),
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuer)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://idp.internal",
                aud: JwtAudienceView::Single("other-api"),
                exp: 1_900,
                nbf: Some(2_100),
                iat: Some(2_200),
            },
            &policy
        ),
        Err(TokenValidationError::InvalidAudience)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://idp.internal",
                aud: JwtAudienceView::Single("orders-api"),
                exp: 1_900,
                nbf: Some(2_100),
                iat: Some(2_200),
            },
            &policy
        ),
        Err(TokenValidationError::InvalidTimeWindow)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://idp.internal",
                aud: JwtAudienceView::Single("orders-api"),
                exp: 1_970,
                nbf: Some(1_900),
                iat: Some(1_970),
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://idp.internal",
                aud: JwtAudienceView::Single("orders-api"),
                exp: 2_200,
                nbf: Some(2_031),
                iat: Some(2_031),
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuedAt)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://idp.internal",
                aud: JwtAudienceView::Single("orders-api"),
                exp: 1_970,
                nbf: Some(1_000),
                iat: Some(1_000),
            },
            &short_age_policy
        ),
        Err(TokenValidationError::TokenExpired)
    );
}
