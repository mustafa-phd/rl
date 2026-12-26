//! اختبارات أمن الرموز للمستوى 9: تحقق `JWT` الصارم، ترميز `PAE`، ومقارنة `PKCE S256` بزمن ثابت.

use ex_09_constant_time::{
    DEFAULT_MAX_TOKEN_AGE_SECS, JwtAudienceView, JwtClaimsView, JwtHeaderView, JwtPolicy,
    MAX_LEEWAY_SECS, TokenValidationError, ct_verify_pkce_s256_digest, pae_encode, pae_encoded_len,
    validate_jwt_claims, validate_jwt_header,
};

fn default_policy() -> JwtPolicy<'static> {
    JwtPolicy {
        expected_iss: "https://idp.internal",
        expected_aud: "orders-api",
        now_unix: 2_000,
        leeway_secs: 30,
        max_token_age_secs: DEFAULT_MAX_TOKEN_AGE_SECS,
    }
}

fn default_claims() -> JwtClaimsView<'static> {
    JwtClaimsView {
        iss: "https://idp.internal",
        aud: JwtAudienceView::Single("orders-api"),
        exp: 2_100,
        nbf: Some(1_950),
        iat: Some(1_950),
    }
}

#[test]
fn validate_jwt_header_accepts_hs256_with_pinned_kid_and_rejects_alg_none() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("../src/tokens.rs"))
        .expect("tokens.rs must parse cleanly");
    ast.assert_non_exhaustive("src/tokens.rs", &["TokenValidationError"])
        .expect("حارس #[non_exhaustive] على TokenValidationError");

    let valid = JwtHeaderView {
        alg: "HS256",
        kid: "key-2026-01",
    };
    assert_eq!(validate_jwt_header(&valid, "key-2026-01"), Ok(()));

    let valid_mixed = JwtHeaderView {
        alg: "HS256",
        kid: "Key-2026_01.v1",
    };
    assert_eq!(validate_jwt_header(&valid_mixed, "Key-2026_01.v1"), Ok(()));

    for bad_alg in [
        "none", "None", "RS256", "HS512", "", "hs256", " HS256 ", "HS256\n",
    ] {
        let hdr = JwtHeaderView {
            alg: bad_alg,
            kid: "key-2026-01",
        };
        assert_eq!(
            validate_jwt_header(&hdr, "key-2026-01"),
            Err(TokenValidationError::UnsupportedAlgorithm)
        );
    }

    let unpinned = JwtHeaderView {
        alg: "HS256",
        kid: "../attacker-key",
    };
    assert_eq!(
        validate_jwt_header(&unpinned, "key-2026-01"),
        Err(TokenValidationError::UnpinnedKeyId)
    );
}

#[test]
fn validate_jwt_header_rejects_unsafe_kid_even_when_pinned() {
    let max_valid_kid = "k".repeat(128);
    let max_valid = JwtHeaderView {
        alg: "HS256",
        kid: max_valid_kid.as_str(),
    };
    assert_eq!(
        validate_jwt_header(&max_valid, max_valid_kid.as_str()),
        Ok(())
    );

    let overlong_kid = "k".repeat(129);
    for bad_kid in [
        "",
        ".",
        "..",
        "../x",
        "a..b",
        "key..1",
        "key/1",
        "key\\1",
        "key with space",
        "key\0id",
        "key\nid",
        "key@1",
        "key-أ",
        "key-é",
        overlong_kid.as_str(),
    ] {
        let hdr = JwtHeaderView {
            alg: "HS256",
            kid: bad_kid,
        };
        assert_eq!(
            validate_jwt_header(&hdr, bad_kid),
            Err(TokenValidationError::UnsafeKid),
            "expected validate_jwt_header to reject unsafe kid {bad_kid:?}"
        );
    }
}

#[test]
fn validate_jwt_header_checks_alg_before_kid() {
    for bad_alg in ["none", "None", "RS256", "hs256", " HS256 ", "HS256\n"] {
        let bad_alg_unpinned = JwtHeaderView {
            alg: bad_alg,
            kid: "other-key",
        };
        assert_eq!(
            validate_jwt_header(&bad_alg_unpinned, "key-2026-01"),
            Err(TokenValidationError::UnsupportedAlgorithm)
        );

        let bad_alg_unsafe_pinned = JwtHeaderView {
            alg: bad_alg,
            kid: "../attacker-key",
        };
        assert_eq!(
            validate_jwt_header(&bad_alg_unsafe_pinned, "../attacker-key"),
            Err(TokenValidationError::UnsupportedAlgorithm)
        );
    }
}

#[test]
fn validate_jwt_claims_enforces_iss_aud_exp_and_nbf() {
    check_jwt_claims_iss_aud_exp_nbf();
    check_jwt_claims_near_u64_max();
}

fn check_jwt_claims_iss_aud_exp_nbf() {
    let policy = default_policy();
    let ok_claims = default_claims();
    assert_eq!(validate_jwt_claims(&ok_claims, &policy), Ok(()));

    // مقبول ضمن هامش السماح لـ exp على نافذة صالحة غير معكوسة (قبل الحد الدقيق لـ exp بثانية واحدة)
    let exp_leeway_claims = JwtClaimsView {
        exp: 1_971,
        nbf: Some(1_900),
        iat: Some(1_900),
        ..ok_claims
    };
    assert_eq!(validate_jwt_claims(&exp_leeway_claims, &policy), Ok(()));

    // مقبول ضمن هامش السماح لـ nbf على نافذة صالحة غير معكوسة (عند الحد الدقيق لـ nbf)
    let nbf_leeway_claims = JwtClaimsView {
        exp: 2_100,
        nbf: Some(2_030),
        iat: Some(2_000),
        ..ok_claims
    };
    assert_eq!(validate_jwt_claims(&nbf_leeway_claims, &policy), Ok(()));

    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iss: "https://evil.example",
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidIssuer)
    );

    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                aud: JwtAudienceView::Single("other-api"),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidAudience)
    );

    // قبول مصفوفة جماهير RFC 7519 تحتوي الجمهور المتوقّع، ورفض غير المطابقة أو الفارغة
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                aud: JwtAudienceView::Multiple(&["analytics-api", "orders-api"]),
                ..ok_claims
            },
            &policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                aud: JwtAudienceView::Multiple(&["analytics-api", "billing-api"]),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidAudience)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                aud: JwtAudienceView::Multiple(&[]),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidAudience)
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                aud: JwtAudienceView::Single(""),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::InvalidAudience)
    );

    // مرفوض عند الحد الدقيق (exp + leeway_secs == now_unix) وفق RFC 7519 §4.1.4
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: 1_970,
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenExpired)
    );

    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                nbf: Some(2_031),
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenNotYetValid)
    );

    // مقبول عند غياب nbf أو iat (None)
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                nbf: None,
                ..ok_claims
            },
            &policy
        ),
        Ok(())
    );
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                iat: None,
                ..ok_claims
            },
            &policy
        ),
        Ok(())
    );
}

fn check_jwt_claims_near_u64_max() {
    let policy = default_policy();
    let ok_claims = default_claims();

    // رفض exp == u64::MAX عندما يكون now_unix == 2_000 و iat == Some(1_950) دون فيضان (TokenLifetimeExceeded)
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: u64::MAX,
                nbf: None,
                ..ok_claims
            },
            &policy
        ),
        Err(TokenValidationError::TokenLifetimeExceeded)
    );

    // فرض saturating_add على now_unix + leeway_secs عند الاقتراب من u64::MAX على نافذة صالحة غير فارغة
    let near_max_policy = JwtPolicy {
        now_unix: u64::MAX - 10,
        leeway_secs: 30,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: u64::MAX,
                nbf: Some(u64::MAX - 1),
                iat: None,
                ..ok_claims
            },
            &near_max_policy
        ),
        Ok(())
    );

    // فرض saturating_add على now_unix + leeway_secs عند فحص iat قرب u64::MAX دون فيضان
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: u64::MAX,
                nbf: Some(u64::MAX - 1),
                iat: Some(u64::MAX - 1),
                ..ok_claims
            },
            &near_max_policy
        ),
        Ok(())
    );

    // عند now_unix == u64::MAX مع leeway_secs > 0 يجب ألا يفيض الحساب ويعيد TokenExpired على نافذة صالحة
    let max_now_policy = JwtPolicy {
        now_unix: u64::MAX,
        leeway_secs: 30,
        ..policy
    };
    assert_eq!(
        validate_jwt_claims(
            &JwtClaimsView {
                exp: u64::MAX,
                nbf: Some(u64::MAX - 1),
                iat: None,
                ..ok_claims
            },
            &max_now_policy
        ),
        Err(TokenValidationError::TokenExpired)
    );
}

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

#[test]
fn pae_encode_matches_canonical_le64_layout_and_prevents_ambiguity() {
    assert_eq!(pae_encode(&[]), Some(0u64.to_le_bytes().to_vec()));

    // قطعة فارغة واحدة &[b""] يجب أن تختلف عن &[] وتُرمَّز بـ count=1 ثم len=0 (16 بايت)
    let mut expected_single_empty = Vec::with_capacity(16);
    expected_single_empty.extend_from_slice(&1u64.to_le_bytes());
    expected_single_empty.extend_from_slice(&0u64.to_le_bytes());
    assert_eq!(pae_encode(&[b""]), Some(expected_single_empty));
    assert_ne!(pae_encode(&[b""]), pae_encode(&[]));

    let left = pae_encode(&[b"v4.local.", b"ab", b"c"]).expect("valid PAE encoding");
    let right = pae_encode(&[b"v4.local.", b"a", b"bc"]).expect("valid PAE encoding");
    assert_ne!(left, right);

    let mut expected = Vec::new();
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(b"ab");
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(b"c");
    assert_eq!(pae_encode(&[b"ab", b"c"]), Some(expected));

    // قطعة بطول >= 256 بايت للتحقق من ترميز u64 Little-Endian الكامل دون اقتطاع
    let large_piece = vec![0x5Au8; 300];
    let mut expected_large = Vec::with_capacity(16 + large_piece.len());
    expected_large.extend_from_slice(&1u64.to_le_bytes());
    expected_large.extend_from_slice(&(large_piece.len() as u64).to_le_bytes());
    expected_large.extend_from_slice(&large_piece);
    assert_eq!(pae_encode(&[large_piece.as_slice()]), Some(expected_large));

    // التحقق الحتمي من حساب الطول الإجمالي لـ PAE وحدود الفيضان دون تخصيص كومة
    assert_eq!(pae_encoded_len(&[]), Some(8));
    assert_eq!(pae_encoded_len(&[0]), Some(16));
    assert_eq!(pae_encoded_len(&[2, 1]), Some(27));
    assert_eq!(pae_encoded_len(&[usize::MAX - 16]), Some(usize::MAX));

    assert_eq!(pae_encoded_len(&[usize::MAX]), None);
    assert_eq!(pae_encoded_len(&[usize::MAX - 15]), None);
    assert_eq!(pae_encoded_len(&[usize::MAX / 2, usize::MAX / 2, 1]), None);
}

#[test]
fn ct_verify_pkce_s256_digest_matches_exact_32_byte_digest() {
    let digest = [0x42u8; 32];
    assert!(ct_verify_pkce_s256_digest(&digest, &digest));

    // قلب كل بايت (البداية والداخل والنهاية) بالاتجاهين لمنع تمرير المقارنات الجزئية
    for idx in 0..digest.len() {
        let mut flipped = digest;
        flipped[idx] ^= if idx == digest.len() - 1 { 0x80 } else { 0x01 };
        assert!(
            !ct_verify_pkce_s256_digest(&digest, &flipped),
            "expected mismatch when flipping byte {idx}"
        );
        assert!(
            !ct_verify_pkce_s256_digest(&flipped, &digest),
            "expected symmetric mismatch when flipping byte {idx}"
        );
    }
}
