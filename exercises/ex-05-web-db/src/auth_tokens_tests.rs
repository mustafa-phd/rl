use super::*;

#[test]
fn jwt_header_guard_pins_algorithm_and_rejects_alg_none() {
    let allowed_kids = ["k1", "k2"];
    assert_eq!(
        guard_jwt_header("HS256", "HS256", Some("k1"), &allowed_kids),
        Ok(())
    );
    for none_alg in ["none", "NoNe", " none ", "\tNONE\n"] {
        assert_eq!(
            guard_jwt_header(none_alg, "HS256", Some("k1"), &allowed_kids),
            Err(JwtHeaderError::AlgNoneRejected)
        );
    }
    assert_eq!(
        guard_jwt_header("RS256", "HS256", Some("k1"), &allowed_kids),
        Err(JwtHeaderError::AlgorithmMismatch)
    );
    assert_eq!(
        guard_jwt_header(" HS256 ", "HS256", Some("k1"), &allowed_kids),
        Err(JwtHeaderError::AlgorithmMismatch)
    );
    assert_eq!(
        guard_jwt_header("HS256", "HS256", None, &allowed_kids),
        Err(JwtHeaderError::InvalidKeyId)
    );
    assert_eq!(
        guard_jwt_header("HS256", "HS256", Some("k99"), &allowed_kids),
        Err(JwtHeaderError::InvalidKeyId)
    );
    // حتى لو أُدرج kid غير آمن في القائمة المسموحة، يجب رفضه بفشل مغلق عبر validate_safe_kid
    let poisoned_allowlist = ["k1", "", ".", "../etc/passwd", "bad kid"];
    for unsafe_kid in ["", ".", "../etc/passwd", "bad kid"] {
        assert_eq!(
            guard_jwt_header("HS256", "HS256", Some(unsafe_kid), &poisoned_allowlist),
            Err(JwtHeaderError::InvalidKeyId)
        );
    }
}

#[test]
fn refresh_token_store_rotates_revokes_and_detects_reuse() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<RefreshTokenStore>();

    let mut store = RefreshTokenStore::try_new().expect("RefreshTokenStore::try_new");
    store.issue_family("fam-1", "rt-1").unwrap();
    assert!(!store.is_revoked("rt-1"));

    // تدوير صالح من rt-1 إلى rt-2
    assert_eq!(store.rotate("rt-1", "rt-2"), Ok(()));

    // إعادة استخدام rt-1 القديم تُلغي العائلة fam-1 بالكامل
    assert_eq!(
        store.rotate("rt-1", "rt-evil"),
        Err(RotationError::TokenReuseDetected)
    );
    assert!(store.is_revoked("rt-2"));
    assert_eq!(store.rotate("rt-2", "rt-3"), Err(RotationError::Revoked));

    // الإلغاء الصريح لرمز منفرد
    store.issue_family("fam-2", "rt-10").unwrap();
    store.revoke_jti("rt-10").unwrap();
    assert!(store.is_revoked("rt-10"));
    assert_eq!(store.rotate("rt-10", "rt-11"), Err(RotationError::Revoked));
    assert_eq!(
        store.rotate("unknown-jti", "rt-12"),
        Err(RotationError::UnknownToken)
    );

    // السقف المحدود وفيض الساعة (ClockOverflow) وتقليم TTL
    let mut bounded = RefreshTokenStore::try_with_capacity(1).unwrap();
    bounded
        .issue_family_at("fam-a", "rt-a1", 1_000, 60)
        .unwrap();
    assert_eq!(
        bounded.issue_family_at("fam-b", "rt-b1", 1_010, 60),
        Err(RotationError::CapacityExceeded)
    );
    assert_eq!(
        bounded.issue_family_at("fam-ovf", "rt-ovf", u64::MAX - 5, 60),
        Err(RotationError::ClockOverflow)
    );
    assert_eq!(
        bounded.rotate_at("rt-a1", "rt-a2", u64::MAX - 5, 60),
        Err(RotationError::ClockOverflow)
    );
    assert!(bounded.prune_expired(1_060) >= 1);
}

#[test]
fn jti_revocation_store_rejects_empty_and_revoked_and_prunes_expired() {
    let mut store = JtiRevocationStore::try_new().expect("JtiRevocationStore::try_new");
    assert!(store.is_empty());
    assert_eq!(store.max_leeway_secs(), DEFAULT_JWT_MAX_LEEWAY_SECS);
    assert!(JtiRevocationStore::with_max_leeway(DEFAULT_JWT_MAX_LEEWAY_SECS + 1).is_none());

    // رمز غير ملغى ينجح
    assert_eq!(
        store.check_allowed("jti-ok", 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Ok(())
    );

    // jti فارغ أو مسافات يُرفض بفشل مغلق
    assert_eq!(
        store.check_allowed("", 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Err(JtiRevocationError::MissingJti)
    );
    assert_eq!(
        store.check_allowed("   ", 1_000, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Err(JtiRevocationError::MissingJti)
    );

    // فشل مغلق عند كون هامش المخزن أصغر من هامش السياسة (حتى لو كان jti فارغًا)
    let short_store = JtiRevocationStore::with_max_leeway(10).unwrap();
    assert_eq!(
        short_store.check_allowed("jti-ok", 1_000, 15),
        Err(JtiRevocationError::LeewayMismatch {
            store_leeway_secs: 10,
            policy_leeway_secs: 15,
        })
    );
    assert_eq!(
        short_store.check_allowed("", 1_000, 15),
        Err(JtiRevocationError::LeewayMismatch {
            store_leeway_secs: 10,
            policy_leeway_secs: 15,
        })
    );

    // إلغاء بـ TTL يحتفظ بالقيد طوال [exp, exp + 30) ولا يقلّمه عند exp وحده
    store.revoke_until("jti-1", 1_100).unwrap();
    store.revoke_until("jti-2", 1_500).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.check_allowed("jti-1", 1_050, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Err(JtiRevocationError::Revoked)
    );
    assert_eq!(
        store.check_allowed("jti-1", 1_100, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Err(JtiRevocationError::Revoked)
    );
    assert_eq!(
        store.check_allowed(
            "jti-1",
            1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(JtiRevocationError::Revoked)
    );
    // الإزاحة الخلفية (now_unix.saturating_sub(policy_leeway_secs)) تُبقي القيد غير المقلَّم مرفوضًا عند exp + leeway
    assert_eq!(
        store.check_allowed(
            "jti-1",
            1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(JtiRevocationError::Revoked)
    );

    assert_eq!(store.prune_expired(1_100), 0);
    assert_eq!(
        store.prune_expired(1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1),
        0
    );
    assert_eq!(store.prune_expired(1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS), 1);
    assert_eq!(store.len(), 1);
    assert_eq!(
        store.check_allowed(
            "jti-1",
            1_100 + DEFAULT_JWT_MAX_LEEWAY_SECS,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Ok(())
    );
    assert_eq!(
        store.check_allowed(
            "jti-2",
            1_500 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(JtiRevocationError::Revoked)
    );

    // رفض فيض الساعة بفشل مغلق (ClockOverflow) وامتلاء السعة (CapacityExceeded) وZeroizeOnDrop
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<JtiRevocationStore>();

    assert_eq!(
        store.revoke_until("jti-max", u64::MAX - 5),
        Err(JtiRevocationError::ClockOverflow)
    );
    let mut bounded = JtiRevocationStore::try_with_capacity(1).unwrap();
    bounded.revoke_until("jti-cap-1", 2_000).unwrap();
    assert_eq!(
        bounded.revoke_until("jti-cap-2", 2_000),
        Err(JtiRevocationError::CapacityExceeded)
    );
    assert_eq!(
        bounded.prune_expired(2_000 + DEFAULT_JWT_MAX_LEEWAY_SECS),
        1
    );
    assert!(bounded.is_empty());
}

#[test]
fn sealed_auth_token_transitions_affinely_and_preserves_send_sync() {
    use rl_test_utils::assert_send_sync;
    assert_send_sync::<AuthToken<Unverified>>();
    assert_send_sync::<AuthToken<Verified>>();
    assert_send_sync::<SignedAuthToken<Unverified>>();
    assert_send_sync::<SignedAuthToken<Verified>>();
    assert_eq!(std::mem::size_of::<Unverified>(), 0);
    assert_eq!(std::mem::size_of::<Verified>(), 0);

    let ast = ex_guard_kit::ParsedSource::parse(include_str!("auth_tokens.rs"))
        .expect("auth_tokens.rs must parse cleanly");
    assert!(
        ast.struct_all_fields_private("SignedAuthToken", &["claims", "mac", "_state"]),
        "يجب أن تبقى جميع حقول SignedAuthToken خاصة لمنع تزوير المطالبات أو تبديلها"
    );

    // ساعة اختبار حتمية محقونة صراحةً (لا نستخدم ساعة حقيقية ولا طابع 2023 ثابتًا)
    let injected_now_unix: u64 = 1_500;

    let mut store = JtiRevocationStore::try_new().expect("JtiRevocationStore::try_new");
    let verified = AuthToken::from_raw("alice", "jti-good")
        .verify(&store, injected_now_unix, DEFAULT_JWT_MAX_LEEWAY_SECS)
        .expect("valid unrevoked token must transition to Verified");
    assert_eq!(verified.subject(), "alice");
    assert_eq!(verified.jti(), "jti-good");

    store.revoke_until("jti-revoked", 2_000).unwrap();
    assert_eq!(
        AuthToken::from_raw("alice", "jti-revoked").verify(
            &store,
            2_000 + DEFAULT_JWT_MAX_LEEWAY_SECS - 1,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(JtiRevocationError::Revoked)
    );

    let short_store = JtiRevocationStore::with_max_leeway(5).unwrap();
    assert_eq!(
        AuthToken::from_raw("alice", "jti-good").verify(&short_store, injected_now_unix, 15),
        Err(JtiRevocationError::LeewayMismatch {
            store_leeway_secs: 5,
            policy_leeway_secs: 15,
        })
    );

    // --- تحقق SignedAuthToken: MAC يغطي جميع المطالبات (sub, jti, roles, exp) ويربط Verified بالحمولة ---
    let signing_key = [0x5Au8; 32];
    let wrong_key = [0xA5u8; 32];
    let alice_claims = || TokenClaims {
        sub: "alice".into(),
        jti: "jti-alice-1".into(),
        roles: vec!["reader".into()],
        exp: 2_000,
    };
    let alice_mac = compute_claims_mac(&signing_key, &alice_claims());

    // 1) نجاح التحقق لرمز سليم (بما فيه هوية بريد إلكتروني تحتوي `@`) وربط Verified بالحمولة
    let email_claims = TokenClaims {
        sub: "alice@example.com".into(),
        jti: "jti-email-1".into(),
        roles: vec!["reader".into()],
        exp: 2_000,
    };
    let email_mac = compute_claims_mac(&signing_key, &email_claims);
    assert!(
        !email_mac.windows(4).any(|w| w == b"alic" || w == b"@exa"),
        "claims MAC must not leak plaintext subject bytes"
    );
    let email_verified = SignedAuthToken::issue(&signing_key, email_claims)
        .verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        )
        .expect("valid signed token with email subject must verify");
    assert_eq!(email_verified.sub(), "alice@example.com");

    let alice_verified = SignedAuthToken::issue(&signing_key, alice_claims())
        .verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        )
        .expect("valid signed token must verify");
    assert_eq!(alice_verified.sub(), "alice");
    assert_eq!(alice_verified.jti(), "jti-alice-1");
    assert_eq!(alice_verified.roles(), &["reader".to_string()]);
    assert_eq!(alice_verified.exp(), 2_000);
    assert!(alice_verified.has_role("reader"));
    assert!(!alice_verified.has_role("admin"));
    assert!(format!("{alice_verified:?}").contains("[REDACTED]"));

    // 2) رفض العبث بالأدوار (Role Tampering) والهوية (sub) والانتهاء (exp) ومفتاح التوقيع
    let mut role_tampered = alice_claims();
    role_tampered.roles.push("admin".into());
    let mut sub_tampered = alice_claims();
    sub_tampered.sub = "admin".into();
    let mut exp_tampered = alice_claims();
    exp_tampered.exp = 9_999;
    let unsigned_admin_claims = TokenClaims {
        sub: "admin".into(),
        jti: "jti-admin-forged".into(),
        roles: vec!["admin".into()],
        exp: 2_000,
    };
    for (bad_claims, key_ref) in [
        (role_tampered, &signing_key),
        (sub_tampered, &signing_key),
        (exp_tampered, &signing_key),
        (alice_claims(), &wrong_key),
        (unsigned_admin_claims, &signing_key),
    ] {
        assert_eq!(
            SignedAuthToken::from_signed_parts(bad_claims, alice_mac).verify(
                key_ref,
                &store,
                injected_now_unix,
                DEFAULT_JWT_MAX_LEEWAY_SECS,
            ),
            Err(SignedTokenError::InvalidMac)
        );
    }

    // 3) رفض الرمز المنتهي الصلاحية (now_unix >= exp) والملغى في قائمة jti
    assert_eq!(
        SignedAuthToken::issue(&signing_key, alice_claims()).verify(
            &signing_key,
            &store,
            2_000,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::Expired)
    );
    let revoked_claims = TokenClaims {
        jti: "jti-revoked".into(),
        ..alice_claims()
    };
    assert_eq!(
        SignedAuthToken::issue(&signing_key, revoked_claims).verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::Revoked(JtiRevocationError::Revoked))
    );
}
