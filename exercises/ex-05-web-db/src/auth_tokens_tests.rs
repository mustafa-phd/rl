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
    let mut store = RefreshTokenStore::new();
    store.issue_family("fam-1", "rt-1");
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
    store.issue_family("fam-2", "rt-10");
    store.revoke_jti("rt-10");
    assert!(store.is_revoked("rt-10"));
    assert_eq!(store.rotate("rt-10", "rt-11"), Err(RotationError::Revoked));
    assert_eq!(
        store.rotate("unknown-jti", "rt-12"),
        Err(RotationError::UnknownToken)
    );
}

#[test]
fn jti_revocation_store_rejects_empty_and_revoked_and_prunes_expired() {
    let mut store = JtiRevocationStore::new();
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
    store.revoke_until("jti-1", 1_100);
    store.revoke_until("jti-2", 1_500);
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

    // حساب مشبع عند القرب من u64::MAX (لا فيضان)
    store.revoke_until("jti-max", u64::MAX - 5);
    assert_eq!(
        store.check_allowed("jti-max", u64::MAX - 1, DEFAULT_JWT_MAX_LEEWAY_SECS),
        Err(JtiRevocationError::Revoked)
    );
    assert_eq!(store.prune_expired(u64::MAX - 1), 1);
    assert_eq!(store.prune_expired(u64::MAX), 1);
    assert!(store.is_empty());
}

#[test]
fn jwks_cache_rotates_on_unknown_kid_suppresses_floods_and_pins_alg() {
    let mut cache = JwksCache::try_new(&[("k1", "EdDSA")], 30).unwrap();
    let mut refresh_calls = 0usize;

    // 1. kid معروف ينجح دون تحديث
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 1_000, || {
            refresh_calls += 1;
            None
        }),
        Ok(())
    );
    assert_eq!(refresh_calls, 0);

    // 2. خوارزمية خارج قائمة السماح (مثل HS256) تُرفض قبل البحث أو التحديث
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "HS256", 1_000, || {
            refresh_calls += 1;
            None
        }),
        Err(JwksResolveError::UnsupportedAlgorithm)
    );
    assert_eq!(refresh_calls, 0);

    // 3. kid جديد يُطلق تحديثًا واحدًا وينجح
    assert_eq!(
        cache.resolve_and_pin_alg("k2", "EdDSA", 1_000, || {
            refresh_calls += 1;
            Some(vec![
                ("k1".to_string(), "EdDSA".to_string()),
                ("k2".to_string(), "EdDSA".to_string()),
            ])
        }),
        Ok(())
    );
    assert_eq!(refresh_calls, 1);

    // 4. إغراق kid عشوائية أثناء التبريد (1000..1030) لا يستدعي refresh
    for t in 1_005..1_010 {
        assert_eq!(
            cache.resolve_and_pin_alg("random-kid", "EdDSA", t, || {
                refresh_calls += 1;
                Some(vec![])
            }),
            Err(JwksResolveError::UnknownKeyId)
        );
    }
    assert_eq!(refresh_calls, 1);

    // 5. بعد التبريد: kid غير موجود حتى بعد التحديث يفشل مغلقًا
    assert_eq!(
        cache.resolve_and_pin_alg("still-missing", "EdDSA", 1_030, || {
            refresh_calls += 1;
            Some(vec![("k2".to_string(), "EdDSA".to_string())])
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 2);
}

#[test]
fn jwks_cache_rejects_malformed_jwks_preserves_cache_and_enforces_cooldown_after_failure() {
    let mut cache = JwksCache::new(&[("k1", "EdDSA")], 30).unwrap();
    let mut refresh_calls = 0usize;

    // 1. فشل الجلب (None) يُعيد RefreshFailed ويختم التبريد دون مسح k1
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_000, || {
            refresh_calls += 1;
            None
        }),
        Err(JwksResolveError::RefreshFailed)
    );
    assert_eq!(refresh_calls, 1);
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_010, || {
            refresh_calls += 1;
            None
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 1);
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 2_010, || unreachable!()),
        Ok(())
    );

    // 2. قائمة فارغة [] تُرفض بـ EmptyJwks وتختم التبريد دون مسح k1
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_030, || {
            refresh_calls += 1;
            Some(vec![])
        }),
        Err(JwksResolveError::EmptyJwks)
    );
    assert_eq!(refresh_calls, 2);
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_040, || {
            refresh_calls += 1;
            Some(vec![])
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 2);
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 2_040, || unreachable!()),
        Ok(())
    );

    // 3. مدخل بـ kid فارغ يُرفض بـ EmptyKeyId ويختم التبريد دون مسح k1
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_060, || {
            refresh_calls += 1;
            Some(vec![("".to_string(), "EdDSA".to_string())])
        }),
        Err(JwksResolveError::EmptyKeyId)
    );
    assert_eq!(refresh_calls, 3);
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_070, || {
            refresh_calls += 1;
            Some(vec![("".to_string(), "EdDSA".to_string())])
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 3);
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 2_070, || unreachable!()),
        Ok(())
    );

    // 4. kid مكرر يُرفض بـ DuplicateKeyId ويختم التبريد دون مسح k1
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_090, || {
            refresh_calls += 1;
            Some(vec![
                ("k-dup".to_string(), "EdDSA".to_string()),
                ("k-dup".to_string(), "EdDSA".to_string()),
            ])
        }),
        Err(JwksResolveError::DuplicateKeyId)
    );
    assert_eq!(refresh_calls, 4);
    assert_eq!(
        cache.resolve_and_pin_alg("missing", "EdDSA", 2_100, || {
            refresh_calls += 1;
            Some(vec![])
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 4);
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 2_100, || unreachable!()),
        Ok(())
    );
}

#[test]
fn jwks_cache_try_new_rejects_invalid_initial_entries_and_allows_empty() {
    assert!(JwksCache::try_new(&[], 30).is_ok());
    assert_eq!(
        JwksCache::try_new(&[("", "EdDSA")], 30).unwrap_err(),
        JwksResolveError::EmptyKeyId
    );
    for unsafe_kid in [".", "..", "../etc/passwd", "dir/key", "bad kid", "k\0id"] {
        assert_eq!(
            JwksCache::try_new(&[(unsafe_kid, "EdDSA")], 30).unwrap_err(),
            JwksResolveError::UnsafeKeyId
        );
    }
    let too_long = "a".repeat(129);
    assert_eq!(
        JwksCache::try_new(&[(too_long.as_str(), "EdDSA")], 30).unwrap_err(),
        JwksResolveError::UnsafeKeyId
    );
    assert_eq!(
        JwksCache::try_new(&[("k1", "HS256")], 30).unwrap_err(),
        JwksResolveError::UnsupportedAlgorithm
    );
    assert_eq!(
        JwksCache::try_new(&[("k1", "EdDSA"), ("k1", "EdDSA")], 30).unwrap_err(),
        JwksResolveError::DuplicateKeyId
    );
}

#[test]
fn jwks_cache_pre_lookup_gate_protects_cooldown_and_rejects_bad_refreshed_entries() {
    let mut cache = JwksCache::try_new(&[("k1", "EdDSA")], 30).unwrap();
    let mut refresh_calls = 0usize;

    // 1. kid مجهول مع HS256 أو none يُرفض قبل التحديث ولا يحرق نافذة التبريد
    for bad_alg in ["HS256", "none", "NONE", "RS256"] {
        assert_eq!(
            cache.resolve_and_pin_alg("unknown-attacker", bad_alg, 3_000, || {
                refresh_calls += 1;
                Some(vec![("k1".to_string(), "EdDSA".to_string())])
            }),
            Err(JwksResolveError::UnsupportedAlgorithm)
        );
    }
    assert_eq!(refresh_calls, 0);

    // 2. kid غير آمن أو فارغ يُرفض قبل التحديث ولا يحرق نافذة التبريد
    assert_eq!(
        cache.resolve_and_pin_alg("", "EdDSA", 3_000, || {
            refresh_calls += 1;
            None
        }),
        Err(JwksResolveError::EmptyKeyId)
    );
    for unsafe_kid in [".", "../etc/passwd", "bad kid"] {
        assert_eq!(
            cache.resolve_and_pin_alg(unsafe_kid, "EdDSA", 3_000, || {
                refresh_calls += 1;
                None
            }),
            Err(JwksResolveError::UnsafeKeyId)
        );
    }
    assert_eq!(refresh_calls, 0);

    // 3. لأن التبريد لم يُحرق، ينجح التحديث الشرعي لـ k2 في نفس اللحظة (3_000)
    assert_eq!(
        cache.resolve_and_pin_alg("k2", "EdDSA", 3_000, || {
            refresh_calls += 1;
            Some(vec![
                ("k1".to_string(), "EdDSA".to_string()),
                ("k2".to_string(), "EdDSA".to_string()),
            ])
        }),
        Ok(())
    );
    assert_eq!(refresh_calls, 1);

    // 4. بعد انقضاء التبريد: استجابة refresh بخوارزمية غير مدعومة أو kid غير آمن تُرفض دون مسح k1/k2
    assert_eq!(
        cache.resolve_and_pin_alg("k3", "EdDSA", 3_030, || {
            refresh_calls += 1;
            Some(vec![("k3".to_string(), "HS256".to_string())])
        }),
        Err(JwksResolveError::UnsupportedAlgorithm)
    );
    assert_eq!(refresh_calls, 2);
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 3_035, || unreachable!()),
        Ok(())
    );
    assert_eq!(
        cache.resolve_and_pin_alg("k3", "EdDSA", 3_060, || {
            refresh_calls += 1;
            Some(vec![("../evil".to_string(), "EdDSA".to_string())])
        }),
        Err(JwksResolveError::UnsafeKeyId)
    );
    assert_eq!(refresh_calls, 3);
    assert_eq!(
        cache.resolve_and_pin_alg("k2", "EdDSA", 3_065, || unreachable!()),
        Ok(())
    );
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

    let mut store = JtiRevocationStore::new();
    let verified = AuthToken::from_raw("alice", "jti-good")
        .verify(&store, injected_now_unix, DEFAULT_JWT_MAX_LEEWAY_SECS)
        .expect("valid unrevoked token must transition to Verified");
    assert_eq!(verified.subject(), "alice");
    assert_eq!(verified.jti(), "jti-good");

    store.revoke_until("jti-revoked", 2_000);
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
    let alice_claims = TokenClaims {
        sub: "alice".into(),
        jti: "jti-alice-1".into(),
        roles: vec!["reader".into()],
        exp: 2_000,
    };
    let alice_mac = compute_claims_mac(&signing_key, &alice_claims);

    // 1) نجاح التحقق لرمز سليم مع ربط Verified مباشرةً بمطالبات alice فقط
    let alice_verified = SignedAuthToken::issue(&signing_key, alice_claims.clone())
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

    // 2) رفض العبث بالأدوار (Role Tampering): إضافة "admin" مع MAC رمز alice الأصلي
    let mut role_tampered = alice_claims.clone();
    role_tampered.roles.push("admin".into());
    assert_eq!(
        SignedAuthToken::from_signed_parts(role_tampered, alice_mac).verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::InvalidMac)
    );

    // 3) رفض العبث بالهوية (sub) أو تاريخ الانتهاء (exp) أو مفتاح التوقيع
    let mut sub_tampered = alice_claims.clone();
    sub_tampered.sub = "admin".into();
    assert_eq!(
        SignedAuthToken::from_signed_parts(sub_tampered, alice_mac).verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::InvalidMac)
    );
    let mut exp_tampered = alice_claims.clone();
    exp_tampered.exp = 9_999;
    assert_eq!(
        SignedAuthToken::from_signed_parts(exp_tampered, alice_mac).verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::InvalidMac)
    );
    assert_eq!(
        SignedAuthToken::from_signed_parts(alice_claims.clone(), alice_mac).verify(
            &wrong_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::InvalidMac)
    );

    // 4) رفض تبديل المطالبات عبر الرموز (Cross-Token Claim Substitution):
    //    لا يمكن استخدام MAC رمز alice الصالح مع مطالبات رمز admin غير موقَّع
    let unsigned_admin_claims = TokenClaims {
        sub: "admin".into(),
        jti: "jti-admin-forged".into(),
        roles: vec!["admin".into()],
        exp: 2_000,
    };
    assert_eq!(
        SignedAuthToken::from_signed_parts(unsigned_admin_claims, alice_mac).verify(
            &signing_key,
            &store,
            injected_now_unix,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::InvalidMac)
    );

    // 5) رفض الرمز المنتهي الصلاحية (now_unix >= exp) والملغى في قائمة jti
    assert_eq!(
        SignedAuthToken::issue(&signing_key, alice_claims.clone()).verify(
            &signing_key,
            &store,
            2_000,
            DEFAULT_JWT_MAX_LEEWAY_SECS,
        ),
        Err(SignedTokenError::Expired)
    );
    let revoked_claims = TokenClaims {
        jti: "jti-revoked".into(),
        ..alice_claims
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
