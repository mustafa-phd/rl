use super::*;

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
    // اختبار مباشر لدالة validate_safe_kid: مفاتيح صالحة وفارغة وغير آمنة وحد الطول 128/129 بايت
    let max_len_kid = "a".repeat(128);
    for valid_kid in ["k1", "key-2026_01.v2", max_len_kid.as_str()] {
        assert_eq!(
            validate_safe_kid(valid_kid),
            Ok(()),
            "valid kid {valid_kid:?} must be accepted"
        );
    }
    assert_eq!(validate_safe_kid(""), Err(JwksResolveError::EmptyKeyId));
    let too_long = "a".repeat(129);
    for unsafe_kid in [
        ".",
        "..",
        "../etc/passwd",
        "dir/key",
        "dir\\key",
        "bad kid",
        " k1",
        "k1 ",
        "k\0id",
        too_long.as_str(),
    ] {
        assert_eq!(
            validate_safe_kid(unsafe_kid),
            Err(JwksResolveError::UnsafeKeyId),
            "unsafe kid {unsafe_kid:?} must be rejected"
        );
    }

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
fn jwks_cache_enforces_max_keys_ceiling_in_try_new_and_refresh_with_cooldown() {
    // 1. try_with_max_keys يرفض القائمة المبدئية التي تتجاوز السقف بـ CapacityExceeded
    assert_eq!(
        JwksCache::try_with_max_keys(&[("k1", "EdDSA"), ("k2", "EdDSA")], 30, 1).unwrap_err(),
        JwksResolveError::CapacityExceeded
    );

    let mut cache = JwksCache::try_with_max_keys(&[("k1", "EdDSA")], 30, 2).unwrap();
    assert_eq!(cache.max_keys(), 2);
    let mut refresh_calls = 0usize;

    // 2. تحديث يعيد مفاتيح أكثر من max_keys يُرفض بـ CapacityExceeded ويختم التبريد دون مسح k1
    assert_eq!(
        cache.resolve_and_pin_alg("k3", "EdDSA", 4_000, || {
            refresh_calls += 1;
            Some(vec![
                ("k1".to_string(), "EdDSA".to_string()),
                ("k2".to_string(), "EdDSA".to_string()),
                ("k3".to_string(), "EdDSA".to_string()),
            ])
        }),
        Err(JwksResolveError::CapacityExceeded)
    );
    assert_eq!(refresh_calls, 1);

    // 3. أثناء فترة التبريد لا يُستدعى refresh مجددًا ويبقى k1 صالحًا في الذاكرة
    assert_eq!(
        cache.resolve_and_pin_alg("k3", "EdDSA", 4_010, || {
            refresh_calls += 1;
            None
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 1);
    assert_eq!(
        cache.resolve_and_pin_alg("k1", "EdDSA", 4_010, || unreachable!()),
        Ok(())
    );

    // 4. بعد انقضاء التبريد: تحديث ضمن السقف (2 مفاتيح) ينجح ويحلّ k2
    assert_eq!(
        cache.resolve_and_pin_alg("k2", "EdDSA", 4_030, || {
            refresh_calls += 1;
            Some(vec![
                ("k1".to_string(), "EdDSA".to_string()),
                ("k2".to_string(), "EdDSA".to_string()),
            ])
        }),
        Ok(())
    );
    assert_eq!(refresh_calls, 2);

    assert_jwks_wall_clock_rollback_rejected();
}

fn assert_jwks_wall_clock_rollback_rejected() {
    let mut cache = JwksCache::try_new(&[("k1", "EdDSA")], 30).unwrap();
    let mut refresh_calls = 0usize;

    // 1. أول تحديث عند t = 5_000 يختم العلامة المائية الرتيبة عند 5_000
    assert_eq!(
        cache.resolve_and_pin_alg("missing-1", "EdDSA", 5_000, || {
            refresh_calls += 1;
            Some(vec![("k1".to_string(), "EdDSA".to_string())])
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 1);

    // 2. تراجع ساعة النظام للخلف (4_999، 4_900، 0) لا يجوز أن يتجاوز نافذة التبريد
    for rolled_back in [4_999u64, 4_900, 1_000, 0] {
        assert_eq!(
            cache.resolve_and_pin_alg("attacker-kid", "EdDSA", rolled_back, || {
                refresh_calls += 1;
                Some(vec![("k2".to_string(), "EdDSA".to_string())])
            }),
            Err(JwksResolveError::UnknownKeyId),
            "wall-clock rollback to {rolled_back} must not bypass JWKS cooldown"
        );
    }
    assert_eq!(refresh_calls, 1);

    // 3. قبل انقضاء 30 ثانية من العلامة المائية (5_029): لا يزال التبريد فعّالًا
    assert_eq!(
        cache.resolve_and_pin_alg("k2", "EdDSA", 5_029, || {
            refresh_calls += 1;
            Some(vec![
                ("k1".to_string(), "EdDSA".to_string()),
                ("k2".to_string(), "EdDSA".to_string()),
            ])
        }),
        Err(JwksResolveError::UnknownKeyId)
    );
    assert_eq!(refresh_calls, 1);

    // 4. عند 5_030 (انقضاء التبريد بالنسبة للعلامة المائية 5_000): يُسمح بالتحديث ويُحلّ k2
    assert_eq!(
        cache.resolve_and_pin_alg("k2", "EdDSA", 5_030, || {
            refresh_calls += 1;
            Some(vec![
                ("k1".to_string(), "EdDSA".to_string()),
                ("k2".to_string(), "EdDSA".to_string()),
            ])
        }),
        Ok(())
    );
    assert_eq!(refresh_calls, 2);
}
