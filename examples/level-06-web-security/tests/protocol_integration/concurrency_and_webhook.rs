use super::*;

#[test]
fn atomic_cas_and_barrier_single_packet_burst_never_overruns() {
    use std::sync::Barrier;

    let threads = 12usize;
    let quota = Arc::new(AtomicQuotaGuard::new(100));
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);

    for _ in 0..threads {
        let q = Arc::clone(&quota);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            // مزامنة جميع الخيوط لمحاكاة وصول HTTP/2 Single-Packet Attack في نفس اللحظة
            b.wait();
            q.try_consume(30)
        }));
    }

    let mut winners = 0usize;
    let mut overruns = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => winners += 1,
            Err(ReservationError::LimitOverrun) => overruns += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(winners, 3);
    assert_eq!(overruns, 9);
    assert_eq!(quota.remaining(), 10);
}

#[test]
fn idempotent_reservation_prevents_concurrent_limit_overrun() {
    let guard = Arc::new(IdempotentReservationGuard::try_new(100).unwrap());
    let mut handles = Vec::new();
    for i in 0..8 {
        let g = Arc::clone(&guard);
        let key = format!("req-{i}");
        handles.push(thread::spawn(move || {
            let res = g.reserve(&key, 30);
            (key, res)
        }));
    }

    let mut reserved_count = 0usize;
    let mut overrun_count = 0usize;
    let mut winning_key: Option<String> = None;
    for h in handles {
        let (key, outcome) = h.join().unwrap();
        match outcome {
            Ok(ReservationOutcome::Reserved { .. }) => {
                reserved_count += 1;
                if winning_key.is_none() {
                    winning_key = Some(key);
                }
            }
            Err(ReservationError::LimitOverrun) => overrun_count += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    // Only 3 * 30 = 90 fits in 100
    assert_eq!(reserved_count, 3);
    assert_eq!(overrun_count, 5);
    assert_eq!(guard.remaining().unwrap(), 10);

    // Replaying a captured winning key deterministically returns Replayed
    let winner = winning_key.expect("at least one thread must reserve");
    assert_eq!(
        guard.reserve(&winner, 30).unwrap(),
        ReservationOutcome::Replayed { remaining: 10 }
    );
}

#[test]
fn idempotent_reservation_guard_bounds_tracked_keys() {
    let guard = IdempotentReservationGuard::try_with_max_keys(100, 3).unwrap();
    for i in 0..5 {
        assert!(guard.reserve(&format!("k-{i}"), 10).is_ok());
    }
    assert_eq!(guard.tracked_keys_len().unwrap(), 3);
    assert_eq!(guard.remaining().unwrap(), 50);
    // Most recent key is still tracked for replay
    assert_eq!(
        guard.reserve("k-4", 10).unwrap(),
        ReservationOutcome::Replayed { remaining: 50 }
    );
}

#[test]
fn idempotent_reservation_rejects_zero_amount_and_empty_key_without_eviction() {
    let guard = IdempotentReservationGuard::try_with_max_keys(100, 2).unwrap();
    assert_eq!(
        guard.reserve("k-1", 40).unwrap(),
        ReservationOutcome::Reserved { remaining: 60 }
    );
    assert_eq!(
        guard.reserve("k-2", 60).unwrap(),
        ReservationOutcome::Reserved { remaining: 0 }
    );

    // Zero-amount and empty-key attempts fail without mutating seen_keys/key_order
    assert_eq!(
        guard.reserve("zero-1", 0),
        Err(ReservationError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("zero-2", 0),
        Err(ReservationError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("", 10),
        Err(ReservationError::InvalidReservation)
    );
    assert_eq!(
        guard.reserve("", 0),
        Err(ReservationError::InvalidReservation)
    );

    // Earlier keys remain intact and still replay cleanly
    assert_eq!(guard.tracked_keys_len().unwrap(), 2);
    assert_eq!(guard.remaining().unwrap(), 0);
    assert_eq!(
        guard.reserve("k-1", 40).unwrap(),
        ReservationOutcome::Replayed { remaining: 0 }
    );
    assert_eq!(
        guard.reserve("k-2", 60).unwrap(),
        ReservationOutcome::Replayed { remaining: 0 }
    );
}

#[test]
fn webhook_verifier_accepts_valid_and_rejects_replay_forged_and_stale() {
    let secret = vec![0x42u8; 32];
    let verifier = WebhookVerifier::try_new(secret).expect("32-byte secret must succeed");
    let ts = 1_760_000_000i64;
    let body = br#"{"event":"invoice.paid","amount":500}"#;

    let sig = verifier.sign(ts, "evt_1", body).expect("sign must succeed");
    assert_eq!(sig.len(), 64);

    // 1. توقيع صالح ضمن نافذة الحداثة (300s) يُقبل ويسجّل nonce
    assert_eq!(verifier.verify(ts + 20, ts, "evt_1", body, &sig), Ok(()));
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // 2. إعادة تشغيل قيمة `nonce` نفسها تُرفض
    assert_eq!(
        verifier.verify(ts + 25, ts, "evt_1", body, &sig),
        Err(WebhookError::ReplayedNonce)
    );

    // 3. استبدال قيمة `nonce` بأخرى مزوَّرة مع نفس التوقيع يُرفض قبل لمس ذاكرة التخزين المؤقت
    assert_eq!(
        verifier.verify(ts + 26, ts, "evt_forged", body, &sig),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // 4. طابع زمني خارج نافذة `300` ثانية يُرفض
    let stale_sig = verifier.sign(ts, "evt_2", body).unwrap();
    assert_eq!(
        verifier.verify(ts + 301, ts, "evt_2", body, &stale_sig),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // 5. حماية من فيضان الطرح عند i64::MIN (abs_diff لا يهلع ولا يلتف)
    let extreme_ts = ts.wrapping_sub(i64::MIN);
    let extreme_sig = verifier.sign(extreme_ts, "evt_3", body).unwrap();
    assert_eq!(
        verifier.verify(ts, extreme_ts, "evt_3", body, &extreme_sig),
        Err(WebhookError::StaleTimestamp)
    );
    let min_sig = verifier.sign(i64::MIN, "evt_min", body).unwrap();
    assert_eq!(
        verifier.verify(ts, i64::MIN, "evt_min", body, &min_sig),
        Err(WebhookError::StaleTimestamp)
    );

    // 6. nonce فارغ يُرفض
    assert_eq!(verifier.sign(ts, "", body), Err(WebhookError::EmptyNonce));
    assert_eq!(
        verifier.verify(ts, ts, "", body, &sig),
        Err(WebhookError::EmptyNonce)
    );

    // 7. توقيع محسوب بسرٍّ مختلف يُرفض دائمًا (المدقّق يحسب HMAC المتوقَّع داخليًا من السر المخزَّن فقط)
    let other_verifier =
        WebhookVerifier::try_new(vec![0x99u8; 32]).expect("different 32-byte secret must succeed");
    let foreign_sig = other_verifier
        .sign(ts, "evt_foreign_secret", body)
        .expect("foreign sign must succeed");
    assert_eq!(
        verifier.verify(ts + 5, ts, "evt_foreign_secret", body, &foreign_sig),
        Err(WebhookError::InvalidSignature)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
}

#[test]
fn webhook_verifier_prevents_length_prefix_boundary_collision() {
    let verifier = WebhookVerifier::try_new(vec![0xABu8; 32]).unwrap();
    let ts = 1_760_000_000i64;
    let sig_ab_c = verifier.sign(ts, "ab", b"c").unwrap();
    let sig_a_bc = verifier.sign(ts, "a", b"bc").unwrap();
    assert_ne!(sig_ab_c, sig_a_bc);
    assert_eq!(
        verifier.verify(ts, ts, "a", b"bc", &sig_ab_c),
        Err(WebhookError::InvalidSignature)
    );
}

#[test]
fn webhook_verifier_rejects_weak_secret_malformed_hex_and_avoids_cache_pollution() {
    assert_eq!(
        WebhookVerifier::try_new(vec![0u8; 31]).unwrap_err(),
        WebhookError::WeakSecret
    );
    assert_eq!(
        WebhookVerifier::try_new(Vec::new()).unwrap_err(),
        WebhookError::WeakSecret
    );

    let verifier = WebhookVerifier::try_with_config(vec![0xCDu8; 32], 300, 2).unwrap();
    let ts = 1_760_000_000i64;
    let body = b"{}";

    // صيغ توقيع مشوّهة أو غير سداسية عشرية تُرفض بـ WebhookMalformedSignature
    for bad_hex in [
        "",
        "deadbeef",
        &"g".repeat(64),
        &format!("{}00", "a".repeat(64)),
    ] {
        assert_eq!(
            verifier.verify(ts, ts, "evt_bad", body, bad_hex),
            Err(WebhookError::MalformedSignature),
            "expected malformed signature rejection for {bad_hex:?}"
        );
    }
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 0);

    // توقيعات خاطئة (بصيغة hex صالحة) لا تلوّث ذاكرة التخزين المؤقت ولا تُخلي nonces صالحة
    let valid_sig_1 = verifier.sign(ts, "evt_1", body).unwrap();
    assert_eq!(verifier.verify(ts, ts, "evt_1", body, &valid_sig_1), Ok(()));
    let wrong_hex = "0".repeat(64);
    for i in 0..5 {
        assert_eq!(
            verifier.verify(ts, ts, &format!("forged_{i}"), body, &wrong_hex),
            Err(WebhookError::InvalidSignature)
        );
    }
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
    assert_eq!(
        verifier.verify(ts + 1, ts, "evt_1", body, &valid_sig_1),
        Err(WebhookError::ReplayedNonce)
    );

    // الرفض المغلق (Fail-Closed) عند تشبّع السعة (max_nonces = 2) لمنع إخلاء nonces حيّة وقبول إعادة التشغيل
    let valid_sig_2 = verifier.sign(ts, "evt_2", body).unwrap();
    let valid_sig_3 = verifier.sign(ts, "evt_3", body).unwrap();
    assert_eq!(verifier.verify(ts, ts, "evt_2", body, &valid_sig_2), Ok(()));
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
    let err = verifier
        .verify(ts, ts, "evt_3", body, &valid_sig_3)
        .unwrap_err();
    assert_eq!(err, WebhookError::NonceCapacityExceeded);
    assert_eq!(
        ProtocolError::from(err),
        ProtocolError::Webhook(WebhookError::NonceCapacityExceeded)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
    // evt_1 و evt_2 يظلان محميين من إعادة التشغيل دون إخلاء
    assert_eq!(
        verifier.verify(ts + 2, ts, "evt_1", body, &valid_sig_1),
        Err(WebhookError::ReplayedNonce)
    );
    assert_eq!(
        verifier.verify(ts + 2, ts, "evt_2", body, &valid_sig_2),
        Err(WebhookError::ReplayedNonce)
    );

    // بعد انتهاء نافذة الحداثة (ts + 301) يُقلَّم المخزن وتُقبل الطلبات الجديدة مجددًا
    let ts_after = ts + 301;
    let valid_sig_4 = verifier.sign(ts_after, "evt_4", body).unwrap();
    assert_eq!(
        verifier.verify(ts_after, ts_after, "evt_4", body, &valid_sig_4),
        Ok(())
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
}

#[test]
fn webhook_verifier_prunes_expired_nonces_via_bounded_ttl_store() {
    let verifier = WebhookVerifier::try_with_config(vec![0xABu8; 32], 60, 2).unwrap();
    let body = b"{}";
    let sig1 = verifier.sign(1_000, "n1", body).unwrap();
    let sig2 = verifier.sign(1_000, "n2", body).unwrap();
    assert_eq!(verifier.verify(1_000, 1_000, "n1", body, &sig1), Ok(()));
    assert_eq!(verifier.verify(1_000, 1_000, "n2", body, &sig2), Ok(()));
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);

    // After timestamp + max_skew_secs (1_060), n1 and n2 are expired and pruned on the next verify.
    let sig3 = verifier.sign(1_100, "n3", body).unwrap();
    assert_eq!(verifier.verify(1_100, 1_100, "n3", body, &sig3), Ok(()));
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
}

#[test]
fn webhook_verifier_rejects_replayed_nonce_after_pruning_and_ntp_clock_rollback() {
    let verifier = WebhookVerifier::try_with_config(vec![0xABu8; 32], 60, 2).unwrap();
    let body = br#"{"event":"transfer.settled"}"#;
    let sig1 = verifier.sign(1_000, "n-rollback", body).unwrap();
    assert_eq!(
        verifier.verify(1_000, 1_000, "n-rollback", body, &sig1),
        Ok(())
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // Advance clock to 1_100 so n-rollback expires and is pruned.
    let sig2 = verifier.sign(1_100, "n-fresh", body).unwrap();
    assert_eq!(
        verifier.verify(1_100, 1_100, "n-fresh", body, &sig2),
        Ok(())
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

    // Step wall clock back to 1_000 and replay n-rollback: must fail closed via monotonic watermark.
    assert_eq!(
        verifier.verify(1_000, 1_000, "n-rollback", body, &sig1),
        Err(WebhookError::StaleTimestamp)
    );
    assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
}

#[test]
fn protocol_guards_implement_zeroize_on_drop() {
    rl_test_utils::assert_zeroize_on_drop::<WebhookVerifier>();
    rl_test_utils::assert_zeroize_on_drop::<IdempotentReservationGuard>();
}
