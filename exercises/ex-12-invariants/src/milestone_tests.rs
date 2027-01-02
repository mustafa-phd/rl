use super::*;

fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn assert_ledger_conservation_negative_cases(ledger: &Ledger<3>) {
    // اختبار سلبي: إفساد رصيد حساب لكسر ثابت حفظ الكتلة النقدية (مجموع الأرصدة != total_supply)
    let drifted = Ledger {
        balances: [
            ledger.balances[0] + 1,
            ledger.balances[1],
            ledger.balances[2],
        ],
        total_supply: ledger.total_supply,
        applied_txs: ledger.applied_txs,
        last_seq: ledger.last_seq,
    };
    assert!(
        !drifted.verify_conservation(),
        "يجب أن تكتشف verify_conservation أي انحراف بين مجموع الأرصدة و total_supply"
    );

    // اختبار سلبي: فيضان مجموع الأرصدة عن u64::MAX يجب أن يُرجع false لا panic! أو true
    let overflowed = Ledger {
        balances: [u64::MAX, 1, 0],
        total_supply: 0,
        applied_txs: 0,
        last_seq: None,
    };
    assert!(
        !overflowed.verify_conservation(),
        "يجب أن تُرجع verify_conservation القيمة false عند فيضان مجموع الأرصدة عن u64::MAX"
    );

    let saturated_overflow = Ledger {
        balances: [u64::MAX, 1, 0],
        total_supply: u64::MAX,
        applied_txs: 0,
        last_seq: None,
    };
    assert!(
        !saturated_overflow.verify_conservation(),
        "يجب أن ترفض verify_conservation الفيضان حتى لو طابق total_supply القيمة u64::MAX"
    );
}

#[test]
fn milestone_ledger_conserves_supply_and_enforces_monotonic_sealed_transfers() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("milestone.rs"))
        .expect("milestone.rs must parse cleanly");
    ast.assert_non_exhaustive("src/milestone.rs", &["LedgerError", "SubmitError"])
        .expect("حارس #[non_exhaustive] على LedgerError و SubmitError");

    use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
    assert_send_sync::<TransferRequest<Pending, 3>>();
    assert_send_sync::<TransferRequest<Authorized, 3>>();
    assert_send_sync::<TransferRequest<Settled, 3>>();
    assert_zeroize_on_drop::<KeyedTransferVerifier>();
    assert!(core::mem::needs_drop::<KeyedTransferVerifier>());
    assert_eq!(
        core::mem::size_of::<TransferRequest<Pending, 3>>(),
        core::mem::size_of::<TransferRequest<Settled, 3>>()
    );

    assert_eq!(Ledger::new([u64::MAX, 1]), Err(LedgerError::SupplyOverflow));

    let mut ledger = Ledger::new([100, 50, 25]).expect("مجموع 175 لا يفيض");
    assert_eq!(ledger.total_supply(), 175);
    assert_eq!(ledger.applied_txs(), 0);
    assert_eq!(ledger.last_seq(), None);
    assert!(ledger.verify_conservation());

    let a0 = BoundedIndex::<3>::new(0).expect("فهرس 0 صالح");
    let a1 = BoundedIndex::<3>::new(1).expect("فهرس 1 صالح");
    let a2 = BoundedIndex::<3>::new(2).expect("فهرس 2 صالح");
    let amt30 = PositiveBalance::new(30).expect("30 موجب");
    let amt200 = PositiveBalance::new(200).expect("200 موجب");

    assert_eq!(
        TransferRequest::new(a0, a0, amt30, 1),
        Err(LedgerError::SameAccount)
    );

    let verifier_key = [0xA7u8; 32];
    let verifier = KeyedTransferVerifier::new(verifier_key);
    let compact_debug = format!("{verifier:?}");
    let pretty_debug = format!("{verifier:#?}");
    assert_eq!(compact_debug, "KeyedTransferVerifier([REDACTED])");
    assert_eq!(pretty_debug, "KeyedTransferVerifier([REDACTED])");
    for output in [&compact_debug, &pretty_debug] {
        assert!(!output.contains("167"));
        assert!(!output.contains("a7"));
        assert!(!output.contains("A7"));
    }
    let valid_token = verifier.compute_token(a0.get(), a1.get(), amt30.get(), 10);
    assert_eq!(valid_token.as_slice().len(), 32);
    let mut xor_forged = *valid_token.as_bytes();
    let delta = (30u64.rotate_right(11) ^ 999u64.rotate_right(11)).to_be_bytes();
    for (slot, d) in xor_forged[..8].iter_mut().zip(delta) {
        *slot ^= d;
    }
    assert!(!verifier.verify_transfer_auth(a0.get(), a1.get(), 999, 10, &xor_forged));
    let tx_domain = DomainHmacVerifier::new(crate::TX_MAC_DOMAIN, "KeyedTxVerifier", verifier_key);
    let cross_domain_tag = tx_domain.compute_tag(&[
        &(a0.get() as u64).to_be_bytes(),
        &(a1.get() as u64).to_be_bytes(),
        &amt30.get().to_be_bytes(),
        &10u64.to_be_bytes(),
    ]);
    assert!(!verifier.verify_transfer_auth(
        a0.get(),
        a1.get(),
        amt30.get(),
        10,
        cross_domain_tag.as_slice(),
    ));

    let pending = TransferRequest::new(a0, a1, amt30, 10).expect("طلب تحويل صالح");
    let pending = pending
        .authorize(&[], &verifier)
        .expect_err("رمز التفويض الفارغ يجب أن يُبقي الطلب في Pending");
    let pending = pending
        .authorize(&[0u8; 32], &verifier)
        .expect_err("رمز التفويض الصفري بالكامل يجب أن يُرفض ويُبقي الطلب في Pending");
    let wrong_seq_token = verifier.compute_token(a0.get(), a1.get(), amt30.get(), 11);
    let pending = pending
        .authorize(wrong_seq_token.as_slice(), &verifier)
        .expect_err("رمز التفويض المربوط برقم تسلسل مختلف يجب أن يُرفض ويُبقي الطلب في Pending");
    let authorized = pending
        .authorize(valid_token.as_slice(), &verifier)
        .expect("التفويض الصالح المربوط بـ (from, to, amount, seq) ينقل الطلب إلى Authorized");

    let settled = ledger.apply(authorized).expect("التحويل الأول يجب أن ينجح");
    assert_eq!(settled.from(), a0);
    assert_eq!(settled.to(), a1);
    assert_eq!(settled.amount(), amt30);
    assert_eq!(settled.seq(), 10);
    assert_eq!(ledger.balance(a0), 70);
    assert_eq!(ledger.balance(a1), 80);
    assert_eq!(ledger.balance(a2), 25);
    assert_eq!(ledger.applied_txs(), 1);
    assert_eq!(ledger.last_seq(), Some(10));
    assert!(ledger.verify_conservation());

    let replay_token = verifier.compute_token(a1.get(), a2.get(), amt30.get(), 10);
    let replay = TransferRequest::new(a1, a2, amt30, 10)
        .expect("طلب صالح بنيويًا")
        .authorize(replay_token.as_slice(), &verifier)
        .expect("تفويض صالح");
    let (err, returned) = ledger
        .apply(replay)
        .expect_err("يجب رفض رقم التسلسل المكرر");
    assert_eq!(err, LedgerError::NonMonotonicSeq);
    assert_eq!(returned.seq(), 10);
    assert_eq!(ledger.applied_txs(), 1);

    let overdraft_token = verifier.compute_token(a2.get(), a0.get(), amt200.get(), 11);
    let overdraft = TransferRequest::new(a2, a0, amt200, 11)
        .expect("طلب صالح بنيويًا")
        .authorize(overdraft_token.as_slice(), &verifier)
        .expect("تفويض صالح");
    let (err, _) = ledger
        .apply(overdraft)
        .expect_err("يجب رفض السحب فوق الرصيد");
    assert_eq!(err, LedgerError::InsufficientFunds);
    assert_eq!(ledger.balance(a2), 25);
    assert_eq!(ledger.balance(a0), 70);
    assert_eq!(ledger.last_seq(), Some(10));
    assert_eq!(ledger.applied_txs(), 1);
    assert!(ledger.verify_conservation());

    assert_ledger_conservation_negative_cases(&ledger);
}

#[test]
fn milestone_drain_queue_enforces_backpressure_and_graceful_shutdown_lifecycle() {
    let mut empty_q: DrainQueue<u32, 2> = DrainQueue::new();
    assert_eq!(empty_q.phase(), ServicePhase::Running);
    empty_q.begin_shutdown();
    assert_eq!(empty_q.phase(), ServicePhase::Stopped);
    empty_q.begin_shutdown();
    assert_eq!(empty_q.phase(), ServicePhase::Stopped);
    assert_eq!(empty_q.submit(1), Err(SubmitError::ShuttingDown(1)));
    assert_eq!(empty_q.metrics().rejected_shutdown, 1);

    let mut q: DrainQueue<u32, 3> = DrainQueue::new();
    assert_eq!(q.submit(10), Ok(()));
    assert_eq!(q.submit(20), Ok(()));
    assert_eq!(q.submit(30), Ok(()));
    assert_eq!(q.submit(40), Err(SubmitError::BackpressureFull(40)));
    assert_eq!(q.queued_len(), 3);

    q.begin_shutdown();
    assert_eq!(q.phase(), ServicePhase::Draining);
    // تكرار begin_shutdown لا يغيّر الحالة
    q.begin_shutdown();
    assert_eq!(q.phase(), ServicePhase::Draining);

    assert_eq!(q.submit(50), Err(SubmitError::ShuttingDown(50)));
    assert_eq!(q.drain_next(), Some(10));
    assert_eq!(q.phase(), ServicePhase::Draining);
    assert_eq!(q.drain_next(), Some(20));
    assert_eq!(q.phase(), ServicePhase::Draining);
    assert_eq!(q.drain_next(), Some(30));
    assert_eq!(q.phase(), ServicePhase::Stopped);
    assert_eq!(q.drain_next(), None);

    let m = q.metrics();
    assert_eq!(
        m,
        DrainMetrics {
            accepted: 3,
            drained: 3,
            rejected_full: 1,
            rejected_shutdown: 1,
        }
    );
}

#[test]
fn milestone_property_harness_preserves_conservation_and_drain_invariants() {
    let mut seed = 0xC0DE_1212_5EED_CAFEu64;
    let verifier = KeyedTransferVerifier::new([0xC0u8; 32]);
    let mut ledger = Ledger::new([1_000, 2_000, 3_000, 4_000]).expect("دفتر ابتدائي صالح");
    let mut queue: DrainQueue<TransferRequest<Authorized, 4>, 4> = DrainQueue::new();

    let mut next_seq = 1u64;
    let mut prev_applied = 0u64;

    for step in 0..240u64 {
        if step == 180 {
            queue.begin_shutdown();
        }

        let op = next_u64(&mut seed) % 3;
        if op != 0 {
            let from_raw = (next_u64(&mut seed) % 4) as usize;
            let mut to_raw = (next_u64(&mut seed) % 4) as usize;
            if to_raw == from_raw {
                to_raw = (to_raw + 1) % 4;
            }
            let from = BoundedIndex::<4>::new(from_raw).expect("فهرس ضمن 4");
            let to = BoundedIndex::<4>::new(to_raw).expect("فهرس ضمن 4");
            let amount =
                PositiveBalance::new((next_u64(&mut seed) % 500) + 1).expect("مبلغ موجب دائمًا");
            let seq = next_seq;
            next_seq += 1;

            let mut pending = TransferRequest::new(from, to, amount, seq).expect("حسابان مختلفان");
            if step.is_multiple_of(17) {
                let forged = verifier.compute_token(from.get(), to.get(), amount.get(), seq + 1);
                pending = pending
                    .authorize(forged.as_slice(), &verifier)
                    .expect_err("رمز التفويض المزوّر يجب أن يُرفض ويُعيد Pending");
            }
            let token = verifier.compute_token(from.get(), to.get(), amount.get(), seq);
            let auth = pending
                .authorize(token.as_slice(), &verifier)
                .expect("تفويض صالح");
            let _ = queue.submit(auth);
        } else if let Some(req) = queue.drain_next() {
            let before_balances = [
                ledger.balance(BoundedIndex::<4>::new(0).unwrap()),
                ledger.balance(BoundedIndex::<4>::new(1).unwrap()),
                ledger.balance(BoundedIndex::<4>::new(2).unwrap()),
                ledger.balance(BoundedIndex::<4>::new(3).unwrap()),
            ];
            let expected_seq = req.seq();
            match ledger.apply(req) {
                Ok(settled) => {
                    assert_eq!(settled.seq(), expected_seq);
                    assert_eq!(ledger.applied_txs(), prev_applied + 1);
                    prev_applied = ledger.applied_txs();
                }
                Err((_, _)) => {
                    // الذرية: عند الفشل لا يتغيّر أي رصيد
                    for (idx, expected_bal) in before_balances.into_iter().enumerate() {
                        let acc = BoundedIndex::<4>::new(idx).unwrap();
                        assert_eq!(ledger.balance(acc), expected_bal);
                    }
                    assert_eq!(ledger.applied_txs(), prev_applied);
                }
            }
        }

        // تحقق من ثوابت الدفتر والطابور بعد كل خطوة
        assert!(ledger.verify_conservation());
        assert_eq!(ledger.total_supply(), 10_000);
        let m = queue.metrics();
        assert_eq!(m.accepted, m.drained + (queue.queued_len() as u64));
    }

    // تفريغ ما تبقّى بعد الإغلاق المنظّم
    while let Some(req) = queue.drain_next() {
        let _ = ledger.apply(req);
        assert!(ledger.verify_conservation());
    }

    assert_eq!(queue.phase(), ServicePhase::Stopped);
    assert_eq!(queue.queued_len(), 0);
    let final_m = queue.metrics();
    assert_eq!(final_m.accepted, final_m.drained);
    assert!(final_m.rejected_shutdown > 0);
    assert!(ledger.applied_txs() > 0);
}
