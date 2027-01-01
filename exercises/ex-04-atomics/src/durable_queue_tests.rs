use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn parsed_durable_queue() -> ex_guard_kit::ParsedSource {
    ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("durable_queue.rs"))
}

#[test]
fn fenced_lease_rejects_stale_tokens_and_double_ack_across_jobs() {
    let ast = parsed_durable_queue();
    ast.assert_non_exhaustive(
        "src/durable_queue.rs",
        &["LeaseAckError", "LeaseClaimError"],
    )
    .expect("حارس #[non_exhaustive] على LeaseAckError و LeaseClaimError");

    let mut tracker = FencedLeaseTracker::new();
    let mut foreign_tracker = FencedLeaseTracker::new();
    let foreign_lease = foreign_tracker
        .claim_lease(404)
        .expect("foreign tracker lease for job 404 must succeed");
    assert_eq!(
        tracker.ack_lease(foreign_lease),
        Err(LeaseAckError::UnknownJob(404))
    );
    assert!(!tracker.is_completed(10));

    let l1 = tracker
        .claim_lease(10)
        .expect("first lease for job 10 must succeed");
    let l2 = tracker
        .claim_lease(20)
        .expect("first lease for job 20 must succeed");
    assert_eq!(l1.job_id(), 10);
    assert_eq!(l2.job_id(), 20);
    assert!(
        l2.fencing_token() > l1.fencing_token(),
        "يجب أن تتزايد أرقام التسييج بصرامة عبر المهام"
    );

    // انتهت مهلة العامل الأول للمهمة 10 فاستلمها عامل أحدث برقم تسييج أعلى
    let l3 = tracker
        .claim_lease(10)
        .expect("reclaimed lease for job 10 must succeed");
    let (t1, t3) = (l1.fencing_token(), l3.fencing_token());
    assert!(
        t3 > l2.fencing_token(),
        "إعادة التأجير يجب أن تصدر رقم تسييج أعلى بصرامة"
    );

    // رفض العامل المتأخر صاحب المقبض القديم l1
    assert_eq!(
        tracker.ack_lease(l1),
        Err(LeaseAckError::StaleToken {
            expected: t3,
            got: t1
        })
    );
    assert!(!tracker.is_completed(10));

    // نجاح العامل الأحدث صاحب المقبض l3 ورفض إعادة التأجير
    assert_eq!(tracker.ack_lease(l3), Ok(()));
    assert!(tracker.is_completed(10));
    assert_eq!(
        tracker.claim_lease(10),
        Err(LeaseClaimError::AlreadyCompleted)
    );

    // تأكيد متأخر لمقبض قديم بعد اكتمال المهمة يعيد AlreadyCompleted
    let l_old = tracker
        .claim_lease(30)
        .expect("first lease for job 30 must succeed");
    let l_new = tracker
        .claim_lease(30)
        .expect("reclaimed lease for job 30 must succeed");
    assert_eq!(tracker.ack_lease(l_new), Ok(()));
    assert_eq!(
        tracker.ack_lease(l_old),
        Err(LeaseAckError::AlreadyCompleted)
    );

    // المهمة المستقلة 20 ما زالت قابلة للتأكيد بمقبضها l2
    assert_eq!(tracker.ack_lease(l2), Ok(()));
    assert!(tracker.is_completed(20));
}

#[test]
fn fenced_lease_tracker_rejects_new_jobs_past_max_leases() {
    let mut tracker = FencedLeaseTracker::with_capacity(2);
    assert_eq!(tracker.max_leases(), 2);

    let l1 = tracker.claim_lease(1).expect("job 1 fits in capacity 2");
    let _l2 = tracker.claim_lease(2).expect("job 2 fits in capacity 2");

    // تجديد عقد لمهمة قائمة بالفعل لا يستهلك مقعدًا جديدًا
    let l1_renewed = tracker
        .claim_lease(1)
        .expect("renewing existing job 1 must succeed at capacity");
    assert!(l1_renewed.fencing_token() > l1.fencing_token());

    // مهمة جديدة ثالثة تتجاوز السقف وتُرفض بفشل مغلق
    assert_eq!(
        tracker.claim_lease(3),
        Err(LeaseClaimError::CapacityExceeded { max: 2 })
    );
}

#[test]
fn wal_replay_filters_checkpoint_and_truncates_torn_tails() {
    let f1 = encode_wal_frame(1, b"charge-101");
    let f2 = encode_wal_frame(2, b"");
    let f3 = encode_wal_frame(3, b"invoice-303");
    let valid_prefix_len = f1.len() + f2.len() + f3.len();

    // سيناريو 1: ذيل ممزّق ببايتين ناقصين بعد 3 إطارات سليمة
    let mut wal = [f1.as_slice(), f2.as_slice(), f3.as_slice(), &[0x99, 0x00]].concat();
    let replayed = replay_wal_and_truncate(&mut wal, 1);
    assert_eq!(
        replayed,
        vec![(2, Vec::new()), (3, b"invoice-303".to_vec())]
    );
    assert_eq!(
        wal.len(),
        valid_prefix_len,
        "يجب قطع الذيل الممزّق عند آخر حد إطار سليم بالضبط"
    );

    // سيناريو 2: إطار يدّعي طولًا أكبر من المتبقي في المخزن (قطع منتصف الإطار)
    let mut torn_mid = [
        f1.as_slice(),
        &20u32.to_le_bytes(),
        &4u64.to_le_bytes(),
        b"half",
    ]
    .concat();
    let replayed_mid = replay_wal_and_truncate(&mut torn_mid, 0);
    assert_eq!(replayed_mid, vec![(1, b"charge-101".to_vec())]);
    assert_eq!(torn_mid.len(), f1.len());

    // سيناريو 3: طول إطار غير صالح (< 8) يوقف الإعادة ويقطع الذيل الفاسد
    let mut invalid_len_wal = [f2.as_slice(), &4u32.to_le_bytes(), &[1, 2, 3, 4]].concat();
    let replayed_bad = replay_wal_and_truncate(&mut invalid_len_wal, 0);
    assert_eq!(replayed_bad, vec![(2, Vec::new())]);
    assert_eq!(invalid_len_wal.len(), f2.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_bounded_jobs_caps_concurrency_and_finishes_in_flight_work() {
    let (job_tx, job_rx) = mpsc::channel(16);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicUsize::new(0));
    let cap_reached = Arc::new(tokio::sync::Notify::new());

    for job in 1..=12u64 {
        job_tx.send(job).await.unwrap();
    }

    let active_w = Arc::clone(&active);
    let peak_w = Arc::clone(&peak);
    let started_w = Arc::clone(&started);
    let notify_w = Arc::clone(&cap_reached);

    let runner = tokio::spawn(drain_bounded_jobs(job_rx, 3, shutdown_rx, move |job| {
        let active = Arc::clone(&active_w);
        let peak = Arc::clone(&peak_w);
        let started = Arc::clone(&started_w);
        let notify = Arc::clone(&notify_w);
        async move {
            let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
            peak.fetch_max(cur, Ordering::AcqRel);
            if started.fetch_add(1, Ordering::AcqRel) + 1 == 3 {
                notify.notify_one();
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            active.fetch_sub(1, Ordering::AcqRel);
            job * 100
        }
    }));

    tokio::time::timeout(Duration::from_secs(2), cap_reached.notified())
        .await
        .expect("workers did not reach concurrency cap of 3");
    shutdown_tx.send(true).unwrap();

    let results = tokio::time::timeout(Duration::from_secs(2), runner)
        .await
        .expect("drain_bounded_jobs did not shut down cleanly in time")
        .expect("runner task panicked");

    assert!(
        peak.load(Ordering::Acquire) <= 3,
        "تجاوز التزامن الفعلي السقف 3: {}",
        peak.load(Ordering::Acquire)
    );
    assert_eq!(
        active.load(Ordering::Acquire),
        0,
        "يجب تصريف كل المهام الجارية قبل العودة من الإغلاق"
    );
    assert!(
        results.len() >= 3 && results.len() < 12,
        "يجب إكمال المهام المقبولة ({}) والتوقف عن قبول بقية المهام بعد إشارة الإغلاق",
        results.len()
    );
    for val in results {
        assert_eq!(val % 100, 0);
    }

    // سيناريو إضافي: إغلاق القناة طبيعيًا دون shutdown يجب أن يُكمل جميع المهام
    let (tx2, rx2) = mpsc::channel(4);
    let (_sd_tx2, sd_rx2) = watch::channel(false);
    for job in [7u64, 11, 13] {
        tx2.send(job).await.unwrap();
    }
    drop(tx2);

    let mut all = drain_bounded_jobs(rx2, 2, sd_rx2, |job| async move { job + 1 }).await;
    all.sort_unstable();
    assert_eq!(all, vec![8, 12, 14]);
}
