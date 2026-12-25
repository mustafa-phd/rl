//! اختبارات ميزانية التخصيص الصفرية (`rl-alloc-counter`) لمسارات الرفض السريع في
//! [`DedicatedCpuPool::try_compute`] وتأطير [`read_frame_cancel_safe`] الصفري النسخ.

use bytes::BytesMut;
use level_04_tokio::async_internals::read_frame_cancel_safe;
use level_04_tokio::blocking_isolation::{BlockingError, DedicatedCpuPool};
use level_04_tokio::durable_queue::{
    DeadLetterOutcome, DurableJobStore, EnqueueOutcome, FailOutcome, JobId, LeaseToken,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::time::Instant;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

fn measure_allocs<T>(f: impl FnOnce() -> T) -> (T, AllocDelta) {
    ALLOC.measure_allocs(f)
}

/// يشغّل اختبارات ميزانية التخصيص تسلسليًا داخل دالة اختبار واحدة على خيط واحد
/// لضمان قياس حتمي خالٍ من ضجيج الاختبارات المتوازية.
#[test]
fn overload_closed_rejection_and_ready_frame_perform_zero_heap_allocations() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime");

    // 1) إثبات 0 تخصيصات عند رفض الحمل الزائد (`BlockingError::Overloaded`) في `DedicatedCpuPool::try_compute`
    let workers = const { NonZeroUsize::new(1).unwrap() };
    let queue_cap = const { NonZeroUsize::new(1).unwrap() };
    let pool =
        Arc::new(DedicatedCpuPool::new(workers, queue_cap).expect("spawn dedicated cpu pool"));

    let worker_entered = Arc::new(Barrier::new(2));
    let worker_release = Arc::new(Barrier::new(2));
    let entered_clone = Arc::clone(&worker_entered);
    let release_clone = Arc::clone(&worker_release);

    // تشغل المهمة الأولى العامل الوحيد وتُمسك به عند الحاجز
    let pool_for_active = Arc::clone(&pool);
    let active_thread = std::thread::spawn(move || {
        let rt_bg = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("bg rt");
        rt_bg.block_on(pool_for_active.try_compute(move || {
            entered_clone.wait();
            release_clone.wait();
            1usize
        }))
    });

    // انتظر حتى يسحب العامل المهمة الأولى ويدخل الحاجز
    worker_entered.wait();

    {
        // املأ الخانة الوحيدة في الطابور (capacity = 1) حتميًا باستطلاع واحد على الخيط الحالي
        let mut queued_fut = std::pin::pin!(pool.try_compute(|| 2usize));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(queued_fut.as_mut().poll(&mut cx), Poll::Pending));

        // الآن الطابور ممتلئ والعامل مشغول: يجب أن يرفض `try_compute` فورًا بصفر تخصيصات على الكومة!
        let (overloaded_res, overloaded_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(pool.try_compute(|| 123usize));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        assert_eq!(overloaded_res, Poll::Ready(Err(BlockingError::Overloaded)));
        assert_eq!(
            overloaded_delta,
            AllocDelta::ZERO,
            "overload rejection must allocate zero bytes on the heap"
        );

        // حرّر العامل وأكمل المهمتين ثم أغلق الطابور لاختبار الرفض المغلق
        worker_release.wait();
        assert_eq!(active_thread.join().unwrap(), Ok(1));
        assert_eq!(rt.block_on(queued_fut), Ok(2));
    }

    // 2) إثبات 0 تخصيصات عند إرسال مهمة إلى مجمّع مغلق (`BlockingError::Closed`)
    pool.close();
    let (closed_res, closed_delta) = measure_allocs(|| {
        let mut fut = std::pin::pin!(pool.try_compute(|| 456usize));
        let mut cx = Context::from_waker(Waker::noop());
        fut.as_mut().poll(&mut cx)
    });
    assert_eq!(closed_res, Poll::Ready(Err(BlockingError::Closed)));
    assert_eq!(
        closed_delta,
        AllocDelta::ZERO,
        "closed-pool rejection must allocate zero bytes on the heap"
    );

    let Ok(pool) = Arc::try_unwrap(pool) else {
        panic!("expected sole owner of pool");
    };
    rt.block_on(pool.shutdown());

    // 3) إثبات 0 تخصيصات نسخ للإطار في `read_frame_cancel_safe` عندما تكون البايتات جاهزة في `BytesMut`
    //    (بعد ترقية `BytesMut` الأولى لمرة واحدة إلى مخزن مشترك `KIND_ARC`، لا يُخصَّص أي بايت لإطارات `Bytes` اللاحقة)
    rt.block_on(async {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut buf = BytesMut::with_capacity(64);
        buf.extend_from_slice(b"WARMABCD1234");

        // تسخين أولي لترقية `BytesMut` الداخلية إلى `KIND_ARC` المشترك لمرة واحدة
        let warm = read_frame_cancel_safe(&mut server, &mut buf, 4, Duration::from_secs(1))
            .await
            .expect("warm read")
            .expect("warm 4-byte frame");
        assert_eq!(warm.as_ref(), b"WARM");

        let (res, frame_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(read_frame_cancel_safe(
                &mut server,
                &mut buf,
                4,
                Duration::from_secs(1),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        let frame = match res {
            Poll::Ready(Ok(Some(bytes))) => bytes,
            other => panic!("expected ready 4-byte frame, got {other:?}"),
        };
        assert_eq!(frame.as_ref(), b"ABCD");
        assert_eq!(&buf[..], b"1234");
        assert_eq!(
            frame_delta,
            AllocDelta::ZERO,
            "zero-copy Bytes framing via split_to().freeze() must not allocate"
        );
    });

    assert_durable_job_store_disk_and_memory_noops_zero_allocs();
}

/// يثبت عبر `rl-alloc-counter` أن استطلاعات `claim_next` الخاملة، وإدراجات `enqueue` المكرّرة،
/// وفحوص العقود المنتهية/القديمة على مخزن [`DurableJobStore`] المدعوم بالقرص (والذاكرة)
/// تُنجز بصفر تخصيصات كومة (`AllocDelta::ZERO`) وصفر كتابات قرص.
fn assert_durable_job_store_disk_and_memory_noops_zero_allocs() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread tokio runtime");

    let temp_dir = std::env::temp_dir().join(format!(
        "level_04_tokio_alloc_durable_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db_path = temp_dir.join("jobs.snapshot");
    let attempts = const { NonZeroU32::new(3).unwrap() };

    rt.block_on(async {
        let disk_store = DurableJobStore::open(&db_path)
            .await
            .expect("open disk-backed durable store");
        let mem_store = DurableJobStore::new();
        let t0 = Instant::now();

        for (label, store) in [("disk", &disk_store), ("memory", &mem_store)] {
            // 1) تهيئة مخزن غير فارغ بمهمة مؤجَّلة ومهمة مستأجَرة
            let EnqueueOutcome::Enqueued(dup_id) = store
                .enqueue(
                    "order:dup-key",
                    "payload-1",
                    attempts,
                    t0 + Duration::from_secs(60),
                )
                .await
                .expect("enqueue delayed job")
            else {
                panic!("expected fresh enqueue");
            };
            let EnqueueOutcome::Enqueued(leased_id) = store
                .enqueue("order:leased", "payload-2", attempts, t0)
                .await
                .expect("enqueue ready job")
            else {
                panic!("expected fresh enqueue");
            };
            let leased = store
                .claim_next("worker-1", Duration::from_secs(60), t0)
                .await
                .expect("claim job")
                .expect("leased job");
            assert_eq!(leased.id, leased_id);

            let stale_token = LeaseToken::new(leased.lease_token.get() + 99).unwrap();
            let missing_id = JobId::new(99_999).unwrap();

            // 2) سحب خامل (لا مهام جاهزة ولا عقود منتهية): يجب أن يكون AllocDelta::ZERO
            let (idle_res, idle_delta) = measure_allocs(|| {
                let mut fut = std::pin::pin!(store.claim_next(
                    "worker-idle",
                    Duration::from_secs(10),
                    t0 + Duration::from_secs(1),
                ));
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(idle_res, Poll::Ready(Ok(None)));
            assert_eq!(
                idle_delta,
                AllocDelta::ZERO,
                "{label}: idle claim_next must perform zero heap allocations"
            );

            // 3) إدراج مكرّر بنفس مفتاح عدم التكرار: يجب أن يكون AllocDelta::ZERO
            let (dup_res, dup_delta) = measure_allocs(|| {
                let mut fut =
                    std::pin::pin!(
                        store.enqueue("order:dup-key", "ignored-payload", attempts, t0,)
                    );
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(dup_res, Poll::Ready(Ok(EnqueueOutcome::Duplicate(dup_id))));
            assert_eq!(
                dup_delta,
                AllocDelta::ZERO,
                "{label}: duplicate enqueue must perform zero heap allocations"
            );

            // 4) انتقالات عقود قديمة/غير مطابقة (renew, ack, fail_or_dlq, dead_letter, release): AllocDelta::ZERO
            let (renew_res, renew_delta) = measure_allocs(|| {
                let mut fut = std::pin::pin!(store.renew_lease(
                    leased_id,
                    stale_token,
                    Duration::from_secs(10),
                    t0,
                ));
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(renew_res, Poll::Ready(Ok(false)));
            assert_eq!(renew_delta, AllocDelta::ZERO);

            let (ack_res, ack_delta) = measure_allocs(|| {
                let mut fut = std::pin::pin!(store.ack_completed(missing_id, stale_token));
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(ack_res, Poll::Ready(Ok(false)));
            assert_eq!(ack_delta, AllocDelta::ZERO);

            let (fail_res, fail_delta) = measure_allocs(|| {
                let mut fut = std::pin::pin!(store.fail_or_dlq(
                    leased_id,
                    stale_token,
                    "stale error must not allocate",
                    Duration::from_secs(5),
                    t0,
                ));
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(fail_res, Poll::Ready(Ok(FailOutcome::StaleLeaseIgnored)));
            assert_eq!(fail_delta, AllocDelta::ZERO);

            let (dlq_res, dlq_delta) = measure_allocs(|| {
                let mut fut = std::pin::pin!(store.dead_letter(
                    leased_id,
                    stale_token,
                    "stale permanent error must not allocate",
                ));
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(
                dlq_res,
                Poll::Ready(Ok(DeadLetterOutcome::StaleLeaseIgnored))
            );
            assert_eq!(dlq_delta, AllocDelta::ZERO);

            let (rel_res, rel_delta) = measure_allocs(|| {
                let mut fut = std::pin::pin!(store.release_lease(leased_id, stale_token, t0));
                let mut cx = Context::from_waker(Waker::noop());
                fut.as_mut().poll(&mut cx)
            });
            assert_eq!(rel_res, Poll::Ready(Ok(false)));
            assert_eq!(rel_delta, AllocDelta::ZERO);
        }

        // 5) إثبات 0 تخصيصات كومة على المسار الساخن لسحب/استرداد/تمديد/تحرير/تأكيد المهام في الذاكرة
        //    (يثبت أن `apply_wal_entry(WalEntry::Claim)` لا ينسخ `JobStatus` ولا يخصّص على الكومة)
        let hot_store = DurableJobStore::new();
        let worker_id: Arc<str> = Arc::from("worker-hot");
        let t_hot = Instant::now();
        // تسخين فهارس BTreeSet و VecDeque بمهام تمهيدية حتى لا تخصّص العقد الجذرية أثناء القياس
        let EnqueueOutcome::Enqueued(warm_done) = hot_store
            .enqueue("hot:warm-done", "p", attempts, t_hot)
            .await
            .expect("enqueue warm_done")
        else {
            panic!("expected fresh enqueue");
        };
        let warm_leased = hot_store
            .claim_next(Arc::clone(&worker_id), Duration::from_secs(60), t_hot)
            .await
            .expect("claim warm_done")
            .expect("warm_done leased");
        assert_eq!(warm_leased.id, warm_done);
        assert!(
            hot_store
                .ack_completed(warm_leased.id, warm_leased.lease_token)
                .await
                .expect("ack warm_done")
        );

        // إبقاء مهمة مستأجَرة وأخرى مؤجّلة في الفهارس للحفاظ على العقد الجذرية مخصّصة مسبقًا
        hot_store
            .enqueue("hot:anchor-leased", "p", attempts, t_hot)
            .await
            .expect("enqueue anchor leased");
        let _anchor_leased = hot_store
            .claim_next(Arc::clone(&worker_id), Duration::from_secs(600), t_hot)
            .await
            .expect("claim anchor leased")
            .expect("anchor leased");
        hot_store
            .enqueue(
                "hot:anchor-queued",
                "p",
                attempts,
                t_hot + Duration::from_secs(600),
            )
            .await
            .expect("enqueue anchor queued");

        let EnqueueOutcome::Enqueued(target_id) = hot_store
            .enqueue("hot:target", "payload-hot", attempts, t_hot)
            .await
            .expect("enqueue target")
        else {
            panic!("expected fresh enqueue");
        };

        let (claim_res, claim_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(hot_store.claim_next(
                Arc::clone(&worker_id),
                Duration::from_secs(10),
                t_hot,
            ));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        let leased = match claim_res {
            Poll::Ready(Ok(Some(job))) => job,
            other => panic!("expected claimed target job, got {other:?}"),
        };
        assert_eq!(leased.id, target_id);
        assert_eq!(
            claim_delta,
            AllocDelta::ZERO,
            "hot-path claim_next / apply_wal_entry(Claim) must perform zero heap allocations"
        );

        let (renew_ok_res, renew_ok_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(hot_store.renew_lease(
                leased.id,
                leased.lease_token,
                Duration::from_secs(10),
                t_hot + Duration::from_secs(1),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        assert_eq!(renew_ok_res, Poll::Ready(Ok(true)));
        assert_eq!(
            renew_ok_delta,
            AllocDelta::ZERO,
            "hot-path renew_lease must perform zero heap allocations"
        );

        let (reclaim_res, reclaim_delta) = measure_allocs(|| {
            let mut fut = std::pin::pin!(hot_store.claim_next(
                Arc::clone(&worker_id),
                Duration::from_secs(10),
                t_hot + Duration::from_secs(20),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        let reclaimed = match reclaim_res {
            Poll::Ready(Ok(Some(job))) => job,
            other => panic!("expected reclaimed target job, got {other:?}"),
        };
        assert_eq!(reclaimed.id, target_id);
        assert_eq!(
            reclaim_delta,
            AllocDelta::ZERO,
            "hot-path expired-lease reclaim must perform zero heap allocations"
        );

        let (ack_ok_res, ack_ok_delta) = measure_allocs(|| {
            let mut fut =
                std::pin::pin!(hot_store.ack_completed(reclaimed.id, reclaimed.lease_token));
            let mut cx = Context::from_waker(Waker::noop());
            fut.as_mut().poll(&mut cx)
        });
        assert_eq!(ack_ok_res, Poll::Ready(Ok(true)));
        assert_eq!(
            ack_ok_delta,
            AllocDelta::ZERO,
            "hot-path ack_completed must perform zero heap allocations"
        );
    });

    let _ = std::fs::remove_dir_all(&temp_dir);
}
