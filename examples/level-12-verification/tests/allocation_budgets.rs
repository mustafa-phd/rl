use std::future::Future;
use std::mem::size_of;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use level_12_verification::fuzz::fuzz_target_bytes;
use level_12_verification::protocol::{
    Frame, FrameKind, FrameRef, MAX_PAYLOAD_LEN, ProtocolError, decode_exact,
};
use level_12_verification::service::{
    BackpressurePolicy, CapstoneService, FrameLease, ServiceConfig, ServiceError,
};
use tokio::sync::Notify;

fn poll_zero_allocs<F: Future>(label: &str, fut: F) -> Poll<F::Output> {
    tokio::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    ALLOC.assert_zero_allocs(label, || fut.as_mut().poll(&mut cx))
}

fn assert_frame_lease_and_to_owned_zero_allocs(max_payload: &[u8; MAX_PAYLOAD_LEN]) {
    assert!(
        size_of::<FrameLease>() <= 32,
        "FrameLease must be <= 32 bytes, got {}",
        size_of::<FrameLease>()
    );

    let frame_ref = FrameRef::new(FrameKind::Telemetry, 7, max_payload).expect("valid FrameRef");
    let owned = ALLOC.assert_zero_allocs("FrameRef::to_owned_frame", || frame_ref.to_owned_frame());
    assert_eq!(owned.kind(), FrameKind::Telemetry);
    assert_eq!(owned.seq(), 7);
    assert_eq!(owned.payload(), max_payload);
}

async fn assert_service_submit_raw_zero_allocs(max_payload: [u8; MAX_PAYLOAD_LEN]) {
    let worker_started = Arc::new(Notify::new());
    let worker_release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let release_clone = Arc::clone(&worker_release);

    let service = CapstoneService::<4>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::RejectWhenFull,
        },
        move |frame| {
            let started = Arc::clone(&started_clone);
            let release = Arc::clone(&release_clone);
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    release.notified().await;
                }
            }
        },
    );
    let handle = service.handle();

    let wire_gate = Frame::new(FrameKind::Command, 1, b"gate").unwrap().encode();
    let wire_small = Frame::new(FrameKind::Telemetry, 2, b"cpu=42%")
        .unwrap()
        .encode();
    let wire_full = Frame::new(FrameKind::Telemetry, 3, max_payload)
        .unwrap()
        .encode();
    let wire_hb = Frame::new(FrameKind::Heartbeat, 4, []).unwrap().encode();
    let wire_4th = Frame::new(FrameKind::Command, 5, b"slot-4")
        .unwrap()
        .encode();
    let wire_overflow = Frame::new(FrameKind::Command, 6, b"full").unwrap().encode();

    handle.submit_raw(&wire_gate).await.expect("gate accepted");
    worker_started.notified().await;

    for (label, wire) in [
        ("small payload", &wire_small),
        ("max 1024B payload", &wire_full),
        ("empty heartbeat", &wire_hb),
        ("fourth queued slot", &wire_4th),
    ] {
        let dec = ALLOC.assert_zero_allocs(label, || decode_exact(wire));
        assert!(dec.is_ok());

        let poll = poll_zero_allocs(label, handle.submit_raw(wire));
        assert_eq!(
            poll,
            Poll::Ready(Ok(())),
            "submit_raw({label}) must complete synchronously on RejectWhenFull"
        );
    }

    let overflow_poll = poll_zero_allocs(
        "ServiceHandle::submit_raw(BackpressureFull)",
        handle.submit_raw(&wire_overflow),
    );
    assert_eq!(
        overflow_poll,
        Poll::Ready(Err(ServiceError::BackpressureFull))
    );

    let bad_poll = poll_zero_allocs(
        "ServiceHandle::submit_raw(ProtocolError)",
        handle.submit_raw(b"bad"),
    );
    assert_eq!(
        bad_poll,
        Poll::Ready(Err(ServiceError::Protocol(
            ProtocolError::TruncatedHeader {
                actual: 3,
                expected: 12,
            }
        )))
    );

    worker_release.notify_one();
    let report = service.shutdown().await.expect("graceful shutdown");
    assert_eq!(report.frames_accepted, 5);
    assert_eq!(report.frames_processed, 5);
    assert_eq!(report.frames_rejected_backpressure, 1);
    assert_eq!(report.frames_rejected_protocol, 1);

    let large_service =
        CapstoneService::<64>::spawn(ServiceConfig::default(), |frame| async move {
            assert_eq!(frame.seq(), 2);
            assert_eq!(frame.payload(), b"cpu=42%");
        });
    large_service
        .handle()
        .submit_raw(&wire_small)
        .await
        .expect("N=64 service accepts frame");
    let large_report = large_service.shutdown().await.expect("N=64 shutdown");
    assert_eq!(large_report.frames_processed, 1);
}

async fn assert_wait_with_timeout_steady_state_zero_allocs(max_payload: [u8; MAX_PAYLOAD_LEN]) {
    let worker_started = Arc::new(Notify::new());
    let worker_release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let release_clone = Arc::clone(&worker_release);

    let service = CapstoneService::<2>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(std::time::Duration::ZERO),
        },
        move |frame| {
            let started = Arc::clone(&started_clone);
            let release = Arc::clone(&release_clone);
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    release.notified().await;
                }
            }
        },
    );
    let handle = service.handle();

    let wire_gate = Frame::new(FrameKind::Command, 1, b"gate").unwrap().encode();
    let wire_a = Frame::new(FrameKind::Telemetry, 2, b"steady-a")
        .unwrap()
        .encode();
    let wire_b = Frame::new(FrameKind::Telemetry, 3, max_payload)
        .unwrap()
        .encode();
    let wire_full = Frame::new(FrameKind::Command, 4, b"timeout")
        .unwrap()
        .encode();

    handle.submit_raw(&wire_gate).await.expect("gate accepted");
    worker_started.notified().await;

    for (label, wire) in [
        ("WaitWithTimeout steady-state small", &wire_a),
        ("WaitWithTimeout steady-state 1024B", &wire_b),
    ] {
        let poll = poll_zero_allocs(label, handle.submit_raw(wire));
        assert_eq!(
            poll,
            Poll::Ready(Ok(())),
            "submit_raw({label}) must complete with zero heap allocations"
        );
    }

    // تحت سعة ممتلئة مع Duration::ZERO: لا يحتجز المسار أي FrameLease ولا يخصّص أي ذاكرة كومة
    // قبل رفضه بـ BackpressureTimeout.
    let timeout_res = handle.submit_raw(&wire_full).await;
    assert_eq!(timeout_res, Err(ServiceError::BackpressureTimeout));

    worker_release.notify_one();
    let report = service.shutdown().await.expect("graceful shutdown");
    assert_eq!(report.frames_accepted, 3);
    assert_eq!(report.frames_processed, 3);
    assert_eq!(report.frames_rejected_backpressure, 1);
}

fn assert_fuzz_target_bytes_zero_allocs(max_payload: [u8; MAX_PAYLOAD_LEN]) {
    let wire_small = Frame::new(FrameKind::Telemetry, 2, b"cpu=42%")
        .unwrap()
        .encode();
    let wire_full = Frame::new(FrameKind::Telemetry, 3, max_payload)
        .unwrap()
        .encode();
    let wire_hb = Frame::new(FrameKind::Heartbeat, 4, []).unwrap().encode();
    let mut concat_stream = Vec::new();
    for _ in 0..10 {
        concat_stream.extend_from_slice(&wire_small);
    }

    for (label, input) in [
        (
            "fuzz_target_bytes(valid small frame)",
            wire_small.as_slice(),
        ),
        ("fuzz_target_bytes(valid 1024B frame)", wire_full.as_slice()),
        (
            "fuzz_target_bytes(valid empty heartbeat)",
            wire_hb.as_slice(),
        ),
        (
            "fuzz_target_bytes(concatenated stream with backpressure)",
            concat_stream.as_slice(),
        ),
        (
            "fuzz_target_bytes(malformed bytes)",
            b"RL\x01\x01\x00\x00\x00\x01\xFF\xFFbad".as_slice(),
        ),
    ] {
        let fuzz_report = ALLOC.assert_zero_allocs(label, || fuzz_target_bytes(input));
        assert_eq!(fuzz_report.frames_enqueued, fuzz_report.frames_dequeued);
    }
}

fn assert_single_slab_startup_and_steady_worker_allocs(
    rt: &tokio::runtime::Runtime,
    max_payload: [u8; MAX_PAYLOAD_LEN],
) {
    // التحقق من أن إنشاء الخدمة يخصص شريحة متصلة واحدة O(1) لا تعتمد على N (وليس 2 * N تخصيصات).
    let ((svc_small, small_stats), (svc_large, large_stats)) = rt.block_on(async {
        (
            ALLOC.measure_stats(|| {
                CapstoneService::<4>::spawn(ServiceConfig::default(), |_| async {})
            }),
            ALLOC.measure_stats(|| {
                CapstoneService::<64>::spawn(ServiceConfig::default(), |_| async {})
            }),
        )
    });
    assert_eq!(
        small_stats.to_delta(),
        large_stats.to_delta(),
        "single contiguous slab startup must use O(1) allocations independent of N: N=4={:?}, N=64={:?}",
        small_stats.to_delta(),
        large_stats.to_delta(),
    );
    assert!(
        large_stats.allocs <= 10,
        "N=64 startup allocated {} blocks (expected O(1) single-slab startup, not 2*N)",
        large_stats.allocs
    );
    assert!(
        large_stats.bytes_allocated > small_stats.bytes_allocated + 50 * MAX_PAYLOAD_LEN,
        "N=64 contiguous slab must inline payloads inside the single slab"
    );
    rt.block_on(async {
        let _ = svc_small.shutdown().await.expect("N=4 shutdown");
        let _ = svc_large.shutdown().await.expect("N=64 shutdown");
    });

    // التحقق من أن المسار المستقر الكامل (إدراج المنتِج + استئجار العامل + قراءة الحمولة + Drop لـ FrameLease)
    // يعمل بصفر تخصيصات كومة (AllocDelta::ZERO) داخل نطاق قياس واحد على خيط تشغيل واحد.
    let done = Arc::new(Notify::new());
    let done_clone = Arc::clone(&done);
    let service = rt.block_on(async {
        CapstoneService::<4>::spawn(ServiceConfig::default(), move |lease| {
            let done = Arc::clone(&done_clone);
            async move {
                assert_eq!(lease.payload().len(), MAX_PAYLOAD_LEN);
                assert_eq!(lease.payload(), &[0xABu8; MAX_PAYLOAD_LEN]);
                done.notify_one();
            }
        })
    });
    let handle = service.handle();
    let wire_full = Frame::new(FrameKind::Telemetry, 99, max_payload)
        .unwrap()
        .encode();

    // دورة إحماء أولى لتسجيل مهمة العامل داخل المجدول قبل قياس الحالة المستقرة.
    rt.block_on(async {
        handle.submit_raw(&wire_full).await.expect("warmup frame");
        done.notified().await;
    });

    let (_, steady_delta) = ALLOC.measure_allocs(|| {
        rt.block_on(async {
            handle
                .submit_raw(&wire_full)
                .await
                .expect("steady submit_raw 1024B");
            done.notified().await;
        });
    });
    assert_eq!(
        steady_delta,
        rl_alloc_counter::AllocDelta::ZERO,
        "end-to-end producer submit_raw + worker materialize_lease + FrameLease::drop must allocate zero heap blocks"
    );

    let report = rt.block_on(service.shutdown()).expect("steady shutdown");
    assert_eq!(report.frames_accepted, 2);
    assert_eq!(report.frames_processed, 2);
}

fn assert_concurrent_multi_lease_zero_allocs(rt: &tokio::runtime::Runtime) {
    // التحقق من أن الاحتفاظ بعدة مقابض FrameLease حيّة بالتزامن (3 مقابض بحمولة 1024B لكل منها)
    // لا يُطلق أي تخصيص كومة احتياطي (AllocDelta::ZERO) بفضل استعارة الشريحة المباشرة.
    let retained: Arc<std::sync::Mutex<Vec<FrameLease>>> =
        Arc::new(std::sync::Mutex::new(Vec::with_capacity(4)));
    let retained_worker = Arc::clone(&retained);
    let lease_ready = Arc::new(Notify::new());
    let lease_ready_worker = Arc::clone(&lease_ready);

    let service = rt.block_on(async {
        CapstoneService::<4>::spawn(ServiceConfig::default(), move |lease| {
            let retained = Arc::clone(&retained_worker);
            let ready = Arc::clone(&lease_ready_worker);
            async move {
                if lease.seq() > 0 {
                    retained
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(lease);
                }
                ready.notify_one();
            }
        })
    });
    let handle = service.handle();

    let wire_warmup = Frame::new(FrameKind::Heartbeat, 0, []).unwrap().encode();
    let wire_1 = Frame::new(FrameKind::Telemetry, 1, [0x11u8; MAX_PAYLOAD_LEN])
        .unwrap()
        .encode();
    let wire_2 = Frame::new(FrameKind::Telemetry, 2, [0x22u8; MAX_PAYLOAD_LEN])
        .unwrap()
        .encode();
    let wire_3 = Frame::new(FrameKind::Telemetry, 3, [0x33u8; MAX_PAYLOAD_LEN])
        .unwrap()
        .encode();

    // إحماء مهمة العامل قبل بدء القياس.
    rt.block_on(async {
        handle.submit_raw(&wire_warmup).await.expect("warmup");
        lease_ready.notified().await;
    });

    let (_, multi_lease_delta) = ALLOC.measure_allocs(|| {
        rt.block_on(async {
            for wire in [&wire_1, &wire_2, &wire_3] {
                handle.submit_raw(wire).await.expect("multi-lease submit");
                lease_ready.notified().await;
            }
            let mut guard = retained
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(guard.len(), 3);
            assert_eq!(guard[0].seq(), 1);
            assert_eq!(guard[0].payload(), &[0x11u8; MAX_PAYLOAD_LEN]);
            assert_eq!(guard[1].seq(), 2);
            assert_eq!(guard[1].payload(), &[0x22u8; MAX_PAYLOAD_LEN]);
            assert_eq!(guard[2].seq(), 3);
            assert_eq!(guard[2].payload(), &[0x33u8; MAX_PAYLOAD_LEN]);
            guard.clear();
        });
    });
    assert_eq!(
        multi_lease_delta,
        rl_alloc_counter::AllocDelta::ZERO,
        "holding 3 concurrent FrameLease handles and dropping them must incur zero heap allocations"
    );

    let report = rt
        .block_on(service.shutdown())
        .expect("multi-lease shutdown");
    assert_eq!(report.frames_accepted, 4);
    assert_eq!(report.frames_processed, 4);
}

rl_alloc_counter::allocation_budget_suite! {
    /// Runs all level-12-verification allocation budget assertions on a single-threaded Tokio
    /// runtime so the global `CountingAllocator` observes deterministic zero-allocation counts
    /// on `FrameRef::to_owned_frame`, `ServiceHandle::submit_raw`, worker `FrameLease` lifecycle,
    /// concurrent multi-lease overlap, and `fuzz_target_bytes`.
    test level_12_submit_raw_zero_heap_allocations {
    let max_payload = [0xABu8; MAX_PAYLOAD_LEN];
    assert_frame_lease_and_to_owned_zero_allocs(&max_payload);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread runtime");
    rt.block_on(assert_service_submit_raw_zero_allocs(max_payload));
    rt.block_on(assert_wait_with_timeout_steady_state_zero_allocs(
        max_payload,
    ));
    assert_single_slab_startup_and_steady_worker_allocs(&rt, max_payload);
    assert_concurrent_multi_lease_zero_allocs(&rt);
    assert_fuzz_target_bytes_zero_allocs(max_payload);
}
}
