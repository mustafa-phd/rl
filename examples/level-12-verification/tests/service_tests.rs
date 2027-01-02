#![cfg(test)]

use level_12_verification::protocol::{Frame, FrameKind, MAX_PAYLOAD_LEN, ProtocolError};
use level_12_verification::service::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

fn encode_test_frame(kind: FrameKind, seq: u32, payload: &[u8]) -> Vec<u8> {
    Frame::new(kind, seq, payload).unwrap().encode()
}

fn spawn_gated_service<const N: usize>(
    backpressure: BackpressurePolicy,
) -> (CapstoneService<N>, Arc<Notify>, Arc<Notify>) {
    let worker_started = Arc::new(Notify::new());
    let worker_release = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let release_clone = Arc::clone(&worker_release);
    let service = CapstoneService::<N>::spawn(ServiceConfig { backpressure }, move |frame| {
        let started = Arc::clone(&started_clone);
        let release = Arc::clone(&release_clone);
        async move {
            if frame.seq() == 1 {
                started.notify_one();
                release.notified().await;
            }
        }
    });
    (service, worker_started, worker_release)
}

fn spawn_submit_raw<const N: usize>(
    service: &CapstoneService<N>,
    wire: Vec<u8>,
) -> JoinHandle<Result<(), ServiceError>> {
    let waiter_handle = service.handle();
    tokio::spawn(async move { waiter_handle.submit_raw(&wire).await })
}

#[tokio::test]
async fn end_to_end_fifo_processing_and_malformed_resilience() {
    let processed = Arc::new(Mutex::new(Vec::<u32>::new()));
    let sink = Arc::clone(&processed);

    let service = CapstoneService::<4>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(1)),
        },
        move |frame| {
            let sink = Arc::clone(&sink);
            async move {
                sink.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(frame.seq());
            }
        },
    );
    let handle = service.handle();

    // رفض إطار تالف لا يعطّل الخدمة
    let err = handle.submit_raw(b"bad").await.unwrap_err();
    assert!(matches!(
        err,
        ServiceError::Protocol(ProtocolError::TruncatedHeader { .. })
    ));

    for seq in 1..=6u32 {
        let wire = encode_test_frame(FrameKind::Telemetry, seq, &[seq as u8]);
        handle.submit_raw(&wire).await.expect("accepted");
    }

    let report = service.shutdown().await.expect("graceful shutdown");
    assert_eq!(report.frames_accepted, 6);
    assert_eq!(report.frames_processed, 6);
    assert_eq!(report.frames_rejected_protocol, 1);
    assert_eq!(report.frames_rejected_backpressure, 0);

    assert_eq!(
        *processed.lock().unwrap_or_else(|e| e.into_inner()),
        [1, 2, 3, 4, 5, 6]
    );
}

#[tokio::test]
async fn backpressure_reject_when_full_enforces_bounded_capacity() {
    let (service, worker_started, worker_release) =
        spawn_gated_service::<2>(BackpressurePolicy::RejectWhenFull);
    let handle = service.handle();

    // الإطار 1 يسحبه العامل ويتوقف عند الحاجز
    handle
        .submit_raw(&encode_test_frame(FrameKind::Command, 1, &[1]))
        .await
        .unwrap();
    worker_started.notified().await;

    // الإطاران 2 و 3 يملآن الطابور ذي السعة 2
    for seq in 2..=3u32 {
        handle
            .submit_raw(&encode_test_frame(FrameKind::Command, seq, &[seq as u8]))
            .await
            .unwrap();
    }
    assert_eq!(handle.queued_len(), 2);

    // الإطار 4 يُرفض فورًا بضغط عكسي صريح
    assert_eq!(
        handle
            .submit_raw(&encode_test_frame(FrameKind::Command, 4, &[4]))
            .await,
        Err(ServiceError::BackpressureFull)
    );

    // إطلاق العامل ثم الإغلاق المنظّم لتفريغ كل الإطارات المقبولة
    worker_release.notify_one();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 3);
    assert_eq!(report.frames_processed, 3);
    assert_eq!(report.frames_rejected_backpressure, 1);
}

#[tokio::test]
async fn backpressure_wait_with_timeout_handles_timeout_and_recovery() {
    let (service, worker_started, worker_release) = spawn_gated_service::<1>(
        BackpressurePolicy::WaitWithTimeout(Duration::from_millis(25)),
    );
    let handle = service.handle();
    let mk = |seq: u32| encode_test_frame(FrameKind::Heartbeat, seq, &[]);

    handle.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle.submit_raw(&mk(2)).await.unwrap();

    // العامل ما يزال متوقفًا والطابور ممتلئ -> تنتهي المهلة دون تعليق دائم
    assert_eq!(
        handle.submit_raw(&mk(3)).await,
        Err(ServiceError::BackpressureTimeout)
    );

    // إرسال متزامن مع إطلاق العامل -> ينجح بمجرد توفر خانة
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        worker_release.notify_one();
    });
    handle.submit_raw(&mk(4)).await.unwrap();
    releaser.await.unwrap();

    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 3);
    assert_eq!(report.frames_processed, 3);
    assert_eq!(report.frames_rejected_backpressure, 1);
}

#[tokio::test]
async fn graceful_shutdown_rejects_new_frames_and_drains_existing() {
    let service = CapstoneService::<4>::spawn(ServiceConfig::default(), |_frame| async {
        tokio::time::sleep(Duration::from_millis(2)).await;
    });
    let handle = service.handle();

    for seq in 0..4u32 {
        handle
            .submit_raw(&encode_test_frame(FrameKind::Telemetry, seq, &[0x55]))
            .await
            .unwrap();
    }

    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 4);
    assert_eq!(report.frames_processed, 4);

    // أي إرسال بعد الإغلاق يُرفض بوضوح دون جمود
    let late = encode_test_frame(FrameKind::Heartbeat, 99, &[]);
    assert_eq!(
        handle.submit_raw(&late).await,
        Err(ServiceError::ShuttingDown)
    );
}

struct WorkerDropSignal {
    dropped: Arc<std::sync::atomic::AtomicBool>,
    notify: Arc<Notify>,
}

impl Drop for WorkerDropSignal {
    fn drop(&mut self) {
        self.dropped
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_one();
    }
}

#[tokio::test]
async fn dropping_service_without_shutdown_aborts_worker_cleanly() {
    let worker_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_dropped_notify = Arc::new(Notify::new());
    let drop_signal = WorkerDropSignal {
        dropped: Arc::clone(&worker_dropped),
        notify: Arc::clone(&worker_dropped_notify),
    };

    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), move |_frame| {
        let _keep_alive = &drop_signal;
        async {}
    });
    let handle = service.handle();

    // السماح للعامل بالدخول في حلقة الانتظار الخاملة قبل إسقاط الخدمة
    tokio::task::yield_now().await;
    assert!(!worker_dropped.load(std::sync::atomic::Ordering::Acquire));

    drop(service);

    tokio::time::timeout(Duration::from_millis(500), worker_dropped_notify.notified())
        .await
        .expect("worker task must be aborted when CapstoneService is dropped");
    assert!(worker_dropped.load(std::sync::atomic::Ordering::Acquire));

    let late = encode_test_frame(FrameKind::Heartbeat, 1, &[]);
    assert!(matches!(
        handle.submit_raw(&late).await,
        Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
    ));
}

#[tokio::test]
async fn dropping_service_wakes_blocked_waiters_and_rejects_new_submissions() {
    let mk = |seq: u32| encode_test_frame(FrameKind::Command, seq, &[seq as u8]);

    let worker_started = Arc::new(Notify::new());
    let worker_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_dropped_notify = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let drop_signal = WorkerDropSignal {
        dropped: Arc::clone(&worker_dropped),
        notify: Arc::clone(&worker_dropped_notify),
    };

    let service = CapstoneService::<1>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
        },
        move |frame| {
            let started = Arc::clone(&started_clone);
            let _keep_alive = &drop_signal;
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    std::future::pending::<()>().await;
                }
            }
        },
    );
    let handle = service.handle();

    // الإطار 1 يشغل العامل والإطار 2 يملأ الطابور ذي السعة 1
    handle.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle.submit_raw(&mk(2)).await.unwrap();
    assert_eq!(handle.queued_len(), 1);

    // الإطار 3 يدخل في انتظار WaitWithTimeout (مهلة 5 ثوانٍ)
    let blocked_submit = spawn_submit_raw(&service, mk(3));
    tokio::time::sleep(Duration::from_millis(10)).await;

    // إسقاط الخدمة دون shutdown يجب أن يوقظ المنتِج فورًا ويُلغي العامل
    drop(service);

    let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
        .await
        .expect("WaitWithTimeout waiter must wake immediately on service drop")
        .expect("waiter task should not panic");
    assert!(matches!(
        waiter_res,
        Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
    ));

    tokio::time::timeout(Duration::from_millis(500), worker_dropped_notify.notified())
        .await
        .expect("blocked worker task must be aborted on drop");
    assert!(worker_dropped.load(std::sync::atomic::Ordering::Acquire));

    assert!(matches!(
        handle.submit_raw(&mk(4)).await,
        Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
    ));
}

#[tokio::test]
async fn cancelled_shutdown_aborts_worker_on_drop() {
    let mk = |seq: u32| encode_test_frame(FrameKind::Telemetry, seq, &[seq as u8]);

    let worker_started = Arc::new(Notify::new());
    let worker_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_dropped_notify = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let drop_signal = WorkerDropSignal {
        dropped: Arc::clone(&worker_dropped),
        notify: Arc::clone(&worker_dropped_notify),
    };

    let service = CapstoneService::<1>::spawn(ServiceConfig::default(), move |frame| {
        let started = Arc::clone(&started_clone);
        let _keep_alive = &drop_signal;
        async move {
            if frame.seq() == 1 {
                started.notify_one();
                std::future::pending::<()>().await;
            }
        }
    });
    let handle = service.handle();

    handle.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    assert!(!worker_dropped.load(std::sync::atomic::Ordering::Acquire));

    // إلغاء shutdown().await عبر timeout يُسقط المستقبل ومعه CapstoneService،
    // فيتولّى Drop إلغاء مهمة العامل العالقة فورًا.
    let shutdown_timed_out = tokio::time::timeout(Duration::from_millis(20), service.shutdown())
        .await
        .is_err();
    assert!(shutdown_timed_out);

    tokio::time::timeout(Duration::from_millis(500), worker_dropped_notify.notified())
        .await
        .expect("worker task must be aborted when shutdown().await is cancelled");
    assert!(worker_dropped.load(std::sync::atomic::Ordering::Acquire));

    assert!(matches!(
        handle.submit_raw(&mk(2)).await,
        Err(ServiceError::ShuttingDown | ServiceError::WorkerExited)
    ));
}

#[tokio::test]
async fn backpressure_wait_with_max_timeout_empty_and_space_release() {
    let mk = |seq: u32| encode_test_frame(FrameKind::Heartbeat, seq, &[]);
    let (service, worker_started, worker_release) =
        spawn_gated_service::<1>(BackpressurePolicy::WaitWithTimeout(Duration::MAX));
    let handle = service.handle();

    // المسار السريع على طابور فارغ لا يجب أن ينهار بطفح Instant مع Duration::MAX
    handle.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle.submit_raw(&mk(2)).await.unwrap();
    assert_eq!(handle.queued_len(), 1);

    // المسار البطيء على طابور ممتلئ مع Duration::MAX ينتظر دون طفح ويستيقظ فور توفر خانة
    let blocked_submit = spawn_submit_raw(&service, mk(3));
    tokio::time::sleep(Duration::from_millis(10)).await;

    worker_release.notify_one();
    let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
        .await
        .expect("WaitWithTimeout(Duration::MAX) waiter must wake when space is released")
        .expect("waiter task should not panic");
    assert_eq!(waiter_res, Ok(()));

    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 3);
    assert_eq!(report.frames_processed, 3);
    assert_eq!(report.frames_rejected_backpressure, 0);
}

#[tokio::test]
async fn backpressure_wait_with_max_timeout_wakes_on_shutdown_and_worker_exit() {
    let mk = |seq: u32| encode_test_frame(FrameKind::Command, seq, &[seq as u8]);

    // 1) الإيقاظ عند الإغلاق المنظّم (shutdown)
    let (service_shutdown, worker_started, worker_release) =
        spawn_gated_service::<1>(BackpressurePolicy::WaitWithTimeout(Duration::MAX));
    let handle_shutdown = service_shutdown.handle();

    handle_shutdown.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle_shutdown.submit_raw(&mk(2)).await.unwrap();
    assert_eq!(handle_shutdown.queued_len(), 1);

    let blocked_submit = spawn_submit_raw(&service_shutdown, mk(3));
    tokio::time::sleep(Duration::from_millis(10)).await;

    let shutdown_task = tokio::spawn(service_shutdown.shutdown());
    let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
        .await
        .expect("WaitWithTimeout(Duration::MAX) waiter must wake immediately on shutdown")
        .expect("waiter task should not panic");
    assert_eq!(waiter_res, Err(ServiceError::ShuttingDown));

    worker_release.notify_one();
    let report = tokio::time::timeout(Duration::from_millis(500), shutdown_task)
        .await
        .expect("shutdown should drain queued frames after worker release")
        .expect("shutdown task should not panic")
        .expect("graceful shutdown should succeed");
    assert_eq!(report.frames_accepted, 2);
    assert_eq!(report.frames_processed, 2);
    assert_eq!(report.frames_rejected_backpressure, 0);

    // 2) الإيقاظ عند انهيار العامل (worker exit)
    let worker_started = Arc::new(Notify::new());
    let trigger_panic = Arc::new(Notify::new());
    let started_clone = Arc::clone(&worker_started);
    let panic_clone = Arc::clone(&trigger_panic);

    let service_panic = CapstoneService::<1>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::MAX),
        },
        move |frame| {
            let started = Arc::clone(&started_clone);
            let trigger = Arc::clone(&panic_clone);
            async move {
                if frame.seq() == 1 {
                    started.notify_one();
                    trigger.notified().await;
                    panic!("simulated worker panic under WaitWithTimeout(Duration::MAX)");
                }
            }
        },
    );
    let handle_panic = service_panic.handle();

    handle_panic.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle_panic.submit_raw(&mk(2)).await.unwrap();

    let blocked_submit = spawn_submit_raw(&service_panic, mk(3));
    tokio::time::sleep(Duration::from_millis(10)).await;

    trigger_panic.notify_one();
    let waiter_res = tokio::time::timeout(Duration::from_millis(500), blocked_submit)
        .await
        .expect("WaitWithTimeout(Duration::MAX) waiter must wake immediately on worker panic")
        .expect("waiter task should not panic");
    assert_eq!(waiter_res, Err(ServiceError::WorkerExited));
    assert_eq!(
        service_panic.shutdown().await,
        Err(ServiceError::WorkerExited)
    );
}

#[tokio::test]
async fn backpressure_wait_with_zero_timeout_empty_vs_full() {
    let mk = |seq: u32| encode_test_frame(FrameKind::Telemetry, seq, &[seq as u8]);
    let (service, worker_started, worker_release) =
        spawn_gated_service::<1>(BackpressurePolicy::WaitWithTimeout(Duration::ZERO));
    let handle = service.handle();

    // مع Duration::ZERO ينجح الإدراج على المسار السريع عند توفر خانة
    handle.submit_raw(&mk(1)).await.unwrap();
    worker_started.notified().await;
    handle.submit_raw(&mk(2)).await.unwrap();
    assert_eq!(handle.queued_len(), 1);

    // وعند امتلاء الطابور يعود فورًا بـ BackpressureTimeout
    let full_res = tokio::time::timeout(Duration::from_millis(500), handle.submit_raw(&mk(3)))
        .await
        .expect("WaitWithTimeout(Duration::ZERO) must not hang on full queue");
    assert_eq!(full_res, Err(ServiceError::BackpressureTimeout));

    worker_release.notify_one();
    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 2);
    assert_eq!(report.frames_processed, 2);
    assert_eq!(report.frames_rejected_backpressure, 1);
}

#[tokio::test]
async fn malformed_submit_after_shutdown_returns_shutting_down_without_mutating_metrics() {
    let service = CapstoneService::<2>::spawn(ServiceConfig::default(), |_frame| async {});
    let handle = service.handle();

    let valid = encode_test_frame(FrameKind::Heartbeat, 1, &[]);
    handle.submit_raw(&valid).await.unwrap();

    let report = service.shutdown().await.unwrap();
    assert_eq!(report.frames_accepted, 1);
    assert_eq!(report.frames_processed, 1);
    assert_eq!(report.frames_rejected_protocol, 0);

    // إرسال إطار تالف بعد الإغلاق يجب أن يعيد ShuttingDown دون تعديل عدادات البروتوكول
    assert_eq!(
        handle.submit_raw(b"bad").await,
        Err(ServiceError::ShuttingDown)
    );
    assert_eq!(handle.snapshot(), report);
    assert_eq!(handle.snapshot().frames_rejected_protocol, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_producer_saturated_backpressure_completes_without_slot_starvation() {
    const PRODUCERS: u32 = 16;
    const FRAMES_PER_PRODUCER: u32 = 25;
    const TOTAL_FRAMES: u64 = (PRODUCERS as u64) * (FRAMES_PER_PRODUCER as u64);

    let seen = Arc::new(Mutex::new(Vec::<u32>::with_capacity(TOTAL_FRAMES as usize)));
    let seen_sink = Arc::clone(&seen);

    // سعة طابور ضيقة جدًا (N = 2) مع 16 منتجًا متزامنًا لاختبار الضغط العكسي المكثف ومنع التجويع.
    let service = CapstoneService::<2>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
        },
        move |frame| {
            let sink = Arc::clone(&seen_sink);
            async move {
                // إبطاء طفيف مقصود لإشباع الطابور باستمرار ودفع المنتجين إلى مسار الانتظار.
                tokio::task::yield_now().await;
                sink.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(frame.seq());
            }
        },
    );

    let mut producer_tasks = Vec::with_capacity(PRODUCERS as usize);
    for producer_id in 0..PRODUCERS {
        let handle = service.handle();
        producer_tasks.push(tokio::spawn(async move {
            for offset in 0..FRAMES_PER_PRODUCER {
                let seq = producer_id * FRAMES_PER_PRODUCER + offset;
                let wire = encode_test_frame(FrameKind::Telemetry, seq, &[producer_id as u8; 32]);
                handle
                    .submit_raw(&wire)
                    .await
                    .expect("producer must not time out or starve under saturated backpressure");
            }
        }));
    }

    for task in producer_tasks {
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("multi-producer stress task timed out (possible starvation)")
            .expect("producer task must not panic");
    }

    let report = service.shutdown().await.expect("graceful shutdown");
    assert_eq!(report.frames_accepted, TOTAL_FRAMES);
    assert_eq!(report.frames_processed, TOTAL_FRAMES);
    assert_eq!(report.frames_rejected_backpressure, 0);
    assert_eq!(report.frames_rejected_protocol, 0);

    let mut seqs = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    seqs.sort_unstable();
    let expected: Vec<u32> = (0..TOTAL_FRAMES as u32).collect();
    assert_eq!(seqs, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_1kib_producers_preserve_slab_payload_integrity() {
    const PRODUCERS: u32 = 8;
    const FRAMES_PER_PRODUCER: u32 = 16;
    const TOTAL: u64 = (PRODUCERS as u64) * (FRAMES_PER_PRODUCER as u64);

    assert!(std::mem::size_of::<FrameLease>() <= 32);
    let mismatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mismatch_sink = Arc::clone(&mismatches);

    let service = CapstoneService::<8>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::WaitWithTimeout(Duration::from_secs(5)),
        },
        move |frame| {
            let sink = Arc::clone(&mismatch_sink);
            async move {
                let expected_byte = (frame.seq() & 0xFF) as u8;
                let payload = frame.payload();
                if payload.len() != MAX_PAYLOAD_LEN || payload.iter().any(|&b| b != expected_byte) {
                    sink.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        },
    );

    let mut tasks = Vec::with_capacity(PRODUCERS as usize);
    for producer_id in 0..PRODUCERS {
        let handle = service.handle();
        tasks.push(tokio::spawn(async move {
            for offset in 0..FRAMES_PER_PRODUCER {
                let seq = producer_id * FRAMES_PER_PRODUCER + offset;
                let body = [(seq & 0xFF) as u8; MAX_PAYLOAD_LEN];
                let wire = encode_test_frame(FrameKind::Telemetry, seq, &body);
                handle.submit_raw(&wire).await.expect("1 KiB submit ok");
            }
        }));
    }

    for task in tasks {
        task.await.expect("producer task must not panic");
    }

    let report = service.shutdown().await.expect("graceful shutdown");
    assert_eq!(report.frames_accepted, TOTAL);
    assert_eq!(report.frames_processed, TOTAL);
    assert_eq!(mismatches.load(std::sync::atomic::Ordering::Relaxed), 0);
}
