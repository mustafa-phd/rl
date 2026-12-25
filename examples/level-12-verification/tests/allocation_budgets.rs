use std::sync::Arc;

use level_12_verification::protocol::{
    Frame, FrameKind, FrameRef, MAX_PAYLOAD_LEN, ProtocolError, decode_exact,
};
use level_12_verification::service::{
    BackpressurePolicy, CapstoneService, ServiceConfig, ServiceError,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use tokio::sync::Notify;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs all level-12-verification allocation budget assertions on a single-threaded Tokio
/// runtime so the global `CountingAllocator` observes deterministic zero-allocation counts
/// on `FrameRef::to_owned_frame` and `ServiceHandle::submit_raw`.
#[test]
fn level_12_submit_raw_zero_heap_allocations() {
    // 1. Direct FrameRef::to_owned_frame with max 1024-byte payload performs zero heap allocations.
    let max_payload = [0xABu8; MAX_PAYLOAD_LEN];
    let frame_ref = FrameRef::new(FrameKind::Telemetry, 7, &max_payload).expect("valid FrameRef");
    let (owned, to_owned_delta) = ALLOC.measure_allocs(|| frame_ref.to_owned_frame());
    assert_eq!(
        to_owned_delta,
        AllocDelta::ZERO,
        "FrameRef::to_owned_frame must perform zero heap allocations: {to_owned_delta:?}"
    );
    assert_eq!(owned.kind(), FrameKind::Telemetry);
    assert_eq!(owned.seq(), 7);
    assert_eq!(owned.payload(), &max_payload);

    // 2. ServiceHandle::submit_raw performs zero heap allocations on accepted, backpressure-rejected,
    //    and protocol-rejected frames while holding (or avoiding) the queue MutexGuard.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current_thread runtime");

    rt.block_on(async {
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

        // Pre-encode wire frames outside the measured critical section.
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

        // Park the worker on frame 1 so subsequent submit_raw calls enqueue deterministically
        // without the worker polling concurrently during allocation measurement.
        handle.submit_raw(&wire_gate).await.expect("gate accepted");
        worker_started.notified().await;

        for (label, wire) in [
            ("small payload", &wire_small),
            ("max 1024B payload", &wire_full),
            ("empty heartbeat", &wire_hb),
            ("fourth queued slot", &wire_4th),
        ] {
            // Confirm decode_exact itself is also zero-alloc.
            let (dec, dec_delta) = ALLOC.measure_allocs(|| decode_exact(wire));
            assert!(dec.is_ok());
            assert_eq!(dec_delta, AllocDelta::ZERO, "decode_exact({label}): {dec_delta:?}");

            // Measure the full async submit_raw execution (including MutexGuard + try_push_with).
            let fut = handle.submit_raw(wire);
            tokio::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let (poll, delta) = ALLOC.measure_allocs(|| fut.as_mut().poll(&mut cx));
            assert_eq!(
                poll,
                std::task::Poll::Ready(Ok(())),
                "submit_raw({label}) must complete synchronously on RejectWhenFull"
            );
            assert_eq!(
                delta,
                AllocDelta::ZERO,
                "ServiceHandle::submit_raw({label}) must perform zero heap allocations: {delta:?}"
            );
        }

        // BackpressureFull rejection must also perform zero heap allocations.
        {
            let fut = handle.submit_raw(&wire_overflow);
            tokio::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let (poll, delta) = ALLOC.measure_allocs(|| fut.as_mut().poll(&mut cx));
            assert_eq!(
                poll,
                std::task::Poll::Ready(Err(ServiceError::BackpressureFull))
            );
            assert_eq!(
                delta,
                AllocDelta::ZERO,
                "ServiceHandle::submit_raw(BackpressureFull) must perform zero heap allocations: {delta:?}"
            );
        }

        // Protocol error rejection must also perform zero heap allocations.
        {
            let fut = handle.submit_raw(b"bad");
            tokio::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            let (poll, delta) = ALLOC.measure_allocs(|| fut.as_mut().poll(&mut cx));
            assert_eq!(
                poll,
                std::task::Poll::Ready(Err(ServiceError::Protocol(
                    ProtocolError::TruncatedHeader {
                        actual: 3,
                        expected: 12,
                    }
                )))
            );
            assert_eq!(
                delta,
                AllocDelta::ZERO,
                "ServiceHandle::submit_raw(ProtocolError) must perform zero heap allocations: {delta:?}"
            );
        }

        worker_release.notify_one();
        let report = service.shutdown().await.expect("graceful shutdown");
        assert_eq!(report.frames_accepted, 5);
        assert_eq!(report.frames_processed, 5);
        assert_eq!(report.frames_rejected_backpressure, 1);
        assert_eq!(report.frames_rejected_protocol, 1);
    });
}
