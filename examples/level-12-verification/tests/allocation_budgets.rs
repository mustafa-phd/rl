use std::mem::size_of;
use std::sync::Arc;

use level_12_verification::fuzz::fuzz_target_bytes;
use level_12_verification::protocol::{
    Frame, FrameKind, FrameRef, MAX_PAYLOAD_LEN, ProtocolError, decode_exact,
};
use level_12_verification::service::{
    BackpressurePolicy, CapstoneService, FrameLease, ServiceConfig, ServiceError,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};
use tokio::sync::Notify;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

/// Runs all level-12-verification allocation budget assertions on a single-threaded Tokio
/// runtime so the global `CountingAllocator` observes deterministic zero-allocation counts
/// on `FrameRef::to_owned_frame`, `ServiceHandle::submit_raw`, and `fuzz_target_bytes`.
#[test]
fn level_12_submit_raw_zero_heap_allocations() {
    // 0. Size guardrails: FrameLease must stay compact (<= 32 bytes) to keep worker futures small.
    assert!(
        size_of::<FrameLease>() <= 32,
        "FrameLease must be <= 32 bytes, got {}",
        size_of::<FrameLease>()
    );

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
    //    and protocol-rejected frames using the pre-allocated frame slot pool.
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

            // Measure the full async submit_raw execution (outside-mutex slot write + 8B queue push).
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

        // 3. CapstoneService::<64>::spawn runs cleanly without stack bloat.
        let large_service = CapstoneService::<64>::spawn(ServiceConfig::default(), |frame| async move {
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

        // 4. fuzz_target_bytes performs zero heap allocations on valid, concatenated, and malformed streams.
        let mut concat_stream = Vec::new();
        for _ in 0..10 {
            concat_stream.extend_from_slice(&wire_small);
        }
        for (label, input) in [
            ("valid small frame", wire_small.as_slice()),
            ("valid 1024B frame", wire_full.as_slice()),
            ("valid empty heartbeat", wire_hb.as_slice()),
            ("concatenated stream with backpressure", concat_stream.as_slice()),
            ("malformed bytes", b"RL\x01\x01\x00\x00\x00\x01\xFF\xFFbad"),
        ] {
            let (fuzz_report, fuzz_delta) = ALLOC.measure_allocs(|| fuzz_target_bytes(input));
            assert_eq!(fuzz_report.frames_enqueued, fuzz_report.frames_dequeued);
            assert_eq!(
                fuzz_delta,
                AllocDelta::ZERO,
                "fuzz_target_bytes({label}) must perform zero heap allocations: {fuzz_delta:?}"
            );
        }
    });
}
