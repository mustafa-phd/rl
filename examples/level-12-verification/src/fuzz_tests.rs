use super::*;
use crate::service::{BackpressurePolicy, CapstoneService, ServiceConfig};

#[cfg(test)]
#[test]
fn deterministic_fuzz_corpus_preserves_invariants_without_panics() {
    let report = run_deterministic_fuzz_corpus(500, 0x00C0_DE11_CAFE);
    assert!(report.inputs_tested >= 500);
    assert!(report.frames_decoded > 0);
    assert!(report.decode_errors > 0);
    assert_eq!(report.frames_enqueued, report.frames_dequeued);
}

#[cfg(test)]
#[tokio::test]
async fn fuzz_arbitrary_streams_through_async_service() {
    let service = CapstoneService::<4>::spawn(
        ServiceConfig {
            backpressure: BackpressurePolicy::RejectWhenFull,
        },
        |_frame| async {},
    );
    let handle = service.handle();

    let mut rng = SplitMix64::from_state(0x0011_2026_F00D);
    let mut valid_submitted = 0u64;
    let mut garbage = Vec::with_capacity(48);

    for i in 0..120u32 {
        if i % 4 == 0 {
            let wire = Frame::new(FrameKind::Telemetry, i, vec![(i & 0xFF) as u8; 4])
                .unwrap()
                .encode();
            if handle.submit_raw(&wire).await.is_ok() {
                valid_submitted += 1;
            }
        } else {
            let len = (rng.next_u64() as usize) % 48;
            garbage.clear();
            garbage.extend((0..len).map(|_| rng.next_byte()));
            let _ = handle.submit_raw(&garbage).await;
        }
    }

    let report = service
        .shutdown()
        .await
        .expect("clean shutdown after fuzzing");
    assert_eq!(report.frames_accepted, report.frames_processed);
    assert!(report.frames_accepted >= valid_submitted);
    assert!(report.frames_rejected_protocol > 0);
}
