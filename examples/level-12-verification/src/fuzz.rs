//! محرك Fuzzing حتمي داخل الحزمة (`In-Crate Deterministic Fuzz Driver`)
//! يغذّي تدفقات بايتات عشوائية ومشوّهة عبر `protocol -> queue -> service`
//! ويتحقق من غياب `panic!` وحفظ جميع الثوابت الرياضية، مع قالب `cargo-fuzz` + `Arbitrary`.
//!
//! ## قالب `cargo-fuzz` الإنتاجي (`fuzz/fuzz_targets/capstone_pipeline.rs`)
//!
//! ```rust,ignore
//! #![no_main]
//! use arbitrary::Arbitrary;
//! use libfuzzer_sys::fuzz_target;
//! use level_12_verification::fuzz::fuzz_target_bytes;
//!
//! #[derive(Arbitrary, Debug)]
//! struct StructuredInput {
//!     raw_stream: Vec<u8>,
//! }
//!
//! fuzz_target!(|input: StructuredInput| {
//!     let _report = fuzz_target_bytes(&input.raw_stream);
//! });
//! ```

use crate::protocol::{Frame, FrameKind, HEADER_LEN, decode_exact, decode_frame, encode_frame};
use crate::queue::RingQueue;

/// ملخص إحصائي لتشغيل هدف الـ Fuzzing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuzzReport {
    pub inputs_tested: usize,
    pub frames_decoded: usize,
    pub frames_enqueued: usize,
    pub frames_dequeued: usize,
    pub decode_errors: usize,
    pub backpressure_rejects: usize,
}

impl FuzzReport {
    fn merge(&mut self, other: Self) {
        self.inputs_tested += other.inputs_tested;
        self.frames_decoded += other.frames_decoded;
        self.frames_enqueued += other.frames_enqueued;
        self.frames_dequeued += other.frames_dequeued;
        self.decode_errors += other.decode_errors;
        self.backpressure_rejects += other.backpressure_rejects;
    }
}

/// هدف Fuzzing حتمي: يغذّي أي شريحة بايتات عبر `protocol` ثم `RingQueue<Frame, 8>`
/// ويتحقق من عدم حدوث `panic!` ومن بقاء ثوابت البروتوكول والطابور سليمة بعد كل خطوة.
pub fn fuzz_target_bytes(data: &[u8]) -> FuzzReport {
    let mut report = FuzzReport {
        inputs_tested: 1,
        ..FuzzReport::default()
    };

    // 1) فحص decode_exact + Roundtrip لأي إطار كامل صالح
    if let Ok(frame) = decode_exact(data) {
        let reencoded = encode_frame(frame);
        assert_eq!(reencoded.as_slice(), data);
    }

    // 2) تمرير تدفق بايتات متقطع/مشوّه عبر decode_frame -> RingQueue<Frame, 8>
    let mut queue = RingQueue::<Frame, 8>::new();
    let mut cursor = 0usize;

    while cursor < data.len() {
        let slice = &data[cursor..];
        match decode_frame(slice) {
            Ok((frame_ref, consumed)) => {
                assert!(consumed >= HEADER_LEN);
                assert!(consumed <= slice.len());
                report.frames_decoded += 1;

                match queue.try_push_with(|| frame_ref.to_owned_frame()) {
                    Ok(()) => report.frames_enqueued += 1,
                    Err(_) => report.backpressure_rejects += 1,
                }
                cursor += consumed;
            }
            Err(_) => {
                report.decode_errors += 1;
                // محاكاة مستهلك متقطع بناءً على بايتات التدفق لضغط التفاف الطابور
                if slice[0] & 0x03 == 0 && queue.try_pop().is_some() {
                    report.frames_dequeued += 1;
                }
                cursor += 1;
            }
        }

        // فحص ثوابت الطابور بعد كل خطوة
        assert!(queue.check_invariants());
        assert!(queue.len() <= queue.capacity());
    }

    // 3) تفريغ كامل الطابور في النهاية والتحقق من الثوابت
    let drained = queue.drain_all();
    report.frames_dequeued += drained.len();
    assert!(queue.is_empty());
    assert!(queue.check_invariants());
    assert_eq!(report.frames_enqueued, report.frames_dequeued);

    report
}

/// مولّد حتمي خفيف (`SplitMix64`) بصفر تبعيات خارجية لضمان قابلية إعادة إنتاج أي خلل.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

/// بناء مجموعة بذور حدّية معروفة (فارغة، مقطوعة، إطارات صالحة متتالية، إطارات مشوّهة).
fn edge_case_seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![
        Vec::new(),
        vec![0x00],
        b"RL".to_vec(),
        vec![0xFF; HEADER_LEN - 1],
        vec![b'R', b'L', 1, 1, 0, 0, 0, 1, 0xFF, 0xFF, 0, 0], // طول مبالغ فيه
    ];

    if let Ok(f1) = Frame::new(FrameKind::Telemetry, 1, b"temp=42".to_vec()).map(|f| f.encode()) {
        if let Ok(f2) = Frame::new(FrameKind::Command, 2, b"throttle".to_vec()).map(|f| f.encode())
        {
            let mut concat = Vec::with_capacity(f1.len() + f2.len());
            concat.extend_from_slice(&f1);
            concat.extend_from_slice(&f2);
            seeds.push(concat);

            let mut corrupted = Vec::with_capacity(f1.len());
            corrupted.extend_from_slice(&f1);
            if let Some(last) = corrupted.last_mut() {
                *last ^= 0x80;
            }
            seeds.push(corrupted);
        }
        seeds.push(f1);
    }

    seeds
}

/// تشغيل دورة Fuzzing حتمية تجمع البذور الحدّية مع طفرات عشوائية قابلة لإعادة الإنتاج بالبذرة `seed`.
pub fn run_deterministic_fuzz_corpus(iterations: usize, seed: u64) -> FuzzReport {
    let mut total = FuzzReport::default();
    let seeds = edge_case_seeds();

    for sample in &seeds {
        total.merge(fuzz_target_bytes(sample));
    }

    let mut rng = SplitMix64(seed);
    let mut scratch = Vec::with_capacity(128);

    for i in 0..iterations {
        scratch.clear();
        if i % 3 == 0 && !seeds.is_empty() {
            // طفرة على بذرة صالحة/حدّية لاختبار حدود الترويسة ومجموع التحقق
            let base = &seeds[(rng.next_u64() as usize) % seeds.len()];
            scratch.extend_from_slice(base);
            if !scratch.is_empty() {
                let pos = (rng.next_u64() as usize) % scratch.len();
                scratch[pos] ^= rng.next_byte();
            }
            if rng.next_byte() & 1 == 1 {
                scratch.push(rng.next_byte());
            }
        } else {
            // تدفق بايتات عشوائي بالكامل بطول 0..=96
            let len = (rng.next_u64() as usize) % 97;
            for _ in 0..len {
                scratch.push(rng.next_byte());
            }
        }
        total.merge(fuzz_target_bytes(&scratch));
    }

    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{BackpressurePolicy, CapstoneService, ServiceConfig};

    #[test]
    fn deterministic_fuzz_corpus_preserves_invariants_without_panics() {
        let report = run_deterministic_fuzz_corpus(500, 0x00C0_DE11_CAFE);
        assert!(report.inputs_tested >= 500);
        assert!(report.frames_decoded > 0);
        assert!(report.decode_errors > 0);
        assert_eq!(report.frames_enqueued, report.frames_dequeued);
    }

    #[tokio::test]
    async fn fuzz_arbitrary_streams_through_async_service() {
        let service = CapstoneService::<4>::spawn(
            ServiceConfig {
                backpressure: BackpressurePolicy::RejectWhenFull,
            },
            |_frame| async {},
        );
        let handle = service.handle();

        let mut rng = SplitMix64(0x0011_2026_F00D);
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
}
