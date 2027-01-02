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

use crate::protocol::{
    Frame, FrameKind, HEADER_LEN, MAX_PAYLOAD_LEN, decode_exact, decode_frame, encode_into,
};
use crate::queue::RingQueue;
use rl_test_utils::SplitMix64;

/// سعة الطابور الحلقي المستخدمة داخل هدف الاختبار العشوائي (`Fuzzing`) الحتمي.
const FUZZ_QUEUE_CAP: usize = 8;

/// تمثيل مضغوط لخانة إطار داخل طابور الاختبار العشوائي (`Fuzzing`) لتجنّب تضخم المكدّس بنسخ 1040 بايت لكل خانة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FuzzSlot {
    kind: FrameKind,
    seq: u32,
    payload_len: u16,
}

/// ملخص إحصائي لتشغيل هدف الاختبار العشوائي (`Fuzzing`).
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

/// نواة هدف الاختبار العشوائي (`Fuzzing`) باستخدام طابور ومخزن ترميز قابلين لإعادة الاستخدام بصفر تخصيصات كومة.
fn fuzz_target_bytes_with(
    data: &[u8],
    queue: &mut RingQueue<FuzzSlot, FUZZ_QUEUE_CAP>,
    wire_scratch: &mut [u8; HEADER_LEN + MAX_PAYLOAD_LEN],
) -> FuzzReport {
    let mut report = FuzzReport {
        inputs_tested: 1,
        ..FuzzReport::default()
    };

    // 1) فحص decode_exact + Roundtrip عبر encode_into دون أي تخصيص كومة
    if let Ok(frame) = decode_exact(data) {
        let encoded = encode_into(frame, wire_scratch);
        assert!(encoded.is_ok());
        if let Ok(written) = encoded {
            assert_eq!(wire_scratch.get(..written), Some(data));
        }
    }

    // 2) تمرير تدفق بايتات متقطع/مشوّه عبر decode_frame -> RingQueue<FuzzSlot, 8>
    let mut cursor = 0usize;

    while let Some(slice) = data.get(cursor..) {
        if slice.is_empty() {
            break;
        }
        match decode_frame(slice) {
            Ok((frame_ref, consumed)) => {
                assert!(consumed >= HEADER_LEN);
                assert!(consumed <= slice.len());
                report.frames_decoded += 1;

                match queue.try_push_with(|| FuzzSlot {
                    kind: frame_ref.kind(),
                    seq: frame_ref.seq(),
                    payload_len: frame_ref.payload().len() as u16,
                }) {
                    Ok(()) => report.frames_enqueued += 1,
                    Err(_) => report.backpressure_rejects += 1,
                }
                cursor += consumed;
            }
            Err(_) => {
                report.decode_errors += 1;
                // محاكاة مستهلك متقطع بناءً على بايتات التدفق لضغط التفاف الطابور
                if slice.first().is_some_and(|b| b & 0x03 == 0) && queue.try_pop().is_some() {
                    report.frames_dequeued += 1;
                }
                cursor += 1;
            }
        }

        // فحص ثوابت الطابور بعد كل خطوة
        assert!(queue.check_invariants());
        assert!(queue.len() <= queue.capacity());
    }

    // 3) تفريغ كامل الطابور عبر حلقة try_pop بصفر تخصيصات كومة والتحقق من الثوابت
    while let Some(slot) = queue.try_pop() {
        assert!(usize::from(slot.payload_len) <= MAX_PAYLOAD_LEN);
        let _ = (slot.kind, slot.seq);
        report.frames_dequeued += 1;
    }
    assert!(queue.is_empty());
    assert!(queue.check_invariants());
    assert_eq!(report.frames_enqueued, report.frames_dequeued);

    report
}

/// هدف Fuzzing حتمي بصفر تخصيصات كومة: يغذّي أي شريحة بايتات عبر `protocol` ثم `RingQueue`
/// ويتحقق من عدم حدوث `panic!` ومن بقاء ثوابت البروتوكول والطابور سليمة بعد كل خطوة.
pub fn fuzz_target_bytes(data: &[u8]) -> FuzzReport {
    let mut queue = RingQueue::<FuzzSlot, FUZZ_QUEUE_CAP>::new();
    let mut wire_scratch = [0u8; HEADER_LEN + MAX_PAYLOAD_LEN];
    fuzz_target_bytes_with(data, &mut queue, &mut wire_scratch)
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

    if let Ok(f1) = Frame::new(FrameKind::Telemetry, 1, b"temp=42").map(|f| f.encode()) {
        if let Ok(f2) = Frame::new(FrameKind::Command, 2, b"throttle").map(|f| f.encode()) {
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

/// تشغيل دورة Fuzzing حتمية تجمع البذور الحدّية مع طفرات عشوائية قابلة لإعادة الإنتاج بالبذرة `seed`،
/// مع إعادة استخدام طابور ومخزن ترميز على الكومة عبر جميع التكرارات.
pub fn run_deterministic_fuzz_corpus(iterations: usize, seed: u64) -> FuzzReport {
    let mut total = FuzzReport::default();
    let seeds = edge_case_seeds();
    let mut queue = Box::new(RingQueue::<FuzzSlot, FUZZ_QUEUE_CAP>::new());
    let mut wire_scratch = Box::new([0u8; HEADER_LEN + MAX_PAYLOAD_LEN]);

    for sample in &seeds {
        total.merge(fuzz_target_bytes_with(
            sample,
            &mut queue,
            &mut wire_scratch,
        ));
    }

    let mut rng = SplitMix64::from_state(seed);
    let mut scratch = Vec::with_capacity(128);

    for i in 0..iterations {
        scratch.clear();
        if i % 3 == 0 && !seeds.is_empty() {
            // طفرة على بذرة صالحة/حدّية لاختبار حدود الترويسة ومجموع التحقق
            if let Some(base) = seeds.get((rng.next_u64() as usize) % seeds.len()) {
                scratch.extend_from_slice(base);
            }
            if !scratch.is_empty() {
                let pos = (rng.next_u64() as usize) % scratch.len();
                if let Some(slot) = scratch.get_mut(pos) {
                    *slot ^= rng.next_byte();
                }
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
        total.merge(fuzz_target_bytes_with(
            &scratch,
            &mut queue,
            &mut wire_scratch,
        ));
    }

    total
}

#[cfg(test)]
#[path = "fuzz_tests.rs"]
mod tests;
