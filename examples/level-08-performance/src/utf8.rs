//! مُحقِّق UTF-8 متجهي بلا تفرّع بخوارزمية **Keiser & Lemire** (ثلاثة جداول بحث `vpshufb` / 3-LUT):
//! يكتشف الترميزات المفرطة الطول (`Overlong`)، البدائل غير القانونية (`UTF-16 Surrogates` `U+D800..=U+DFFF`)،
//! النقاط فوق `U+10FFFF`، بايتات الاستمرار اليتيمة، وال sequences المبتورة عبر حدود الكتل،
//! مع مسار سريع لكتل ASCII النقية وتوجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`)
//! أو **ARM64 NEON** (`aarch64` عبر `vqtbl1q_u8` و `vextq_u8`) ومسار محمول مطابق.

// بتّات الأخطاء الثمانية في خوارزمية Keiser-Lemire 3-LUT:
const TOO_SHORT: u8 = 1 << 0; // 0x01: بايت بادئ لم يتبعه بايت استمرار (10xxxxxx)
const TOO_LONG: u8 = 1 << 1; // 0x02: ASCII متبوع ببايت استمرار
const OVERLONG_3: u8 = 1 << 2; // 0x04: E0 متبوع بـ 80..9F (ترميز 3-بايت مفرط الطول)
const TOO_LARGE: u8 = 1 << 3; // 0x08: F4 متبوع بـ 90..BF أو F5..FF متبوع بـ 90..BF
const SURROGATE: u8 = 1 << 4; // 0x10: ED متبوع بـ A0..BF (بدائل UTF-16)
const OVERLONG_2: u8 = 1 << 5; // 0x20: C0..C1 متبوع بـ 80..BF (ترميز 2-بايت مفرط الطول)
const OVERLONG_4_OR_TOO_LARGE_1000: u8 = 1 << 6; // 0x40: F0 80..8F أو F5..FF 80..8F
const TWO_CONTS: u8 = 1 << 7; // 0x80: بايتا استمرار متتاليان (مسموح فقط إذا سبقها بادئ 3 أو 4 بايت)

const CARRY: u8 = TOO_SHORT | TOO_LONG | TWO_CONTS;

/// جدول 1 (`byte_1_high`): يُفهرس بالنصف العلوي للبايت السابق `prev1 >> 4`.
const BYTE_1_HIGH: [u8; 16] = [
    TOO_LONG,                                             // 0x0_ (ASCII)
    TOO_LONG,                                             // 0x1_
    TOO_LONG,                                             // 0x2_
    TOO_LONG,                                             // 0x3_
    TOO_LONG,                                             // 0x4_
    TOO_LONG,                                             // 0x5_
    TOO_LONG,                                             // 0x6_
    TOO_LONG,                                             // 0x7_
    TWO_CONTS,                                            // 0x8_ (Continuation)
    TWO_CONTS,                                            // 0x9_
    TWO_CONTS,                                            // 0xA_
    TWO_CONTS,                                            // 0xB_
    TOO_SHORT | OVERLONG_2,                               // 0xC_ (2-byte lead)
    TOO_SHORT,                                            // 0xD_ (2-byte lead)
    TOO_SHORT | OVERLONG_3 | SURROGATE,                   // 0xE_ (3-byte lead)
    TOO_SHORT | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000, // 0xF_ (4-byte lead)
];

/// جدول 2 (`byte_1_low`): يُفهرس بالنصف السفلي للبايت السابق `prev1 & 0x0F`.
const BYTE_1_LOW: [u8; 16] = [
    CARRY | OVERLONG_2 | OVERLONG_3 | OVERLONG_4_OR_TOO_LARGE_1000, // _0 (C0, E0, F0)
    CARRY | OVERLONG_2,                                             // _1 (C1)
    CARRY,                                                          // _2
    CARRY,                                                          // _3
    CARRY | TOO_LARGE,                                              // _4 (F4)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _5 (F5)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _6 (F6)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _7 (F7)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _8 (F8)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _9 (F9)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _A (FA)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _B (FB)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _C (FC)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000 | SURROGATE,   // _D (ED, FD)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _E (FE)
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,               // _F (FF)
];

/// جدول 3 (`byte_2_high`): يُفهرس بالنصف العلوي للبايت الحالي `curr >> 4`.
const BYTE_2_HIGH: [u8; 16] = [
    TOO_SHORT, // 0x0_ (ASCII)
    TOO_SHORT, // 0x1_
    TOO_SHORT, // 0x2_
    TOO_SHORT, // 0x3_
    TOO_SHORT, // 0x4_
    TOO_SHORT, // 0x5_
    TOO_SHORT, // 0x6_
    TOO_SHORT, // 0x7_
    TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | OVERLONG_4_OR_TOO_LARGE_1000, // 0x8_
    TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | TOO_LARGE, // 0x9_
    TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE, // 0xA_
    TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE, // 0xB_
    TOO_SHORT, // 0xC_ (lead)
    TOO_SHORT, // 0xD_ (lead)
    TOO_SHORT, // 0xE_ (lead)
    TOO_SHORT, // 0xF_ (lead)
];

/// حالة التحقق المحمولة بين الكتل: تحفظ آخر 3 بايتات من الكتلة السابقة (`prev1` الأحدث)
/// ومجمّع الأخطاء البتّي (`error`؛ أي بت غير صفري يعني UTF-8 غير صالح).
#[derive(Debug, Clone, Copy, Default)]
struct Utf8State {
    prev1: u8,
    prev2: u8,
    prev3: u8,
    error: u8,
}

impl Utf8State {
    #[inline]
    fn check_byte(&mut self, curr: u8) {
        let b1h = BYTE_1_HIGH[(self.prev1 >> 4) as usize];
        let b1l = BYTE_1_LOW[(self.prev1 & 0x0F) as usize];
        let b2h = BYTE_2_HIGH[(curr >> 4) as usize];
        let is_third_or_fourth = u8::from(self.prev2 >= 0xE0 || self.prev3 >= 0xF0) << 7;
        self.error |= (b1h & b1l & b2h) ^ is_third_or_fourth;

        self.prev3 = self.prev2;
        self.prev2 = self.prev1;
        self.prev1 = curr;
    }

    #[inline]
    fn check_block_portable(&mut self, block: &[u8]) {
        // مسار سريع لكتل ASCII النقية: إذا لم يكن أي بايت >= 0x80 ولا يوجد تسلسل مفتوح من الكتلة السابقة
        if block.iter().all(|&b| b < 0x80) {
            if self.is_incomplete() {
                self.error |= TOO_SHORT;
            }
            if let Some(&last) = block.last() {
                let len = block.len();
                self.prev3 = if len >= 3 {
                    block[len - 3]
                } else if len == 2 {
                    self.prev1
                } else {
                    self.prev2
                };
                self.prev2 = if len >= 2 { block[len - 2] } else { self.prev1 };
                self.prev1 = last;
            }
            return;
        }
        for &b in block {
            self.check_byte(b);
        }
    }

    #[inline]
    fn is_incomplete(&self) -> bool {
        self.prev1 >= 0xC0 || self.prev2 >= 0xE0 || self.prev3 >= 0xF0
    }

    #[inline]
    fn finish(self) -> bool {
        self.error == 0 && !self.is_incomplete()
    }
}

/// التحقق المحمول من صلاحية UTF-8 بخوارزمية Keiser-Lemire 3-LUT (بدون `unsafe`).
pub fn validate_utf8_portable(input: &[u8]) -> bool {
    let mut state = Utf8State::default();
    for chunk in input.chunks(32) {
        state.check_block_portable(chunk);
    }
    state.finish()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn validate_utf8_avx2(input: &[u8]) -> bool {
    use std::arch::x86_64::*;

    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn load_lut16(lut: &[u8; 16]) -> __m256i {
        // SAFETY: `lut` مصفوفة ثابتة بطول 16 بايت، ونكرّرها في مسارَي 128-بت داخل `__m256i`.
        let lane = unsafe { _mm_loadu_si128(lut.as_ptr() as *const __m128i) };
        _mm256_broadcastsi128_si256(lane)
    }

    /// إزاحة 32 بايت بمقدار `16 - ALIGN` (حيث `ALIGN ∈ {15, 14, 13}` لـ `prev1`/`prev2`/`prev3`) عبر حدود مسار 128-بت.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn prev_aligned<const ALIGN: i32>(curr: __m256i, prev: __m256i) -> __m256i {
        let prev_hi_curr_lo = _mm256_permute2x128_si256(prev, curr, 0x21);
        _mm256_alignr_epi8(curr, prev_hi_curr_lo, ALIGN)
    }

    // SAFETY: الدالة داخل `#[target_feature(enable = "avx2")]` والجداول ثابتة بطول 16 بايت.
    let (lut_b1h, lut_b1l, lut_b2h) = unsafe {
        (
            load_lut16(&BYTE_1_HIGH),
            load_lut16(&BYTE_1_LOW),
            load_lut16(&BYTE_2_HIGH),
        )
    };
    let mask_0f = _mm256_set1_epi8(0x0F);
    let max_2 = _mm256_set1_epi8(0xDFu8 as i8);
    let max_3 = _mm256_set1_epi8(0xEFu8 as i8);
    let bit_80 = _mm256_set1_epi8(0x80u8 as i8);
    let zero = _mm256_setzero_si256();
    // حدود الكشف عن تسلسل غير مكتمل في آخر 3 بايتات من كتلة 32 بايت (المواضع 29، 30، 31):
    let incomplete_limits = _mm256_setr_epi8(
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        -1,
        0xEFu8 as i8,
        0xDFu8 as i8,
        0xBFu8 as i8,
    );

    let mut prev_input = zero;
    let mut prev_incomplete = zero;
    let mut error = zero;

    let (chunks, remainder) = input.as_chunks::<32>();
    for chunk in chunks {
        // SAFETY: `chunk` مصفوفة صالحة بطول 32 بايت بالضبط، و `loadu` لا يشترط محاذاة 32B.
        let curr = unsafe { _mm256_loadu_si256(chunk.as_ptr() as *const __m256i) };

        // ملاحظة تحسين إنتاجي: تجمّع مكتبة `simdutf` كتلتَين (`64` بايتًا) عبر OR متجهي قبل فحص
        // `movemask == 0` لمضاعفة إنتاجية المسار السريع على نصوص ASCII النقية.
        let is_ascii = _mm256_movemask_epi8(curr) == 0;
        if is_ascii {
            // مسار ASCII السريع: كل البايتات < 0x80، نتحقق فقط من عدم وجود تسلسل مبتور من الكتلة السابقة
            error = _mm256_or_si256(error, prev_incomplete);
            prev_incomplete = zero;
        } else {
            // SAFETY: داخل `#[target_feature(enable = "avx2")]`
            let (p1, p2, p3) = unsafe {
                (
                    prev_aligned::<15>(curr, prev_input),
                    prev_aligned::<14>(curr, prev_input),
                    prev_aligned::<13>(curr, prev_input),
                )
            };

            let p1_hi = _mm256_and_si256(_mm256_srli_epi16(p1, 4), mask_0f);
            let p1_lo = _mm256_and_si256(p1, mask_0f);
            let curr_hi = _mm256_and_si256(_mm256_srli_epi16(curr, 4), mask_0f);

            let b1h = _mm256_shuffle_epi8(lut_b1h, p1_hi);
            let b1l = _mm256_shuffle_epi8(lut_b1l, p1_lo);
            let b2h = _mm256_shuffle_epi8(lut_b2h, curr_hi);
            let mut err = _mm256_and_si256(_mm256_and_si256(b1h, b1l), b2h);

            // `p2 >= 0xE0 || p3 >= 0xF0` عبر الطرح المشبَع غير الموقّع (`subs_epu8`)
            let is_3 = _mm256_subs_epu8(p2, max_2);
            let is_4 = _mm256_subs_epu8(p3, max_3);
            let is_34 = _mm256_or_si256(is_3, is_4);
            // تحويل أي قيمة غير صفرية إلى 0x80 (`TWO_CONTS`)
            let must23 = _mm256_andnot_si256(_mm256_cmpeq_epi8(is_34, zero), bit_80);
            err = _mm256_xor_si256(err, must23);

            error = _mm256_or_si256(error, err);
            prev_incomplete = _mm256_subs_epu8(curr, incomplete_limits);
        }

        prev_input = curr;
    }

    if _mm256_testz_si256(error, error) == 0 {
        return false;
    }

    // استخراج آخر 3 بايتات من آخر كتلة 32 بايت لمعالجة الذيل (< 32 بايت) وفحص الاكتمال النهائي
    let mut tail_state = Utf8State::default();
    if !chunks.is_empty() {
        let last_chunk = &chunks[chunks.len() - 1];
        tail_state.prev3 = last_chunk[29];
        tail_state.prev2 = last_chunk[30];
        tail_state.prev1 = last_chunk[31];
    }
    if !remainder.is_empty() {
        tail_state.check_block_portable(remainder);
    }
    tail_state.finish()
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn validate_utf8_neon(input: &[u8]) -> bool {
    use std::arch::aarch64::*;

    // SAFETY: `BYTE_1_HIGH` و `BYTE_1_LOW` و `BYTE_2_HIGH` مصفوفات ثابتة بطول 16 بايت بالضبط،
    // و `vld1q_u8` يقرأ 16 بايت متتالية داخل `#[target_feature(enable = "neon")]`.
    let (lut_b1h, lut_b1l, lut_b2h) = unsafe {
        (
            vld1q_u8(BYTE_1_HIGH.as_ptr()),
            vld1q_u8(BYTE_1_LOW.as_ptr()),
            vld1q_u8(BYTE_2_HIGH.as_ptr()),
        )
    };
    let mask_0f = vdupq_n_u8(0x0F);
    let max_2 = vdupq_n_u8(0xDF);
    let max_3 = vdupq_n_u8(0xEF);
    let bit_80 = vdupq_n_u8(0x80);
    let zero = vdupq_n_u8(0);
    // حدود الكشف عن تسلسل غير مكتمل في آخر 3 بايتات من كتلة 16 بايت (المواضع 13، 14، 15):
    const INCOMPLETE_LIMITS: [u8; 16] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 0xDF,
        0xBF,
    ];
    // SAFETY: `INCOMPLETE_LIMITS` مصفوفة ثابتة بطول 16 بايت بالضبط، و `vld1q_u8` يقرأ 16 بايت متتالية.
    let incomplete_limits = unsafe { vld1q_u8(INCOMPLETE_LIMITS.as_ptr()) };

    let mut prev_input = zero;
    let mut prev_incomplete = zero;
    let mut error = zero;

    let (chunks, remainder) = input.as_chunks::<16>();
    for chunk in chunks {
        // SAFETY: `chunk` مصفوفة صالحة بطول 16 بايت بالضبط (`&[u8; 16]`)، و `vld1q_u8` لا يشترط محاذاة 16B.
        let curr = unsafe { vld1q_u8(chunk.as_ptr()) };

        if vmaxvq_u8(curr) < 0x80 {
            // مسار ASCII السريع: كل البايتات < 0x80، نتحقق فقط من عدم وجود تسلسل مبتور من الكتلة السابقة
            error = vorrq_u8(error, prev_incomplete);
            prev_incomplete = zero;
        } else {
            let p1 = vextq_u8::<15>(prev_input, curr);
            let p2 = vextq_u8::<14>(prev_input, curr);
            let p3 = vextq_u8::<13>(prev_input, curr);

            let p1_hi = vshrq_n_u8::<4>(p1);
            let p1_lo = vandq_u8(p1, mask_0f);
            let curr_hi = vshrq_n_u8::<4>(curr);

            let b1h = vqtbl1q_u8(lut_b1h, p1_hi);
            let b1l = vqtbl1q_u8(lut_b1l, p1_lo);
            let b2h = vqtbl1q_u8(lut_b2h, curr_hi);
            let mut err = vandq_u8(vandq_u8(b1h, b1l), b2h);

            // `p2 >= 0xE0 || p3 >= 0xF0` عبر الطرح المشبَع غير الموقّع (`vqsubq_u8`)
            let is_3 = vqsubq_u8(p2, max_2);
            let is_4 = vqsubq_u8(p3, max_3);
            let is_34 = vorrq_u8(is_3, is_4);
            // تحويل أي قيمة غير صفرية إلى 0x80 (`TWO_CONTS`)
            let must23 = vbicq_u8(bit_80, vceqq_u8(is_34, zero));
            err = veorq_u8(err, must23);

            error = vorrq_u8(error, err);
            prev_incomplete = vqsubq_u8(curr, incomplete_limits);
        }

        prev_input = curr;
    }

    if vmaxvq_u8(error) != 0 {
        return false;
    }

    // استخراج آخر 3 بايتات من آخر كتلة 16 بايت لمعالجة الذيل (< 16 بايت) وفحص الاكتمال النهائي
    let mut tail_state = Utf8State::default();
    if let Some(last_chunk) = chunks.last() {
        tail_state.prev3 = last_chunk[13];
        tail_state.prev2 = last_chunk[14];
        tail_state.prev1 = last_chunk[15];
    }
    if !remainder.is_empty() {
        tail_state.check_block_portable(remainder);
    }
    tail_state.finish()
}

/// التحقق السريع من صلاحية UTF-8 مع توجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`)
/// أو **ARM64 NEON** (`aarch64` بـ `vqtbl1q_u8` و `vextq_u8`) وفق خوارزمية Keiser-Lemire 3-LUT،
/// مع مسار احتياطي محمول مطابق لجميع المعماريات.
pub fn validate_utf8_simd(input: &[u8]) -> bool {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم AVX2، وجميع التحميلات تستخدم `loadu` على كتل 32 بايت صالحة.
        return unsafe { validate_utf8_avx2(input) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم NEON، وجميع التحميلات تستخدم `vld1q_u8` على كتل 16 بايت صالحة.
        return unsafe { validate_utf8_neon(input) };
    }
    validate_utf8_portable(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_matches_std_utf8(input: &[u8]) {
        let expected = std::str::from_utf8(input).is_ok();
        assert_eq!(
            validate_utf8_portable(input),
            expected,
            "portable mismatch on {input:02X?}"
        );
        assert_eq!(
            validate_utf8_simd(input),
            expected,
            "simd mismatch on {input:02X?}"
        );
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: تحقّقنا من دعم NEON وقت التشغيل قبل استدعاء النواة المتجهية مباشرة.
            let neon = unsafe { validate_utf8_neon(input) };
            assert_eq!(neon, expected, "neon mismatch on {input:02X?}");
        }
    }

    #[test]
    fn valid_ascii_arabic_and_multibyte_utf8() {
        let cases: &[&[u8]] = &[
            b"",
            b"hello world",
            "مرحبا بكم في هندسة الأنظمة والأمن بلغة Rust 2026!".as_bytes(),
            "🚀🔒⚡ 日本語 العربية Ελληνικά".as_bytes(),
            // حدود نقاط الترميز الصالحة: U+007F, U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+FFFF, U+10000, U+10FFFF
            "\u{007F}\u{0080}\u{07FF}\u{0800}\u{D7FF}\u{E000}\u{FFFF}\u{10000}\u{10FFFF}"
                .as_bytes(),
        ];
        for &c in cases {
            assert!(std::str::from_utf8(c).is_ok());
            assert_matches_std_utf8(c);
        }

        // حمولة متعددة الكتل (ASCII نقي ثم عربي + إيموجي ثم ASCII نقي)
        let mut mixed = vec![b'a'; 64];
        mixed.extend_from_slice("مرحبا 🚀 أمن الأنظمة".as_bytes());
        mixed.extend_from_slice(&[b'z'; 70]);
        assert_matches_std_utf8(&mixed);
    }

    #[test]
    fn rejects_overlongs_surrogates_out_of_range_and_broken_continuations() {
        let invalid_cases: &[&[u8]] = &[
            // 1) Overlong 2-byte (C0/C1)
            &[0xC0, 0x80],
            &[0xC1, 0xBF],
            // 2) Overlong 3-byte (E0 80..9F)
            &[0xE0, 0x80, 0x80],
            &[0xE0, 0x9F, 0xBF],
            // 3) Overlong 4-byte (F0 80..8F)
            &[0xF0, 0x80, 0x80, 0x80],
            &[0xF0, 0x8F, 0xBF, 0xBF],
            // 4) UTF-16 Surrogates (U+D800..=U+DFFF -> ED A0..BF)
            &[0xED, 0xA0, 0x80],
            &[0xED, 0xBF, 0xBF],
            // 5) Code points > U+10FFFF (F4 90..BF و F5..FF)
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xF5, 0x80, 0x80, 0x80],
            &[0xFF],
            // 6) بايتات استمرار يتيمة أو زائدة
            &[0x80],
            &[0xBF],
            &[b'a', 0x80],
            &[0xC2, 0x80, 0x80],
            &[0xE2, 0x82, 0xAC, 0x80],
            &[0xF0, 0x9F, 0x9A, 0x80, 0x80],
            // 7) تسلسلات مبتورة في النهاية أو قبل ASCII
            &[0xC2],
            &[0xE2, 0x82],
            &[0xF0, 0x9F, 0x9A],
            &[0xC2, b'a'],
            &[0xE2, 0x82, b'a'],
            &[0xF0, 0x9F, 0x9A, b'a'],
        ];
        for &c in invalid_cases {
            assert!(
                std::str::from_utf8(c).is_err(),
                "expected invalid: {c:02X?}"
            );
            assert_matches_std_utf8(c);
        }
    }

    #[test]
    fn exhaustive_all_1_and_2_byte_sequences_match_std() {
        for b0 in 0u8..=255 {
            assert_matches_std_utf8(&[b0]);
            for b1 in 0u8..=255 {
                assert_matches_std_utf8(&[b0, b1]);
            }
        }
    }

    #[test]
    fn cross_block_32_and_64_byte_boundaries_valid_and_invalid() {
        // اختبار عبور رموز صالحة وغير صالحة عبر حدود 32 و 64 بايت عند كل إزاحة
        let sequences: &[&[u8]] = &[
            "م".as_bytes(),            // 2 بايت صالح
            "€".as_bytes(),            // 3 بايت صالح
            "🚀".as_bytes(),           // 4 بايت صالح
            &[0xE0, 0x9F, 0xBF],       // Overlong 3-byte
            &[0xED, 0xA0, 0x80],       // Surrogate
            &[0xF0, 0x8F, 0xBF, 0xBF], // Overlong 4-byte
            &[0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
            &[0xF0, 0x9F, 0x9A],       // Truncated 4-byte قبل ASCII
            &[0xE2, 0x82],             // Truncated 3-byte قبل ASCII
        ];

        for prefix_len in [
            12usize, 13, 14, 15, 16, 17, 28, 29, 30, 31, 32, 33, 60, 61, 62, 63, 64, 65,
        ] {
            for &seq in sequences {
                // متبوع بكتلة ASCII نقية (تفحص المسار السريع ASCII مع prev_incomplete!)
                let mut with_ascii_tail = vec![b'x'; prefix_len];
                with_ascii_tail.extend_from_slice(seq);
                with_ascii_tail.extend_from_slice(&[b'y'; 40]);
                assert_matches_std_utf8(&with_ascii_tail);

                // في نهاية المدخل مباشرة (تفحص الذيل واكتمال التسلسل)
                let mut at_end = vec![b'x'; prefix_len];
                at_end.extend_from_slice(seq);
                assert_matches_std_utf8(&at_end);
            }
        }
    }
}
