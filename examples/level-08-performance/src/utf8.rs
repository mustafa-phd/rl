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
        let b1h = BYTE_1_HIGH
            .get((self.prev1 >> 4) as usize)
            .copied()
            .unwrap_or(0);
        let b1l = BYTE_1_LOW
            .get((self.prev1 & 0x0F) as usize)
            .copied()
            .unwrap_or(0);
        let b2h = BYTE_2_HIGH.get((curr >> 4) as usize).copied().unwrap_or(0);
        let is_third_or_fourth = u8::from(self.prev2 >= 0xE0 || self.prev3 >= 0xF0) << 7;
        self.error |= (b1h & b1l & b2h) ^ is_third_or_fourth;

        self.prev3 = self.prev2;
        self.prev2 = self.prev1;
        self.prev1 = curr;
    }

    #[inline]
    fn check_block_portable(&mut self, block: &[u8]) {
        // مسار سريع لكتل ASCII النقية بـ SWAR (8 بايت لكل كلمة `u64`) ثم فحص الذيل (< 8 بايت)
        let (words, tail) = block.as_chunks::<8>();
        let is_ascii = words
            .iter()
            .all(|word| (u64::from_ne_bytes(*word) & 0x8080_8080_8080_8080) == 0)
            && tail.iter().all(|&byte| byte < 0x80);
        if is_ascii {
            if self.is_incomplete() {
                self.error |= TOO_SHORT;
            }
            match block {
                [.., a, b, c] => {
                    self.prev3 = *a;
                    self.prev2 = *b;
                    self.prev1 = *c;
                }
                [b, c] => {
                    self.prev3 = self.prev1;
                    self.prev2 = *b;
                    self.prev1 = *c;
                }
                [c] => {
                    self.prev3 = self.prev2;
                    self.prev2 = self.prev1;
                    self.prev1 = *c;
                }
                [] => {}
            }
            return;
        }
        for &byte in block {
            self.check_byte(byte);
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

    /// تسليم مشترك من مسارات SIMD إلى المسار المحمول: ينسخ آخر 3 بايتات من آخر كتلة متجهية
    /// (إن وُجدت وكانت بطول >= 3 بايت) ثم يتحقق من الذيل المتبقي ويفحص اكتمال التسلسل النهائي.
    #[inline]
    fn finish_from_tail(last_chunk: Option<&[u8]>, remainder: &[u8]) -> bool {
        let mut tail_state = Self::default();
        if let Some([.., a, b, c]) = last_chunk {
            tail_state.prev3 = *a;
            tail_state.prev2 = *b;
            tail_state.prev1 = *c;
        }
        if !remainder.is_empty() {
            tail_state.check_block_portable(remainder);
        }
        tail_state.finish()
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
pub(crate) fn validate_utf8_avx2(_token: crate::simd_ops::Avx2Token, input: &[u8]) -> bool {
    use std::arch::x86_64::*;

    /// إزاحة 32 بايت بمقدار `16 - ALIGN` (حيث `ALIGN ∈ {15, 14, 13}` لـ `prev1`/`prev2`/`prev3`) عبر حدود مسار 128-بت.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn prev_aligned<const ALIGN: i32>(curr: __m256i, prev: __m256i) -> __m256i {
        let prev_hi_curr_lo = _mm256_permute2x128_si256(prev, curr, 0x21);
        _mm256_alignr_epi8(curr, prev_hi_curr_lo, ALIGN)
    }

    struct Avx2Tables {
        lut_b1h: __m256i,
        lut_b1l: __m256i,
        lut_b2h: __m256i,
        mask_0f: __m256i,
        max_2: __m256i,
        max_3: __m256i,
        bit_80: __m256i,
        zero: __m256i,
        incomplete_limits: __m256i,
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn check_32(
        curr: __m256i,
        tbl: &Avx2Tables,
        prev_input: &mut __m256i,
        prev_incomplete: &mut __m256i,
        error: &mut __m256i,
    ) {
        let p1 = prev_aligned::<15>(curr, *prev_input);
        let p2 = prev_aligned::<14>(curr, *prev_input);
        let p3 = prev_aligned::<13>(curr, *prev_input);

        let p1_hi = _mm256_and_si256(_mm256_srli_epi16(p1, 4), tbl.mask_0f);
        let p1_lo = _mm256_and_si256(p1, tbl.mask_0f);
        let curr_hi = _mm256_and_si256(_mm256_srli_epi16(curr, 4), tbl.mask_0f);

        let b1h = _mm256_shuffle_epi8(tbl.lut_b1h, p1_hi);
        let b1l = _mm256_shuffle_epi8(tbl.lut_b1l, p1_lo);
        let b2h = _mm256_shuffle_epi8(tbl.lut_b2h, curr_hi);
        let mut err = _mm256_and_si256(_mm256_and_si256(b1h, b1l), b2h);

        // `p2 >= 0xE0 || p3 >= 0xF0` عبر الطرح المشبَع غير الموقّع (`subs_epu8`)
        let is_3 = _mm256_subs_epu8(p2, tbl.max_2);
        let is_4 = _mm256_subs_epu8(p3, tbl.max_3);
        let is_34 = _mm256_or_si256(is_3, is_4);
        // تحويل أي قيمة غير صفرية إلى 0x80 (`TWO_CONTS`)
        let must23 = _mm256_andnot_si256(_mm256_cmpeq_epi8(is_34, tbl.zero), tbl.bit_80);
        err = _mm256_xor_si256(err, must23);

        *error = _mm256_or_si256(*error, err);
        *prev_incomplete = _mm256_subs_epu8(curr, tbl.incomplete_limits);
        *prev_input = curr;
    }

    let tbl = Avx2Tables {
        lut_b1h: crate::simd_ops::broadcast_lut_128(&BYTE_1_HIGH),
        lut_b1l: crate::simd_ops::broadcast_lut_128(&BYTE_1_LOW),
        lut_b2h: crate::simd_ops::broadcast_lut_128(&BYTE_2_HIGH),
        mask_0f: _mm256_set1_epi8(0x0F),
        max_2: _mm256_set1_epi8(0xDFu8 as i8),
        max_3: _mm256_set1_epi8(0xEFu8 as i8),
        bit_80: _mm256_set1_epi8(0x80u8 as i8),
        zero: _mm256_setzero_si256(),
        // حدود الكشف عن تسلسل غير مكتمل في آخر 3 بايتات من كتلة 32 بايت (المواضع 29، 30، 31):
        incomplete_limits: _mm256_setr_epi8(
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
        ),
    };

    let mut prev_input = tbl.zero;
    let mut prev_incomplete = tbl.zero;
    let mut error = tbl.zero;

    let (chunks, remainder) = input.as_chunks::<64>();
    for chunk in chunks {
        let (v0, v1) = crate::simd_ops::load_u8x64(chunk);

        // مسار ASCII السريع بكتل 64 بايت: دمج المتجهَين عبر OR ثم فحص `movemask == 0` مرة واحدة
        if _mm256_movemask_epi8(_mm256_or_si256(v0, v1)) == 0 {
            error = _mm256_or_si256(error, prev_incomplete);
            prev_incomplete = tbl.zero;
            prev_input = v1;
        } else {
            check_32(v0, &tbl, &mut prev_input, &mut prev_incomplete, &mut error);
            check_32(v1, &tbl, &mut prev_input, &mut prev_incomplete, &mut error);
        }
    }

    if _mm256_testz_si256(error, error) == 0 {
        return false;
    }

    Utf8State::finish_from_tail(chunks.last().map(|c| c.as_slice()), remainder)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) fn validate_utf8_neon(_token: crate::simd_ops::NeonToken, input: &[u8]) -> bool {
    use std::arch::aarch64::*;

    struct NeonTables {
        lut_b1h: uint8x16_t,
        lut_b1l: uint8x16_t,
        lut_b2h: uint8x16_t,
        mask_0f: uint8x16_t,
        max_2: uint8x16_t,
        max_3: uint8x16_t,
        bit_80: uint8x16_t,
        zero: uint8x16_t,
        incomplete_limits: uint8x16_t,
    }

    #[inline]
    #[target_feature(enable = "neon")]
    fn check_16(
        curr: uint8x16_t,
        tbl: &NeonTables,
        prev_input: &mut uint8x16_t,
        prev_incomplete: &mut uint8x16_t,
        error: &mut uint8x16_t,
    ) {
        let p1 = vextq_u8::<15>(*prev_input, curr);
        let p2 = vextq_u8::<14>(*prev_input, curr);
        let p3 = vextq_u8::<13>(*prev_input, curr);

        let p1_hi = vshrq_n_u8::<4>(p1);
        let p1_lo = vandq_u8(p1, tbl.mask_0f);
        let curr_hi = vshrq_n_u8::<4>(curr);

        let b1h = vqtbl1q_u8(tbl.lut_b1h, p1_hi);
        let b1l = vqtbl1q_u8(tbl.lut_b1l, p1_lo);
        let b2h = vqtbl1q_u8(tbl.lut_b2h, curr_hi);
        let mut err = vandq_u8(vandq_u8(b1h, b1l), b2h);

        // `p2 >= 0xE0 || p3 >= 0xF0` عبر الطرح المشبَع غير الموقّع (`vqsubq_u8`)
        let is_3 = vqsubq_u8(p2, tbl.max_2);
        let is_4 = vqsubq_u8(p3, tbl.max_3);
        let is_34 = vorrq_u8(is_3, is_4);
        // تحويل أي قيمة غير صفرية إلى 0x80 (`TWO_CONTS`)
        let must23 = vbicq_u8(tbl.bit_80, vceqq_u8(is_34, tbl.zero));
        err = veorq_u8(err, must23);

        *error = vorrq_u8(*error, err);
        *prev_incomplete = vqsubq_u8(curr, tbl.incomplete_limits);
        *prev_input = curr;
    }

    // حدود الكشف عن تسلسل غير مكتمل في آخر 3 بايتات من كتلة 16 بايت (المواضع 13، 14، 15):
    const INCOMPLETE_LIMITS: [u8; 16] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 0xDF,
        0xBF,
    ];
    let tbl = NeonTables {
        lut_b1h: crate::simd_ops::load_u8x16(&BYTE_1_HIGH),
        lut_b1l: crate::simd_ops::load_u8x16(&BYTE_1_LOW),
        lut_b2h: crate::simd_ops::load_u8x16(&BYTE_2_HIGH),
        mask_0f: vdupq_n_u8(0x0F),
        max_2: vdupq_n_u8(0xDF),
        max_3: vdupq_n_u8(0xEF),
        bit_80: vdupq_n_u8(0x80),
        zero: vdupq_n_u8(0),
        incomplete_limits: crate::simd_ops::load_u8x16(&INCOMPLETE_LIMITS),
    };

    let mut prev_input = tbl.zero;
    let mut prev_incomplete = tbl.zero;
    let mut error = tbl.zero;

    let (chunks, remainder) = input.as_chunks::<64>();
    for chunk in chunks {
        let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(chunk);
        let or_all = vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3));

        // مسار ASCII السريع بكتل 64 بايت: اختزال أفقي واحد عبر `vmaxvq_u8` بعد دمج المتجهات الأربعة
        if vmaxvq_u8(or_all) < 0x80 {
            error = vorrq_u8(error, prev_incomplete);
            prev_incomplete = tbl.zero;
            prev_input = v3;
        } else {
            check_16(v0, &tbl, &mut prev_input, &mut prev_incomplete, &mut error);
            check_16(v1, &tbl, &mut prev_input, &mut prev_incomplete, &mut error);
            check_16(v2, &tbl, &mut prev_input, &mut prev_incomplete, &mut error);
            check_16(v3, &tbl, &mut prev_input, &mut prev_incomplete, &mut error);
        }
    }

    if vmaxvq_u8(error) != 0 {
        return false;
    }

    Utf8State::finish_from_tail(chunks.last().map(|c| c.as_slice()), remainder)
}

use std::fmt;

/// خطأ يفيد بأن شريحة البايتات لا تشكّل تسلسل `UTF-8` صالحًا وفق RFC 3629.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf8Error;

impl fmt::Display for Utf8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid UTF-8 byte sequence")
    }
}

impl std::error::Error for Utf8Error {}

/// رمز إثبات صفري الكلفة (`#[repr(transparent)]`) يشهد وقت الترجمة بأن الشريحة الداخلية
/// هي `UTF-8` صالحة بالكامل (بُنيت عبر [`validate_utf8_simd_checked`] أو [`From<&str>`]).
///
/// الحقل الداخلي (`&str`) خاص عمدًا لمنع بناء الرمز مباشرةً عبر قالب هيكل خارج وحدة `utf8`:
///
/// ```compile_fail,E0451
/// use level_08_performance::utf8::ValidatedUtf8;
///
/// // ❌ خطأ ترجمة E0451: الحقل الداخلي (`&str`) خاص ولا يمكن بناء الرمز مباشرةً عبر قالب هيكل
/// let _forged = ValidatedUtf8 { 0: "forged" };
/// ```
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedUtf8<'a>(&'a str);

impl<'a> ValidatedUtf8<'a> {
    /// يعيد شريحة البايتات المحقَّقة بزمن `O(1)` دون نسخ.
    #[inline]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0.as_bytes()
    }

    /// يعيد الشريحة كـ `&'a str` بزمن `O(1)` دون إعادة مسح، استنادًا إلى إثبات صلاحية `UTF-8`.
    #[inline]
    pub const fn as_str(&self) -> &'a str {
        self.0
    }

    /// طول الشريحة بالبايت.
    #[inline]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// يعيد `true` إذا كانت الشريحة فارغة.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> From<&'a str> for ValidatedUtf8<'a> {
    #[inline]
    fn from(value: &'a str) -> Self {
        Self(value)
    }
}

impl<'a> AsRef<[u8]> for ValidatedUtf8<'a> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl<'a> AsRef<str> for ValidatedUtf8<'a> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// التحقق السريع من صلاحية UTF-8 مع توجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`)
/// أو **ARM64 NEON** (`aarch64` بـ `vqtbl1q_u8` و `vextq_u8`) وفق خوارزمية Keiser-Lemire 3-LUT،
/// مع مسار احتياطي محمول مطابق لجميع المعماريات.
pub fn validate_utf8_simd(input: &[u8]) -> bool {
    crate::simd_ops::dispatch_simd!(
        avx2: crate::simd_ops::kernels::validate_utf8_avx2,
        neon: crate::simd_ops::kernels::validate_utf8_neon,
        fallback: validate_utf8_portable(input),
        args: (input)
    )
}

/// يتحقق من صلاحية `UTF-8` بمسار SIMD المتجهي ويعيد رمز الإثبات [`ValidatedUtf8`] عند النجاح
/// أو [`Utf8Error`] عند وجود أي بايت أو تسلسل غير صالح.
///
/// ```
/// use level_08_performance::utf8::{Utf8Error, validate_utf8_simd_checked};
///
/// let ok = validate_utf8_simd_checked("مرحبا 2026!".as_bytes()).unwrap();
/// assert_eq!(ok.as_str(), "مرحبا 2026!");
/// assert_eq!(validate_utf8_simd_checked(b"123\x80"), Err(Utf8Error));
/// ```
#[inline]
pub fn validate_utf8_simd_checked<'a>(input: &'a [u8]) -> Result<ValidatedUtf8<'a>, Utf8Error> {
    crate::simd_ops::validate_utf8_to_str(input)
        .map(ValidatedUtf8)
        .ok_or(Utf8Error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_from_tail_handles_none_short_and_split_64b_chunks() {
        assert!(Utf8State::finish_from_tail(None, b""));
        assert!(Utf8State::finish_from_tail(None, b"ascii-only-1234567890"));
        assert!(Utf8State::finish_from_tail(Some(b"ab"), b"cd"));

        // 4-byte emoji 🚀 (F0 9F 9A 80) split 3+1 across a 64-byte boundary (offset 61)
        let mut chunk = [b'a'; 64];
        chunk[61..64].copy_from_slice(&[0xF0, 0x9F, 0x9A]);
        assert!(Utf8State::finish_from_tail(Some(&chunk), &[0x80, b'!']));
        assert!(!Utf8State::finish_from_tail(Some(&chunk), b""));
        assert!(!Utf8State::finish_from_tail(Some(&chunk), b"ascii1234"));
    }

    #[test]
    fn portable_swar_ascii_fast_path_detects_high_bit_at_every_offset() {
        for len in 0..=18 {
            let pure_ascii = vec![b'z'; len];
            let mut st = Utf8State::default();
            st.check_block_portable(&pure_ascii);
            assert!(st.finish(), "pure ASCII of len {len} should pass");

            for pos in 0..len {
                let mut bad = vec![b'z'; len];
                bad[pos] = 0x80;
                let mut st = Utf8State::default();
                st.check_block_portable(&bad);
                assert!(
                    !st.finish(),
                    "orphan 0x80 at pos {pos}/{len} must fail SWAR check"
                );
            }
        }
    }
}
