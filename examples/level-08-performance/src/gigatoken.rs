//! مُجزِّئ ما قبل التجزئة فائق السرعة بنمط **`gigatoken`** (64 بايت بـ **AVX2** + مسار محمول آمن)
//! باستخدام مقارنة بايتات استمرار `UTF-8` (`i8 < -64` عبر `_mm256_cmpgt_epi8`) وجداول Nibble
//! (`_mm256_shuffle_epi8`) لتصنيف محارف ASCII واستخراج `boundary_mask` عبر حدود الكتل بلا تفرّع،
//! مع شرائح `&'a [u8]` صفرية النسخ مطابقة تمامًا للماسح القياسي (`tokenize_naive`).
//!
//! ## ضمان صلاحية `UTF-8` وقت الترجمة (Parse, Don't Validate)
//! تقبل جميع نقاط الدخول العامة رمز الإثبات الصفري الكلفة [`crate::utf8::ValidatedUtf8`]
//! بدل شريحة بايتات خام `&[u8]`؛ فيرفض المترجم تمرير مدخلات غير مفحوصة قد تحوي بايتات
//! استمرار يتيمة مثل `0x80` بعد رقم (`b"123\x80"`).

use crate::utf8::ValidatedUtf8;

/// فئة البايت المستخدمة لاستخراج حدود ما قبل التجزئة (`Pre-tokenization`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TokenClass {
    /// حروف ASCII (`A-Z`, `a-z`, `_`) أو محارف `UTF-8` متعددة البايتات (`0x80..=0xFF`، مثل العربية والإيموجي).
    Word = 0,
    /// أرقام ASCII (`0`..=`9`).
    Digit = 1,
    /// مسافات بيضاء ASCII (`' '`, `'\t'`, `'\n'`, `'\r'`).
    Whitespace = 2,
    /// علامات ترقيم ورموز ASCII الأخرى.
    Punctuation = 3,
}

/// رمز ما قبل التجزئة يحمل شريحة صفرية النسخ `&'a [u8]` تشير مباشرةً إلى المدخل الأصلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreToken<'a> {
    pub class: TokenClass,
    pub pos: usize,
    pub slice: &'a [u8],
}

/// شريط مسطّح صفري النسخ لرموز ما قبل التجزئة (`Flat Tape`).
pub type TokenTape<'a> = Vec<PreToken<'a>>;

/// مرادف نوع فئة الرمز لمدخلات شريط الإزاحات (`SpanEntry<PreTokenKind>`).
pub type PreTokenKind = TokenClass;

/// مدخل شريط إزاحات خالٍ من مدد الصلاحية لرموز ما قبل التجزئة (24 بايت على 64-بت).
pub type PreTokenSpan = crate::SpanEntry<PreTokenKind>;

/// شريط إزاحات مسطّح قابل لإعادة الاستخدام عبر `clear()` دون أي تخصيص جديد على الكومة.
pub type PreTokenSpanTape = crate::SpanTape<PreTokenKind>;

impl PreTokenSpan {
    /// استرجاع شريحة `&'a [u8]` صفرية النسخ بزمن `O(1)` من المدخل الأصلي مع فحص الفيضان والحدود.
    ///
    /// يعيد `None` بدل `panic!` إذا مرّر المستدعي مخزنًا مبتورًا أو غير مطابق للشريط.
    #[inline]
    pub fn slice<'a>(&self, input: &'a [u8]) -> Option<&'a [u8]> {
        self.checked_slice_with_offset(input, 0)
    }

    /// تحويل مدخل الإزاحة إلى [`PreToken`] يحمل الشريحة المستعارة من `input`، أو `None` عند تجاوز الحدود.
    #[inline]
    pub fn to_token<'a>(&self, input: &'a [u8]) -> Option<PreToken<'a>> {
        Some(PreToken {
            class: *self.kind(),
            pos: self.pos(),
            slice: self.slice(input)?,
        })
    }
}

/// بناء مصرف [`crate::SliceTapeSink`] يجمع رموز [`PreToken`] في تمريرة واحدة دون شريط إزاحات وسيط.
#[inline]
fn token_tape_sink<'a>(
    input: &'a [u8],
) -> crate::SliceTapeSink<
    'a,
    PreTokenKind,
    PreToken<'a>,
    impl crate::SliceTokenBuilder<'a, PreTokenKind, PreToken<'a>>,
> {
    let cap = if input.is_empty() {
        0
    } else {
        input.len() / 3 + 1
    };
    crate::SliceTapeSink::with_capacity(
        input,
        cap,
        |buf: &'a [u8], class: PreTokenKind, pos: usize, len: usize| PreToken {
            class,
            pos,
            slice: buf.get(pos..pos + len).unwrap_or_default(),
        },
    )
}

/// فحص ما إذا كان البايت بايت استمرار في `UTF-8` (`0x80..=0xBF`).
///
/// في التمثيل الموقّع (`i8`) تقع جميع بايتات الاستمرار `0b10xx_xxxx` في المدى `-128..=-65`
/// بالضبط، بينما تقع البايتات البادئة (`0xC0..=0xFF`) في `-64..=-1` وبايتات ASCII في `0..=127`.
#[inline]
pub const fn is_utf8_continuation(byte: u8) -> bool {
    (byte as i8) < -64
}

/// جدول تصنيف ثابت (`256 B`) يحوّل كل بايت إلى فئته (`TokenClass`) في قراءة واحدة بلا تفرّع.
#[expect(clippy::indexing_slicing, reason = "const LUT init with idx < 256")]
const BYTE_CLASS_LUT: [TokenClass; 256] = {
    let mut lut = [TokenClass::Punctuation; 256];
    let mut idx = 0usize;
    while idx < 256 {
        lut[idx] = match idx as u8 {
            b'A'..=b'Z' | b'a'..=b'z' | b'_' | 0x80..=0xFF => TokenClass::Word,
            b'0'..=b'9' => TokenClass::Digit,
            b' ' | b'\t' | b'\n' | b'\r' => TokenClass::Whitespace,
            _ => TokenClass::Punctuation,
        };
        idx += 1;
    }
    lut
};

/// تصنيف بايت واحد إلى فئته (`TokenClass`).
#[inline]
#[expect(clippy::indexing_slicing, reason = "u8 index 0..=255 fits 256 LUT")]
pub const fn classify_byte(byte: u8) -> TokenClass {
    BYTE_CLASS_LUT[byte as usize]
}

#[inline]
fn tokenize_naive_sink<S: crate::SpanSink<PreTokenKind>>(input: &[u8], out: &mut S) {
    out.clear();
    let Some((&first, rest)) = input.split_first() else {
        return;
    };

    let mut start = 0usize;
    let mut start_class = classify_byte(first);
    let mut prev_class = start_class;

    for (offset, &byte) in rest.iter().enumerate() {
        let pos = offset + 1;
        let class = classify_byte(byte);
        if class != prev_class && !is_utf8_continuation(byte) {
            out.push_span(start_class, start, pos - start);
            start = pos;
            start_class = class;
        }
        prev_class = class;
    }

    out.push_span(start_class, start, input.len() - start);
}

/// خط الأساس الساذج مع إعادة استخدام شريط إزاحات [`PreTokenSpanTape`] دون تخصيص جديد على الكومة.
pub fn tokenize_naive_into(input: ValidatedUtf8<'_>, out: &mut PreTokenSpanTape) {
    tokenize_naive_sink(input.as_bytes(), out);
}

/// خط الأساس الساذج: مسح بايتًا تلو الآخر مع تفرعات شرطية في كل دورة.
///
/// يُستخدم كمرجع حتمي (`Scalar Oracle`) للتحقق من تطابق المسار المحمول ومسار AVX2 بايتًا لبايت.
pub fn tokenize_naive<'a>(input: ValidatedUtf8<'a>) -> TokenTape<'a> {
    let bytes = input.as_bytes();
    let mut sink = token_tape_sink(bytes);
    tokenize_naive_sink(bytes, &mut sink);
    sink.into_tape()
}

/// أقنعة تصنيف كتلة 64 بايت واحدة في المرحلة 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClassMasks64 {
    word: u64,
    digit: u64,
    ws: u64,
    punct: u64,
    cont: u64,
}

/// حالة الترحيل عبر حدود كتل 64 بايت لاستخراج `boundary_mask` دون تمزيق أي محرف `UTF-8`.
struct GigaState<'a, S> {
    prev_word_bit: u64,
    prev_digit_bit: u64,
    prev_ws_bit: u64,
    prev_punct_bit: u64,
    current_start: Option<usize>,
    out: &'a mut S,
}

impl<'a, S: crate::SpanSink<PreTokenKind>> GigaState<'a, S> {
    #[inline]
    fn new(out: &'a mut S) -> Self {
        Self {
            prev_word_bit: 0,
            prev_digit_bit: 0,
            prev_ws_bit: 0,
            prev_punct_bit: 0,
            current_start: None,
            out,
        }
    }

    /// المرحلة 1.5 (حساب `boundary_mask` مع الترحيل عبر الكتل) والمرحلة 2 (تغذية المصرف `SpanSink`).
    #[inline(always)]
    fn process_masks(&mut self, masks: ClassMasks64, valid_mask: u64, base: usize, input: &[u8]) {
        // إزاحة كل قناع يسارًا بمقدار بت واحد مع إدخال البت 63 المرحَّل من الكتلة السابقة
        let prev_word = (masks.word << 1) | self.prev_word_bit;
        let prev_digit = (masks.digit << 1) | self.prev_digit_bit;
        let prev_ws = (masks.ws << 1) | self.prev_ws_bit;
        let prev_punct = (masks.punct << 1) | self.prev_punct_bit;

        // ترحيل البت 63 للكتلة التالية بلا تفرّع
        self.prev_word_bit = masks.word >> 63;
        self.prev_digit_bit = masks.digit >> 63;
        self.prev_ws_bit = masks.ws >> 63;
        self.prev_punct_bit = masks.punct >> 63;

        // أي انتقال بين فئتين مختلفتين يضيء البت المقابل؛ ونستبعد بايتات استمرار UTF-8 (`!masks.cont`)
        // لضمان عدم تقسيم أي نقطة UTF-8 متعددة البايتات أبدًا.
        let class_change = (masks.word ^ prev_word)
            | (masks.digit ^ prev_digit)
            | (masks.ws ^ prev_ws)
            | (masks.punct ^ prev_punct);

        let mut boundary = (class_change & !masks.cont) & valid_mask;
        // البايت 0 في المدخل غير الفارغ يبدأ دائمًا أول رمز (حتى لو بدأ ببايت استمرار غير صالح).
        if base == 0 && valid_mask != 0 {
            boundary |= 1;
        }

        // المرحلة 2: القفز إلى بتات الحدود فقط عبر `trailing_zeros` و `blsr` (`boundary &= boundary - 1`)
        while boundary != 0 {
            let bit = boundary.trailing_zeros() as usize;
            boundary &= boundary - 1;
            let pos = base + bit;
            if let Some(start) = self.current_start
                && let Some(&b) = input.get(start)
            {
                self.out.push_span(classify_byte(b), start, pos - start);
            }
            self.current_start = Some(pos);
        }
    }

    #[inline]
    fn finish(self, input: &[u8]) {
        if let Some(start) = self.current_start
            && let Some(&b) = input.get(start)
        {
            self.out
                .push_span(classify_byte(b), start, input.len() - start);
        }
    }
}

/// تصنيف كتلة 64 بايت عبر المسار المحمول الآمن (`Safe Rust`) لإنتاج أقنعة 64-بت.
#[inline]
fn classify_block_64_portable(block: &[u8; 64]) -> ClassMasks64 {
    let (mut word, mut digit, mut ws, mut cont) = (0u64, 0u64, 0u64, 0u64);

    for (i, &byte) in block.iter().enumerate() {
        let bit = 1u64 << i;
        match classify_byte(byte) {
            TokenClass::Word => word |= bit,
            TokenClass::Digit => digit |= bit,
            TokenClass::Whitespace => ws |= bit,
            TokenClass::Punctuation => {}
        }
        if is_utf8_continuation(byte) {
            cont |= bit;
        }
    }

    let punct = !(word | digit | ws);
    ClassMasks64 {
        word,
        digit,
        ws,
        punct,
        cont,
    }
}

/// حساب قناع بايتات استمرار `UTF-8` (`0x80..=0xBF`) لكتلة 64 بايت عبر AVX2 (`x86_64`)
/// أو NEON (`aarch64`) أو المسار المحمول الآمن.
pub fn utf8_continuation_mask_64(block: &[u8; 64]) -> u64 {
    crate::simd_ops::dispatch_simd!(
        avx2: crate::simd_ops::kernels::utf8_continuation_mask_64_avx2,
        neon: crate::simd_ops::kernels::utf8_continuation_mask_64_neon,
        fallback: classify_block_64_portable(block).cont,
        args: (block)
    )
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) fn utf8_continuation_mask_64_neon(
    _token: crate::simd_ops::NeonToken,
    block: &[u8; 64],
) -> u64 {
    use std::arch::aarch64::vdupq_n_s8;

    let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(block);
    let neg64 = vdupq_n_s8(-64);
    crate::simd_ops::lt_i8_mask_64(v0, v1, v2, v3, neg64)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(crate) fn utf8_continuation_mask_64_avx2(
    _token: crate::simd_ops::Avx2Token,
    block: &[u8; 64],
) -> u64 {
    use std::arch::x86_64::_mm256_set1_epi8;

    let (v0, v1) = crate::simd_ops::load_u8x64(block);
    let neg64 = _mm256_set1_epi8(-64);
    crate::simd_ops::lt_i8_mask_64(v0, v1, neg64)
}

#[inline]
fn tokenize_simd_portable_sink<S: crate::SpanSink<PreTokenKind>>(input: &[u8], out: &mut S) {
    out.clear();
    if input.is_empty() {
        return;
    }

    let mut state = GigaState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_block_64_portable(chunk);
        state.process_masks(masks, valid_mask, base, input);
    });
    state.finish(input);
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) مع إعادة استخدام شريط إزاحات [`PreTokenSpanTape`].
pub fn tokenize_simd_portable_into(input: ValidatedUtf8<'_>, out: &mut PreTokenSpanTape) {
    tokenize_simd_portable_sink(input.as_bytes(), out);
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) عند غياب AVX2 أو على معماريات غير `x86_64`.
pub fn tokenize_simd_portable<'a>(input: ValidatedUtf8<'a>) -> TokenTape<'a> {
    let bytes = input.as_bytes();
    let mut sink = token_tape_sink(bytes);
    tokenize_simd_portable_sink(bytes, &mut sink);
    sink.into_tape()
}

// تصميم جدولَي Nibble مشتركَين (7 مستويات بتّية مستقلة = 0 إيجابيات كاذبة):
// bit 0 (0x01): \t(0x09), \n(0x0A), \r(0x0D)  -> hi = 0,       lo in {9, A, D}
// bit 1 (0x02): ' ' (0x20)                     -> hi = 2,       lo = 0
// bit 2 (0x04): '0'..='9' (0x30..=0x39)        -> hi = 3,       lo in {0..=9}
// bit 3 (0x08): A..=O (0x41..=0x4F), a..=o     -> hi in {4, 6}, lo in {1..=F}
// bit 4 (0x10): P..=Z (0x50..=0x5A), p..=z     -> hi in {5, 7}, lo in {0..=A}
// bit 5 (0x20): '_' (0x5F)                     -> hi = 5,       lo = F
// bit 6 (0x40): non-ASCII (0x80..=0xFF)        -> hi in {8..=F},lo in {0..=F}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const CLASS_LO_LANE: [u8; 16] = [
    0x56, // 0: ' '(0x02) | digit(0x04) | P-Z/p-z(0x10) | utf8(0x40)
    0x5C, // 1: digit(0x04) | A-O/a-o(0x08) | P-Z/p-z(0x10) | utf8(0x40)
    0x5C, // 2
    0x5C, // 3
    0x5C, // 4
    0x5C, // 5
    0x5C, // 6
    0x5C, // 7
    0x5C, // 8
    0x5D, // 9: \t(0x01) | digit(0x04) | A-O/a-o(0x08) | P-Z/p-z(0x10) | utf8(0x40)
    0x59, // A: \n(0x01) | A-O/a-o(0x08) | P-Z/p-z(0x10) | utf8(0x40)
    0x48, // B: A-O/a-o(0x08) | utf8(0x40)
    0x48, // C
    0x49, // D: \r(0x01) | A-O/a-o(0x08) | utf8(0x40)
    0x48, // E
    0x68, // F: A-O/a-o(0x08) | '_'(0x20) | utf8(0x40)
];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const CLASS_HI_LANE: [u8; 16] = [
    0x01, // 0: \t, \n, \r
    0x00, // 1
    0x02, // 2: ' '
    0x04, // 3: '0'..='9'
    0x08, // 4: 'A'..='O'
    0x30, // 5: 'P'..='Z' (0x10) | '_' (0x20)
    0x08, // 6: 'a'..='o'
    0x10, // 7: 'p'..='z'
    0x40, // 8..=F: non-ASCII UTF-8
    0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
];

/// المرحلة 1 بـ **AVX2 (64 بايت لكل دورة)**:
/// - `_mm256_cmpgt_epi8(neg64, v)` لكشف بايتات استمرار `UTF-8` (`i8 < -64`) دفعة واحدة.
/// - جدولَي Nibble (`_mm256_shuffle_epi8`) بسبع طبقات بتّية منفصلة لتصنيف المسافات والأرقام
///   والحروف والبايتات غير ASCII بلا أي إيجابيات كاذبة عبر جميع القيم `0x00..=0xFF`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(crate) fn tokenize_simd_avx2_sink<S: crate::SpanSink<PreTokenKind>>(
    _token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
) {
    use std::arch::x86_64::*;

    out.clear();
    if input.is_empty() {
        return;
    }

    let lo_tbl = crate::simd_ops::broadcast_lut_128(&CLASS_LO_LANE);
    let hi_tbl = crate::simd_ops::broadcast_lut_128(&CLASS_HI_LANE);
    let mask_0f = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let neg64 = _mm256_set1_epi8(-64);
    let ws_planes = _mm256_set1_epi8(0x03);
    let digit_plane = _mm256_set1_epi8(0x04);
    let word_planes = _mm256_set1_epi8(0x78);

    #[target_feature(enable = "avx2")]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn classify_64(
        chunk: &[u8; 64],
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
        zero: __m256i,
        neg64: __m256i,
        ws_planes: __m256i,
        digit_plane: __m256i,
        word_planes: __m256i,
    ) -> ClassMasks64 {
        let (v0, v1) = crate::simd_ops::load_u8x64(chunk);
        // 1) بايتات استمرار UTF-8 (`0x80..=0xBF` <=> `i8 < -64`)
        let cont = crate::simd_ops::lt_i8_mask_64(v0, v1, neg64);
        // 2) تصنيف Nibble لكل متجه 32 بايت ثم استخراج أقنعة الفئات
        let (cls0, cls1) = crate::simd_ops::nibble_classify_64(v0, v1, lo_tbl, hi_tbl, mask_0f);
        let ws = crate::simd_ops::plane_mask_64(cls0, cls1, ws_planes, zero);
        let digit = crate::simd_ops::plane_mask_64(cls0, cls1, digit_plane, zero);
        let word = crate::simd_ops::plane_mask_64(cls0, cls1, word_planes, zero);
        let punct = !(word | digit | ws);
        ClassMasks64 {
            word,
            digit,
            ws,
            punct,
            cont,
        }
    }

    let mut state = GigaState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_64(
            chunk,
            lo_tbl,
            hi_tbl,
            mask_0f,
            zero,
            neg64,
            ws_planes,
            digit_plane,
            word_planes,
        );
        state.process_masks(masks, valid_mask, base, input);
    });
    state.finish(input);
}

#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) fn tokenize_simd_avx2(token: crate::simd_ops::Avx2Token, input: &[u8]) -> TokenTape<'_> {
    let mut sink = token_tape_sink(input);
    tokenize_simd_avx2_sink(token, input, &mut sink);
    sink.into_tape()
}

/// المرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة عبر 4 متجهات 128-بت)**:
/// - `vcltq_s8` لكشف بايتات استمرار `UTF-8` (`i8 < -64`).
/// - جدولَي Nibble عبر `vqtbl1q_u8` و `vshrq_n_u8::<4>` و `vtstq_u8` ثم اختزال المسارات عبر `vpaddq_u8`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) fn tokenize_simd_neon_sink<S: crate::SpanSink<PreTokenKind>>(
    _token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
) {
    use std::arch::aarch64::*;

    out.clear();
    if input.is_empty() {
        return;
    }

    let lo_tbl = crate::simd_ops::load_u8x16(&CLASS_LO_LANE);
    let hi_tbl = crate::simd_ops::load_u8x16(&CLASS_HI_LANE);
    let mask_0f = vdupq_n_u8(0x0F);
    let neg64 = vdupq_n_s8(-64);
    let ws_planes = vdupq_n_u8(0x03);
    let digit_plane = vdupq_n_u8(0x04);
    let word_planes = vdupq_n_u8(0x78);

    #[target_feature(enable = "neon")]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn classify_64(
        chunk: &[u8; 64],
        lo_tbl: uint8x16_t,
        hi_tbl: uint8x16_t,
        mask_0f: uint8x16_t,
        neg64: int8x16_t,
        ws_planes: uint8x16_t,
        digit_plane: uint8x16_t,
        word_planes: uint8x16_t,
    ) -> ClassMasks64 {
        let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(chunk);
        let cont = crate::simd_ops::lt_i8_mask_64(v0, v1, v2, v3, neg64);
        let (cls0, cls1, cls2, cls3) =
            crate::simd_ops::nibble_classify_64(v0, v1, v2, v3, lo_tbl, hi_tbl, mask_0f);
        let ws = crate::simd_ops::plane_mask_64(cls0, cls1, cls2, cls3, ws_planes);
        let digit = crate::simd_ops::plane_mask_64(cls0, cls1, cls2, cls3, digit_plane);
        let word = crate::simd_ops::plane_mask_64(cls0, cls1, cls2, cls3, word_planes);
        let punct = !(word | digit | ws);
        ClassMasks64 {
            word,
            digit,
            ws,
            punct,
            cont,
        }
    }

    let mut state = GigaState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_64(
            chunk,
            lo_tbl,
            hi_tbl,
            mask_0f,
            neg64,
            ws_planes,
            digit_plane,
            word_planes,
        );
        state.process_masks(masks, valid_mask, base, input);
    });
    state.finish(input);
}

#[inline]
fn tokenize_simd_sink<S: crate::SpanSink<PreTokenKind>>(input: &[u8], out: &mut S) {
    crate::simd_ops::dispatch_simd!(
        avx2: crate::simd_ops::kernels::tokenize_simd_avx2_sink,
        neon: crate::simd_ops::kernels::tokenize_simd_neon_sink,
        fallback: tokenize_simd_portable_sink(input, out),
        args: (input, out)
    );
}

/// مُجزِّئ ما قبل التجزئة بكتل 64 بايت مع إعادة استخدام شريط إزاحات [`PreTokenSpanTape`]
/// وتوجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`) أو **NEON** (`aarch64`).
///
/// يتطلب رمز الإثبات [`ValidatedUtf8`] (من [`crate::utf8::validate_utf8_simd_checked`] أو [`ValidatedUtf8::from`]).
pub fn tokenize_simd_into(input: ValidatedUtf8<'_>, out: &mut PreTokenSpanTape) {
    tokenize_simd_sink(input.as_bytes(), out);
}

/// مُجزِّئ ما قبل التجزئة بكتل 64 بايت مع توجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`)
/// أو **NEON** (`aarch64`) ومسار احتياطي محمول آمن.
///
/// يفرض المترجم تمرير [`ValidatedUtf8`] بدل `&[u8]` الخام لمنع تهريب بايتات الاستمرار غير الصالحة:
///
/// ```compile_fail,E0308
/// use level_08_performance::gigatoken::tokenize_simd;
///
/// // ❌ خطأ ترجمة E0308: يجب التحقق من UTF-8 عبر validate_utf8_simd_checked أولًا
/// let _tokens = tokenize_simd(b"123\x80");
/// ```
///
/// ```
/// use level_08_performance::gigatoken::tokenize_simd;
/// use level_08_performance::utf8::{ValidatedUtf8, validate_utf8_simd_checked};
///
/// let proven = validate_utf8_simd_checked("مرحبا 2026!".as_bytes()).unwrap();
/// assert_eq!(tokenize_simd(proven).len(), 4);
/// assert_eq!(tokenize_simd(ValidatedUtf8::from("ok")).len(), 1);
/// ```
pub fn tokenize_simd<'a>(input: ValidatedUtf8<'a>) -> TokenTape<'a> {
    let bytes = input.as_bytes();
    let mut sink = token_tape_sink(bytes);
    tokenize_simd_sink(bytes, &mut sink);
    sink.into_tape()
}

/// توليد حمولة نصية حتمية مختلطة (عربية + إنجليزية + أرقام + ترقيم + إيموجي) للاختبارات وقياسات `criterion`.
pub fn sample_gigatoken_payload(records: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(records * 72);
    for i in 0..records {
        let _ = writeln!(&mut out, "مرحبا rust_simd {i}: أمان+أداء=100%! 🦀");
    }
    out.into_bytes()
}

#[cfg(test)]
#[path = "gigatoken_tests.rs"]
mod tests;
