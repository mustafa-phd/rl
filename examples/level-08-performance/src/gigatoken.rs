//! مُجزِّئ ما قبل التجزئة فائق السرعة بنمط **`gigatoken`** (64 بايت بـ **AVX2** + مسار محمول آمن)
//! باستخدام مقارنة بايتات استمرار `UTF-8` (`i8 < -64` عبر `_mm256_cmpgt_epi8`) وجداول Nibble
//! (`_mm256_shuffle_epi8`) لتصنيف محارف ASCII واستخراج `boundary_mask` عبر حدود الكتل بلا تفرّع،
//! مع شرائح `&'a [u8]` صفرية النسخ مطابقة تمامًا للماسح القياسي (`tokenize_naive`).
//!
//! ## القاعدة الذهبية قبل التجزئة (أمن المدخلات غير الموثوقة)
//! **شغّل [`crate::utf8::validate_utf8_simd`] أولًا** على أي مدخل غير موثوق قبل تمريره إلى `gigatoken`؛
//! لأن بايتات `UTF-8` غير الصالحة (مثل بايت الاستمرار اليتيم `0x80` بعد رقم مثل `b"123\x80"`)
//! تُعامل كبايت استمرار (`is_utf8_continuation`) فتلتصق بالرمز السابق بدل بدء حدّ جديد.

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
            class: self.kind,
            pos: self.pos(),
            slice: self.slice(input)?,
        })
    }
}

#[inline]
fn spans_to_tape<'a>(spans: &[PreTokenSpan], input: &'a [u8]) -> TokenTape<'a> {
    spans
        .iter()
        .map(|span| {
            span.to_token(input)
                .expect("internal tokenizer invariant: span within input")
        })
        .collect()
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
const BYTE_CLASS_LUT: [TokenClass; 256] = {
    let mut lut = [TokenClass::Punctuation; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        lut[i] = if b >= 0x80 || b.is_ascii_alphabetic() || b == b'_' {
            TokenClass::Word
        } else if b.is_ascii_digit() {
            TokenClass::Digit
        } else if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            TokenClass::Whitespace
        } else {
            TokenClass::Punctuation
        };
        i += 1;
    }
    lut
};

/// تصنيف بايت واحد إلى فئته (`TokenClass`).
#[inline]
pub const fn classify_byte(byte: u8) -> TokenClass {
    BYTE_CLASS_LUT[byte as usize]
}

/// خط الأساس الساذج مع إعادة استخدام شريط إزاحات [`PreTokenSpanTape`] دون تخصيص جديد على الكومة.
pub fn tokenize_naive_into(input: &[u8], out: &mut PreTokenSpanTape) {
    out.clear();
    if input.is_empty() {
        return;
    }

    let mut start = 0usize;
    let mut prev_class = classify_byte(input[0]);

    for (pos, &b) in input.iter().enumerate().skip(1) {
        let class = classify_byte(b);
        if class != prev_class && !is_utf8_continuation(b) {
            out.push(PreTokenSpan::new(
                classify_byte(input[start]),
                start,
                pos - start,
            ));
            start = pos;
        }
        prev_class = class;
    }

    out.push(PreTokenSpan::new(
        classify_byte(input[start]),
        start,
        input.len() - start,
    ));
}

/// خط الأساس الساذج: مسح بايتًا تلو الآخر مع تفرعات شرطية في كل دورة.
///
/// يُستخدم كمرجع حتمي (`Scalar Oracle`) للتحقق من تطابق المسار المحمول ومسار AVX2 بايتًا لبايت.
pub fn tokenize_naive(input: &[u8]) -> TokenTape<'_> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut spans = PreTokenSpanTape::with_capacity(input.len() / 4 + 1);
    tokenize_naive_into(input, &mut spans);
    spans_to_tape(&spans, input)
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
struct GigaState<'a> {
    prev_word_bit: u64,
    prev_digit_bit: u64,
    prev_ws_bit: u64,
    prev_punct_bit: u64,
    current_start: Option<usize>,
    out: &'a mut PreTokenSpanTape,
}

impl<'a> GigaState<'a> {
    #[inline]
    fn new(out: &'a mut PreTokenSpanTape) -> Self {
        Self {
            prev_word_bit: 0,
            prev_digit_bit: 0,
            prev_ws_bit: 0,
            prev_punct_bit: 0,
            current_start: None,
            out,
        }
    }

    /// المرحلة 1.5 (حساب `boundary_mask` مع الترحيل عبر الكتل) والمرحلة 2 (تسجيل إزاحات `PreTokenSpan`).
    #[inline(always)]
    fn process_masks(&mut self, m: ClassMasks64, valid_mask: u64, base: usize, input: &[u8]) {
        // إزاحة كل قناع يسارًا بمقدار بت واحد مع إدخال البت 63 المرحَّل من الكتلة السابقة
        let prev_word = (m.word << 1) | self.prev_word_bit;
        let prev_digit = (m.digit << 1) | self.prev_digit_bit;
        let prev_ws = (m.ws << 1) | self.prev_ws_bit;
        let prev_punct = (m.punct << 1) | self.prev_punct_bit;

        // ترحيل البت 63 للكتلة التالية بلا تفرّع
        self.prev_word_bit = m.word >> 63;
        self.prev_digit_bit = m.digit >> 63;
        self.prev_ws_bit = m.ws >> 63;
        self.prev_punct_bit = m.punct >> 63;

        // أي انتقال بين فئتين مختلفتين يضيء البت المقابل؛ ونستبعد بايتات استمرار UTF-8 (`!m.cont`)
        // لضمان عدم تقسيم أي نقطة UTF-8 متعددة البايتات أبدًا.
        let class_change = (m.word ^ prev_word)
            | (m.digit ^ prev_digit)
            | (m.ws ^ prev_ws)
            | (m.punct ^ prev_punct);

        let mut boundary = (class_change & !m.cont) & valid_mask;
        // البايت 0 في المدخل غير الفارغ يبدأ دائمًا أول رمز (حتى لو بدأ ببايت استمرار غير صالح).
        if base == 0 && valid_mask != 0 {
            boundary |= 1;
        }

        // المرحلة 2: القفز إلى بتات الحدود فقط عبر `trailing_zeros` و `blsr` (`boundary &= boundary - 1`)
        while boundary != 0 {
            let bit = boundary.trailing_zeros() as usize;
            boundary &= boundary - 1;
            let pos = base + bit;
            if let Some(start) = self.current_start {
                self.out.push(PreTokenSpan::new(
                    classify_byte(input[start]),
                    start,
                    pos - start,
                ));
            }
            self.current_start = Some(pos);
        }
    }

    #[inline]
    fn finish(self, input: &[u8]) {
        if let Some(start) = self.current_start {
            self.out.push(PreTokenSpan::new(
                classify_byte(input[start]),
                start,
                input.len() - start,
            ));
        }
    }
}

/// تصنيف كتلة 64 بايت عبر المسار المحمول الآمن (`Safe Rust`) لإنتاج أقنعة 64-بت.
#[inline]
fn classify_block_64_portable(block: &[u8; 64]) -> ClassMasks64 {
    let mut word = 0u64;
    let mut digit = 0u64;
    let mut ws = 0u64;
    let mut cont = 0u64;

    for (i, &b) in block.iter().enumerate() {
        let bit = 1u64 << i;
        match BYTE_CLASS_LUT[b as usize] {
            TokenClass::Word => word |= bit,
            TokenClass::Digit => digit |= bit,
            TokenClass::Whitespace => ws |= bit,
            TokenClass::Punctuation => {}
        }
        if is_utf8_continuation(b) {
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
    #[cfg(target_arch = "x86_64")]
    if let Some(token) = crate::simd_ops::Avx2Token::summon() {
        // SAFETY: `token: Avx2Token` يثبت التحقق وقت التشغيل من دعم `avx2`.
        return unsafe { utf8_continuation_mask_64_avx2(token, block) };
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(token) = crate::simd_ops::NeonToken::summon() {
        // SAFETY: `token: NeonToken` يثبت التحقق وقت التشغيل من دعم `neon`.
        return unsafe { utf8_continuation_mask_64_neon(token, block) };
    }
    classify_block_64_portable(block).cont
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn utf8_continuation_mask_64_neon(_token: crate::simd_ops::NeonToken, block: &[u8; 64]) -> u64 {
    use std::arch::aarch64::*;

    let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(block);
    let neg64 = vdupq_n_s8(-64);
    let c0 = vcltq_s8(vreinterpretq_s8_u8(v0), neg64);
    let c1 = vcltq_s8(vreinterpretq_s8_u8(v1), neg64);
    let c2 = vcltq_s8(vreinterpretq_s8_u8(v2), neg64);
    let c3 = vcltq_s8(vreinterpretq_s8_u8(v3), neg64);
    crate::neon_movemask_64(c0, c1, c2, c3)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn utf8_continuation_mask_64_avx2(_token: crate::simd_ops::Avx2Token, block: &[u8; 64]) -> u64 {
    use std::arch::x86_64::*;

    let (v0, v1) = crate::simd_ops::load_u8x64(block);
    let neg64 = _mm256_set1_epi8(-64);
    let c0 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(neg64, v0)) as u32 as u64;
    let c1 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(neg64, v1)) as u32 as u64;
    c0 | (c1 << 32)
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) مع إعادة استخدام شريط إزاحات [`PreTokenSpanTape`].
pub fn tokenize_simd_portable_into(input: &[u8], out: &mut PreTokenSpanTape) {
    out.clear();
    if input.is_empty() {
        return;
    }

    let mut state = GigaState::new(out);
    let (chunks, remainder) = input.as_chunks::<64>();

    for (idx, chunk) in chunks.iter().enumerate() {
        let masks = classify_block_64_portable(chunk);
        state.process_masks(masks, u64::MAX, idx * 64, input);
    }

    if !remainder.is_empty() {
        let mut tail = [0u8; 64];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u64 << remainder.len()) - 1;
        let masks = classify_block_64_portable(&tail);
        state.process_masks(masks, valid_mask, chunks.len() * 64, input);
    }

    state.finish(input);
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) عند غياب AVX2 أو على معماريات غير `x86_64`.
pub fn tokenize_simd_portable(input: &[u8]) -> TokenTape<'_> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut spans = PreTokenSpanTape::with_capacity(input.len() / 4 + 1);
    tokenize_simd_portable_into(input, &mut spans);
    spans_to_tape(&spans, input)
}

/// المرحلة 1 بـ **AVX2 (64 بايت لكل دورة)**:
/// - `_mm256_cmpgt_epi8(neg64, v)` لكشف بايتات استمرار `UTF-8` (`i8 < -64`) دفعة واحدة.
/// - جدولَي Nibble (`_mm256_shuffle_epi8`) بسبع طبقات بتّية منفصلة لتصنيف المسافات والأرقام
///   والحروف والبايتات غير ASCII بلا أي إيجابيات كاذبة عبر جميع القيم `0x00..=0xFF`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn tokenize_simd_avx2_into(
    _token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut PreTokenSpanTape,
) {
    use std::arch::x86_64::*;

    out.clear();
    if input.is_empty() {
        return;
    }

    // تصميم جدولَي Nibble (7 مستويات بتّية مستقلة = 0 إيجابيات كاذبة):
    // bit 0 (0x01): \t(0x09), \n(0x0A), \r(0x0D)  -> hi = 0,       lo in {9, A, D}
    // bit 1 (0x02): ' ' (0x20)                     -> hi = 2,       lo = 0
    // bit 2 (0x04): '0'..='9' (0x30..=0x39)        -> hi = 3,       lo in {0..=9}
    // bit 3 (0x08): A..=O (0x41..=0x4F), a..=o     -> hi in {4, 6}, lo in {1..=F}
    // bit 4 (0x10): P..=Z (0x50..=0x5A), p..=z     -> hi in {5, 7}, lo in {0..=A}
    // bit 5 (0x20): '_' (0x5F)                     -> hi = 5,       lo = F
    // bit 6 (0x40): non-ASCII (0x80..=0xFF)        -> hi in {8..=F},lo in {0..=F}
    const LO_LANE: [i8; 16] = [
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
    const HI_LANE: [i8; 16] = [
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

    let lo_tbl = _mm256_setr_epi8(
        LO_LANE[0],
        LO_LANE[1],
        LO_LANE[2],
        LO_LANE[3],
        LO_LANE[4],
        LO_LANE[5],
        LO_LANE[6],
        LO_LANE[7],
        LO_LANE[8],
        LO_LANE[9],
        LO_LANE[10],
        LO_LANE[11],
        LO_LANE[12],
        LO_LANE[13],
        LO_LANE[14],
        LO_LANE[15],
        LO_LANE[0],
        LO_LANE[1],
        LO_LANE[2],
        LO_LANE[3],
        LO_LANE[4],
        LO_LANE[5],
        LO_LANE[6],
        LO_LANE[7],
        LO_LANE[8],
        LO_LANE[9],
        LO_LANE[10],
        LO_LANE[11],
        LO_LANE[12],
        LO_LANE[13],
        LO_LANE[14],
        LO_LANE[15],
    );
    let hi_tbl = _mm256_setr_epi8(
        HI_LANE[0],
        HI_LANE[1],
        HI_LANE[2],
        HI_LANE[3],
        HI_LANE[4],
        HI_LANE[5],
        HI_LANE[6],
        HI_LANE[7],
        HI_LANE[8],
        HI_LANE[9],
        HI_LANE[10],
        HI_LANE[11],
        HI_LANE[12],
        HI_LANE[13],
        HI_LANE[14],
        HI_LANE[15],
        HI_LANE[0],
        HI_LANE[1],
        HI_LANE[2],
        HI_LANE[3],
        HI_LANE[4],
        HI_LANE[5],
        HI_LANE[6],
        HI_LANE[7],
        HI_LANE[8],
        HI_LANE[9],
        HI_LANE[10],
        HI_LANE[11],
        HI_LANE[12],
        HI_LANE[13],
        HI_LANE[14],
        HI_LANE[15],
    );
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
        let c0 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(neg64, v0)) as u32 as u64;
        let c1 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(neg64, v1)) as u32 as u64;
        let cont = c0 | (c1 << 32);

        // 2) تصنيف Nibble لكل متجه 32 بايت
        let lo0 = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v0, mask_0f));
        let hi0 = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask_0f));
        let cls0 = _mm256_and_si256(lo0, hi0);

        let lo1 = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v1, mask_0f));
        let hi1 = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask_0f));
        let cls1 = _mm256_and_si256(lo1, hi1);

        let non_ws0 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls0, ws_planes), zero)) as u32
                as u64;
        let non_ws1 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls1, ws_planes), zero)) as u32
                as u64;
        let ws = !(non_ws0 | (non_ws1 << 32));

        let non_dig0 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls0, digit_plane), zero))
                as u32 as u64;
        let non_dig1 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls1, digit_plane), zero))
                as u32 as u64;
        let digit = !(non_dig0 | (non_dig1 << 32));

        let non_word0 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls0, word_planes), zero))
                as u32 as u64;
        let non_word1 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(cls1, word_planes), zero))
                as u32 as u64;
        let word = !(non_word0 | (non_word1 << 32));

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
    let (chunks, remainder) = input.as_chunks::<64>();

    for (idx, chunk) in chunks.iter().enumerate() {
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
        state.process_masks(masks, u64::MAX, idx * 64, input);
    }

    if !remainder.is_empty() {
        let mut tail = [0u8; 64];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u64 << remainder.len()) - 1;
        let masks = classify_64(
            &tail,
            lo_tbl,
            hi_tbl,
            mask_0f,
            zero,
            neg64,
            ws_planes,
            digit_plane,
            word_planes,
        );
        state.process_masks(masks, valid_mask, chunks.len() * 64, input);
    }

    state.finish(input);
}

#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
fn tokenize_simd_avx2(token: crate::simd_ops::Avx2Token, input: &[u8]) -> TokenTape<'_> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut spans = PreTokenSpanTape::with_capacity(input.len() / 4 + 1);
    tokenize_simd_avx2_into(token, input, &mut spans);
    spans_to_tape(&spans, input)
}

/// المرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة عبر 4 متجهات 128-بت)**:
/// - `vcltq_s8` لكشف بايتات استمرار `UTF-8` (`i8 < -64`).
/// - جدولَي Nibble عبر `vqtbl1q_u8` و `vshrq_n_u8::<4>` و `vtstq_u8` ثم اختزال المسارات عبر `vpaddq_u8`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn tokenize_simd_neon_into(
    _token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut PreTokenSpanTape,
) {
    use std::arch::aarch64::*;

    out.clear();
    if input.is_empty() {
        return;
    }

    const LO_LANE: [u8; 16] = [
        0x56, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5C, 0x5D, 0x59, 0x48, 0x48, 0x49, 0x48,
        0x68,
    ];
    const HI_LANE: [u8; 16] = [
        0x01, 0x00, 0x02, 0x04, 0x08, 0x30, 0x08, 0x10, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
        0x40,
    ];

    let lo_tbl = crate::simd_ops::load_u8x16(&LO_LANE);
    let hi_tbl = crate::simd_ops::load_u8x16(&HI_LANE);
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

        let c0 = vcltq_s8(vreinterpretq_s8_u8(v0), neg64);
        let c1 = vcltq_s8(vreinterpretq_s8_u8(v1), neg64);
        let c2 = vcltq_s8(vreinterpretq_s8_u8(v2), neg64);
        let c3 = vcltq_s8(vreinterpretq_s8_u8(v3), neg64);
        let cont = crate::neon_movemask_64(c0, c1, c2, c3);

        let cls0 = vandq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v0, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v0)),
        );
        let cls1 = vandq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v1, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v1)),
        );
        let cls2 = vandq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v2, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v2)),
        );
        let cls3 = vandq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v3, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v3)),
        );

        let ws = crate::neon_movemask_64(
            vtstq_u8(cls0, ws_planes),
            vtstq_u8(cls1, ws_planes),
            vtstq_u8(cls2, ws_planes),
            vtstq_u8(cls3, ws_planes),
        );
        let digit = crate::neon_movemask_64(
            vtstq_u8(cls0, digit_plane),
            vtstq_u8(cls1, digit_plane),
            vtstq_u8(cls2, digit_plane),
            vtstq_u8(cls3, digit_plane),
        );
        let word = crate::neon_movemask_64(
            vtstq_u8(cls0, word_planes),
            vtstq_u8(cls1, word_planes),
            vtstq_u8(cls2, word_planes),
            vtstq_u8(cls3, word_planes),
        );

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
    let (chunks, remainder) = input.as_chunks::<64>();

    for (idx, chunk) in chunks.iter().enumerate() {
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
        state.process_masks(masks, u64::MAX, idx * 64, input);
    }

    if !remainder.is_empty() {
        let mut tail = [0u8; 64];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u64 << remainder.len()) - 1;
        let masks = classify_64(
            &tail,
            lo_tbl,
            hi_tbl,
            mask_0f,
            neg64,
            ws_planes,
            digit_plane,
            word_planes,
        );
        state.process_masks(masks, valid_mask, chunks.len() * 64, input);
    }

    state.finish(input);
}

/// مُجزِّئ ما قبل التجزئة بكتل 64 بايت مع إعادة استخدام شريط إزاحات [`PreTokenSpanTape`]
/// وتوجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`) أو **NEON** (`aarch64`).
///
/// # القاعدة الذهبية
/// تحقّق من صلاحية `UTF-8` عبر [`crate::utf8::validate_utf8_simd`] أولًا على أي مدخل غير موثوق
/// قبل تمريره إلى هذه الدالة.
pub fn tokenize_simd_into(input: &[u8], out: &mut PreTokenSpanTape) {
    #[cfg(target_arch = "x86_64")]
    if let Some(token) = crate::simd_ops::Avx2Token::summon() {
        // SAFETY: `token: Avx2Token` يثبت التحقق وقت التشغيل من دعم `avx2`.
        unsafe { tokenize_simd_avx2_into(token, input, out) };
        return;
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(token) = crate::simd_ops::NeonToken::summon() {
        // SAFETY: `token: NeonToken` يثبت التحقق وقت التشغيل من دعم `neon`.
        unsafe { tokenize_simd_neon_into(token, input, out) };
        return;
    }
    tokenize_simd_portable_into(input, out);
}

/// مُجزِّئ ما قبل التجزئة بكتل 64 بايت مع توجيه تلقائي وقت التشغيل إلى **AVX2** (`x86_64`)
/// أو **NEON** (`aarch64`) ومسار احتياطي محمول آمن.
///
/// # القاعدة الذهبية
/// تحقّق من صلاحية `UTF-8` عبر [`crate::utf8::validate_utf8_simd`] أولًا على أي مدخل غير موثوق
/// قبل تمريره إلى هذه الدالة؛ وإلا فقد تُعامل بايتات `UTF-8` غير الصالحة (مثل `0x80` بعد رقم)
/// كبايتات استمرار وتلتصق بالرمز السابق.
pub fn tokenize_simd(input: &[u8]) -> TokenTape<'_> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut spans = PreTokenSpanTape::with_capacity(input.len() / 4 + 1);
    tokenize_simd_into(input, &mut spans);
    spans_to_tape(&spans, input)
}

/// توليد حمولة نصية حتمية مختلطة (عربية + إنجليزية + أرقام + ترقيم + إيموجي) للاختبارات وقياسات `criterion`.
pub fn sample_gigatoken_payload(records: usize) -> Vec<u8> {
    let mut out = String::with_capacity(records * 72);
    for i in 0..records {
        out.push_str("مرحبا rust_simd ");
        out.push_str(&i.to_string());
        out.push_str(": أمان+أداء=100%! 🦀\n");
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_all_tokenizers_match(input: &[u8]) {
        let naive = tokenize_naive(input);
        let portable = tokenize_simd_portable(input);
        let simd = tokenize_simd(input);

        let label = String::from_utf8_lossy(input);
        assert_eq!(
            portable, naive,
            "tokenize_simd_portable mismatch on {label}"
        );
        assert_eq!(simd, naive, "tokenize_simd mismatch on {label}");

        #[cfg(target_arch = "x86_64")]
        if let Some(token) = crate::simd_ops::Avx2Token::summon() {
            // SAFETY: `token: Avx2Token` يثبت دعم `avx2` وقت التشغيل.
            let avx2 = unsafe { tokenize_simd_avx2(token, input) };
            assert_eq!(avx2, naive, "tokenize_simd_avx2 mismatch on {label}");
        }

        // التحقق من خاصية صفر النسخ: كل شريحة تشير مباشرة إلى داخل ذاكرة `input`
        let base_ptr = input.as_ptr() as usize;
        let end_ptr = base_ptr + input.len();
        for tok in &simd {
            let p = tok.slice.as_ptr() as usize;
            assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
        }
    }

    #[test]
    fn utf8_continuation_mask_covers_all_256_byte_values() {
        for base in (0usize..256).step_by(64) {
            let mut block = [0u8; 64];
            let mut expected = 0u64;
            for (i, slot) in block.iter_mut().enumerate() {
                let b = (base + i) as u8;
                *slot = b;
                if (0x80..=0xBF).contains(&b) {
                    expected |= 1u64 << i;
                }
            }
            assert_eq!(utf8_continuation_mask_64(&block), expected);
            assert_eq!(classify_block_64_portable(&block).cont, expected);
        }
    }

    #[test]
    fn handles_empty_and_unaligned_tail_lengths() {
        assert!(tokenize_naive(b"").is_empty());
        assert!(tokenize_simd(b"").is_empty());
        assert_all_tokenizers_match(b"");

        let samples: &[&[u8]] = &[
            b"a",
            b"1",
            b" ",
            b"!",
            b"hello_world 2026!",
            "مرحبا بالعالم 2026! 🦀".as_bytes(),
            "أداء+أمان==100%\t\nسطر_ثانٍ".as_bytes(),
        ];
        for &s in samples {
            assert_all_tokenizers_match(s);
        }

        // اختبار جميع الأطوال من 1 إلى 130 بايت (عبور حدود 32 و 64 و 128 بايت)
        let base = sample_gigatoken_payload(4);
        for len in 1..=130.min(base.len()) {
            assert_all_tokenizers_match(&base[..len]);
        }
    }

    #[test]
    fn multibyte_utf8_never_splits_across_64_byte_boundaries() {
        // اختبار محارف 2-بايت (عربي)، 3-بايت (شجرة/عملة)، و 4-بايت (إيموجي 🦀) تعبر الحد 64 عند كل إزاحة
        let multibyte_samples = ["م", "€", "🦀", "مرحبا🦀2026"];
        for sym in multibyte_samples {
            for prefix_len in 58..=66 {
                let mut buf = vec![b'a'; prefix_len];
                buf.extend_from_slice(sym.as_bytes());
                buf.extend_from_slice(b" 42!");
                assert_all_tokenizers_match(&buf);

                // التأكد أن كل شريحة ناتجة هي UTF-8 صالحة لم تنقسم وسط نقطة ترميز
                let tokens = tokenize_simd(&buf);
                for tok in &tokens {
                    assert!(
                        std::str::from_utf8(tok.slice).is_ok(),
                        "UTF-8 codepoint split at prefix_len={prefix_len}, sym={sym}"
                    );
                }
            }
        }
    }

    #[test]
    fn all_256_bytes_match_between_avx2_portable_and_naive() {
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        assert_all_tokenizers_match(&all_bytes);

        // بايت استمرار في البداية وبعد رقم لاختبار التطابق حتى على مدخلات غير صالحة UTF-8
        assert_all_tokenizers_match(&[0x80, 0x81, b'1', 0x80, b'a', b'!']);
    }

    #[test]
    fn large_payload_parity_and_non_empty_tokens() {
        let payload = sample_gigatoken_payload(256);
        assert_all_tokenizers_match(&payload);
        let tokens = tokenize_simd(&payload);
        assert!(tokens.iter().any(|t| t.class == TokenClass::Word));
        assert!(tokens.iter().any(|t| t.class == TokenClass::Digit));
        assert!(tokens.iter().any(|t| t.class == TokenClass::Whitespace));
        assert!(tokens.iter().any(|t| t.class == TokenClass::Punctuation));
    }

    #[test]
    fn pretoken_span_tape_into_apis_match_scalar_oracle_and_preserve_capacity() {
        #[cfg(target_pointer_width = "64")]
        assert_eq!(std::mem::size_of::<PreTokenSpan>(), 24);

        let payload = sample_gigatoken_payload(16);
        let expected = tokenize_naive(&payload);

        let mut spans = PreTokenSpanTape::with_capacity(expected.len() + 16);
        let initial_cap = spans.capacity();

        for tok_fn in [
            tokenize_naive_into,
            tokenize_simd_portable_into,
            tokenize_simd_into,
        ] {
            tok_fn(&payload, &mut spans);
            let reconstructed: TokenTape<'_> = spans
                .iter()
                .map(|s| s.to_token(&payload).expect("valid span"))
                .collect();
            assert_eq!(reconstructed, expected);
            assert_eq!(spans.capacity(), initial_cap);
        }

        // مسح مدخل فارغ يجب أن يفرّغ الشريط دون فقدان السعة المحجوزة
        tokenize_simd_into(b"", &mut spans);
        assert!(spans.is_empty());
        assert_eq!(spans.capacity(), initial_cap);
    }

    #[test]
    fn pretoken_span_checked_slice_returns_none_on_mismatched_or_overflowing_inputs() {
        let input = b"rust_simd 2026!";
        let mut spans = PreTokenSpanTape::new();
        tokenize_simd_into(input, &mut spans);
        let digits = spans[2];
        assert_eq!(digits.slice(input), Some(&b"2026"[..]));
        // مدخل مبتور يرجع None دون panic
        assert_eq!(digits.slice(b"short"), None);
        assert_eq!(digits.to_token(b"short"), None);

        // إزاحات فائضة أو خارج الحدود ترجع None دون panic
        let overflow_span = PreTokenSpan::new(TokenClass::Word, usize::MAX - 2, 10);
        assert_eq!(overflow_span.slice(input), None);
        assert_eq!(overflow_span.to_token(input), None);
    }
}
