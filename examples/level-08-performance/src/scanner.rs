//! ماسح هيكلي فائق السرعة بنمط **SIMD (`AVX2` — 64 بايت دفعة واحدة)** و **SWAR (`u64` — 8 بايت)**
//! مع أقنعة بتّية (`Bitmasks`) وقناع تهريب بلا تفرّع (`simdjson` escape algorithm)
//! وشريط مسطّح صفري النسخ (`Flat Tape`) — النواة الهندسية وراء `simdjson` و `gigatoken` و `simdxml`.

use std::fmt;

/// أخطاء ماسح JSON الهيكلي المغلق على الفشل (`Fail-Closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonScanError {
    /// سلسلة نصية JSON فُتحت بعلامة اقتباس `"` عند الإزاحة `open_pos` ولم تُغلق قبل نهاية المدخل.
    UnclosedString { open_pos: usize },
}

impl fmt::Display for JsonScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnclosedString { open_pos } => {
                write!(f, "unclosed JSON string opened at byte {open_pos}")
            }
        }
    }
}

impl std::error::Error for JsonScanError {}

/// نوع الرمز الهيكلي في الشريط المسطّح (`Flat Tape`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    LBrace,   // {
    RBrace,   // }
    LBracket, // [
    RBracket, // ]
    Colon,    // :
    Comma,    // ,
    String,   // نص محصور بين "..." (شريحة صفرية النسخ دون علامتي الاقتباس)
}

/// رمز واحد في الشريط المسطّح يحمل شريحة صفرية النسخ `&'a [u8]` تشير مباشرةً إلى المدخل الأصلي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub kind: TokenKind,
    pub pos: usize,
    pub slice: &'a [u8],
}

/// الشريط المسطّح (`Flat Tape`): مصفوفة متجاورة في الذاكرة بدل شجرة AST مبعثرة على الـ Heap.
pub type Tape<'a> = Vec<Token<'a>>;

/// مدخل شريط إزاحات خالٍ من مدد الصلاحية لرموز الماسح الهيكلي (24 بايت على 64-بت).
pub type TokenSpan = crate::SpanEntry<TokenKind>;

/// شريط إزاحات مسطّح قابل لإعادة الاستخدام عبر `clear()` دون أي تخصيص جديد على الكومة.
pub type TokenSpanTape = crate::SpanTape<TokenKind>;

impl TokenSpan {
    /// استرجاع شريحة `&'a [u8]` صفرية النسخ بزمن `O(1)` من المدخل الأصلي مع فحص الفيضان والحدود.
    ///
    /// يعيد `None` بدل `panic!` إذا مرّر المستدعي مخزنًا مبتورًا أو غير مطابق للشريط.
    #[inline]
    pub fn slice<'a>(&self, input: &'a [u8]) -> Option<&'a [u8]> {
        let extra_offset = usize::from(matches!(self.kind, TokenKind::String));
        self.checked_slice_with_offset(input, extra_offset)
    }

    /// تحويل مدخل الإزاحة إلى [`Token`] يحمل الشريحة المستعارة من `input`، أو `None` عند تجاوز الحدود.
    #[inline]
    pub fn to_token<'a>(&self, input: &'a [u8]) -> Option<Token<'a>> {
        Some(Token {
            kind: self.kind,
            pos: self.pos(),
            slice: self.slice(input)?,
        })
    }
}

/// بناء مصرف [`crate::SliceTapeSink`] يجمع رموز [`Token`] في تمريرة واحدة دون شريط إزاحات وسيط.
#[inline]
fn tape_sink<'a>(
    input: &'a [u8],
) -> crate::SliceTapeSink<
    'a,
    TokenKind,
    Token<'a>,
    impl crate::SliceTokenBuilder<'a, TokenKind, Token<'a>>,
> {
    let cap = if input.is_empty() {
        0
    } else {
        input.len() / 3 + 1
    };
    crate::SliceTapeSink::with_capacity(
        input,
        cap,
        |buf: &'a [u8], kind: TokenKind, pos: usize, len: usize| {
            let start = pos + usize::from(matches!(kind, TokenKind::String));
            Token {
                kind,
                pos,
                slice: &buf[start..start + len],
            }
        },
    )
}

/// توليد قناع 8-بت بحيث يكون البت `i` مضاءً (`1`) إذا كان البايت `i` في الكلمة `word` يساوي `target`.
///
/// يعتمد على اختبار البايت الصفري بلا استلاف عبر البايتات (`borrow-free SWAR`) لمنع الإيجابيات الكاذبة
/// على البايت `target ^ 0x01` بعد أي بايت مطابق، ثم ضغط البتات العليا الثمانية في 8 بتات بضرب واحد (`SWAR movemask`).
#[inline]
pub fn eq_mask_u64(word: u64, target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const MOVEMASK_MAGIC: u64 = 0x0002_0408_1020_4081;

    let x = word ^ (LO * u64::from(target));
    let has_zero = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F);
    (has_zero.wrapping_mul(MOVEMASK_MAGIC) >> 56) as u8
}

/// حساب قناع «داخل النص» بلا أي تفرّع عبر XOR التراكمي (`prefix_xor` المكافئ لـ `CLMUL`).
///
/// كل بت `1` في `quote_mask` يقلب حالة «داخل النص» لما بعده داخل الكتلة.
#[inline]
pub fn prefix_xor(mut mask: u8) -> u8 {
    mask ^= mask << 1;
    mask ^= mask << 2;
    mask ^= mask << 4;
    mask
}

/// حساب قناع «داخل النص» على كتلة 64 بايت بلا تفرّع عبر `prefix_xor` القياسي بعرض 64-بت.
#[inline]
pub fn prefix_xor_u64(mut mask: u64) -> u64 {
    mask ^= mask << 1;
    mask ^= mask << 2;
    mask ^= mask << 4;
    mask ^= mask << 8;
    mask ^= mask << 16;
    mask ^= mask << 32;
    mask
}

/// حساب `prefix_xor` لـ 64 بت مع توجيه تلقائي وقت التشغيل عبر رموز القدرات في [`crate::simd_ops`]
/// إلى `PCLMULQDQ` (`x86_64`) أو `PMULL` (`aarch64`) أو المسار القياسي الآمن [`prefix_xor_u64`].
#[inline]
pub fn prefix_xor_u64_simd(mask: u64) -> u64 {
    crate::simd_ops::dispatch_prefix_xor_u64(mask, prefix_xor_u64)
}

#[inline]
fn structural_kind(byte: u8) -> Option<TokenKind> {
    match byte {
        b'{' => Some(TokenKind::LBrace),
        b'}' => Some(TokenKind::RBrace),
        b'[' => Some(TokenKind::LBracket),
        b']' => Some(TokenKind::RBracket),
        b':' => Some(TokenKind::Colon),
        b',' => Some(TokenKind::Comma),
        _ => None,
    }
}

/// جدول بحث ثابت (`256 B`) لتحويل أي بايت هيكلي إلى `Option<TokenKind>` مع إعادة تحقق دفاعي في المرحلة 2.
const STRUCT_KIND_LUT: [Option<TokenKind>; 256] = {
    let mut lut = [None; 256];
    lut[b'{' as usize] = Some(TokenKind::LBrace);
    lut[b'}' as usize] = Some(TokenKind::RBrace);
    lut[b'[' as usize] = Some(TokenKind::LBracket);
    lut[b']' as usize] = Some(TokenKind::RBracket);
    lut[b':' as usize] = Some(TokenKind::Colon);
    lut[b',' as usize] = Some(TokenKind::Comma);
    lut
};

#[inline]
fn scan_naive_sink<S: crate::SpanSink<TokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    out.clear();
    let mut in_string = false;
    let mut escaped = false;
    let mut open_quote = 0usize;

    for (pos, &b) in input.iter().enumerate() {
        if escaped {
            escaped = false;
            if !in_string && let Some(kind) = structural_kind(b) {
                out.push_span(kind, pos, 1);
            }
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if in_string {
            if b == b'"' {
                out.push_span(TokenKind::String, open_quote, pos - (open_quote + 1));
                in_string = false;
            }
            continue;
        }
        if b == b'"' {
            open_quote = pos;
            in_string = true;
            continue;
        }
        if let Some(kind) = structural_kind(b) {
            out.push_span(kind, pos, 1);
        }
    }
    if in_string {
        out.clear();
        return Err(JsonScanError::UnclosedString {
            open_pos: open_quote,
        });
    }
    Ok(())
}

/// خط الأساس الساذج مع إعادة استخدام شريط إزاحات [`TokenSpanTape`] دون تخصيص جديد على الكومة.
pub fn scan_naive_into(input: &[u8], out: &mut TokenSpanTape) -> Result<(), JsonScanError> {
    scan_naive_sink(input, out)
}

/// خط الأساس الساذج: مسح بايتًا تلو الآخر مع تفرعات شرطية في كل دورة.
pub fn scan_naive(input: &[u8]) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_naive_sink(input, &mut sink)?;
    Ok(sink.into_tape())
}

/// حالة الترحيل بين كتل 8 بايت في ماسح SWAR.
struct SwarState<'a, S> {
    prev_escaped: u8,
    prev_in_string: u8,
    open_quote: Option<usize>,
    out: &'a mut S,
}

impl<'a, S: crate::SpanSink<TokenKind>> SwarState<'a, S> {
    #[inline]
    fn new(out: &'a mut S) -> Self {
        Self {
            prev_escaped: 0,
            prev_in_string: 0,
            open_quote: None,
            out,
        }
    }

    /// معالجة كتلة 8 بايت واحدة (أو ذيل مُقنَّع بـ `valid_mask`) وتحديث المصرف المسطّح.
    #[inline]
    fn process_word(&mut self, word: u64, base: usize, valid_mask: u8, input: &[u8]) {
        // المرحلة 1 (Stage 1): تصنيف 8 بايت دفعة واحدة إلى أقنعة بتّية بلا تفرّع
        let bs_mask = eq_mask_u64(word, b'\\') & valid_mask;
        let escaped = crate::simd_ops::compute_escaped_mask(bs_mask, &mut self.prev_escaped);

        let unescaped_quotes = eq_mask_u64(word, b'"') & !escaped & valid_mask;
        let string_mask = prefix_xor(unescaped_quotes) ^ self.prev_in_string;
        // ترحيل البت الأعلى (bit 7) كقناع 0x00 أو 0xFF للكتلة التالية بلا تفرّع
        self.prev_in_string = ((string_mask as i8) >> 7) as u8;

        let struct_mask = (eq_mask_u64(word, b'{')
            | eq_mask_u64(word, b'}')
            | eq_mask_u64(word, b'[')
            | eq_mask_u64(word, b']')
            | eq_mask_u64(word, b':')
            | eq_mask_u64(word, b','))
            & valid_mask;

        // تجاهل الرموز الهيكلية الواقعة داخل النصوص في تعليمة واحدة
        let active_struct = struct_mask & !string_mask;

        // المرحلة 2 (Stage 2): الدوران فقط على البتات المضاءة بـ trailing_zeros و blsr (mask &= mask - 1)
        let mut combined = active_struct | unescaped_quotes;
        while combined != 0 {
            let bit = combined.trailing_zeros() as usize;
            combined &= combined - 1;
            let pos = base + bit;
            let byte = input[pos];
            if byte == b'"' {
                if let Some(start) = self.open_quote.take() {
                    self.out
                        .push_span(TokenKind::String, start, pos - (start + 1));
                } else {
                    self.open_quote = Some(pos);
                }
            } else if let Some(kind) = structural_kind(byte) {
                self.out.push_span(kind, pos, 1);
            }
        }
    }

    #[inline]
    fn finish(self) -> Result<(), JsonScanError> {
        if let Some(open_pos) = self.open_quote {
            self.out.clear();
            return Err(JsonScanError::UnclosedString { open_pos });
        }
        Ok(())
    }
}

#[inline]
fn scan_swar_sink<S: crate::SpanSink<TokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    out.clear();
    let mut state = SwarState::new(out);

    let (chunks, remainder) = input.as_chunks::<8>();
    for (idx, chunk) in chunks.iter().enumerate() {
        state.process_word(u64::from_le_bytes(*chunk), idx * 8, 0xFF, input);
    }

    // معالجة البايتات المتبقية (الذيل < 8 بايت) دون نسخ المدخل الأصلي أو تجاوز الحدود
    if !remainder.is_empty() {
        let mut tail = [0u8; 8];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u8 << remainder.len()) - 1;
        state.process_word(
            u64::from_le_bytes(tail),
            chunks.len() * 8,
            valid_mask,
            input,
        );
    }
    state.finish()
}

/// الماسح الهيكلي السريع بنمط **SWAR (`u64`)** مع إعادة استخدام شريط إزاحات [`TokenSpanTape`].
pub fn scan_swar_into(input: &[u8], out: &mut TokenSpanTape) -> Result<(), JsonScanError> {
    scan_swar_sink(input, out)
}

/// الماسح الهيكلي السريع بنمط **SWAR (`u64`)** مع قناع تهريب ونصوص بلا تفرّع وشريط `Tape` مسطّح صفري النسخ.
pub fn scan_swar(input: &[u8]) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_swar_sink(input, &mut sink)?;
    Ok(sink.into_tape())
}

/// حالة الترحيل بين كتل 64 بايت في ماسح SIMD (AVX2 أو NEON أو المسار المحمول).
struct BlockState64<'a, S> {
    prev_escaped: u64,
    prev_in_string: u64,
    open_quote: Option<usize>,
    out: &'a mut S,
}

impl<'a, S: crate::SpanSink<TokenKind>> BlockState64<'a, S> {
    #[inline]
    fn new(out: &'a mut S) -> Self {
        Self {
            prev_escaped: 0,
            prev_in_string: 0,
            open_quote: None,
            out,
        }
    }

    /// المرحلة 1.5 (تهريب + قناع نصوص 64-بت) والمرحلة 2 (تغذية المصرف المسطّح `SpanSink`).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn process_masks_with<F>(
        &mut self,
        bs_mask: u64,
        quote_mask: u64,
        struct_mask: u64,
        valid_mask: u64,
        base: usize,
        input: &[u8],
        mut prefix_xor_fn: F,
    ) where
        F: FnMut(u64) -> u64,
    {
        let bs = bs_mask & valid_mask;
        let escaped = crate::simd_ops::compute_escaped_mask(bs, &mut self.prev_escaped);

        let unescaped_quotes = quote_mask & !escaped & valid_mask;
        let string_mask = prefix_xor_fn(unescaped_quotes) ^ self.prev_in_string;
        // ترحيل البت الأعلى (bit 63) كقناع 0 أو u64::MAX للكتلة التالية بلا تفرّع
        self.prev_in_string = ((string_mask as i64) >> 63) as u64;

        let active_struct = struct_mask & valid_mask & !string_mask;
        let mut combined = active_struct | unescaped_quotes;

        while combined != 0 {
            let bit = combined.trailing_zeros() as usize;
            combined &= combined - 1;
            let pos = base + bit;
            let byte = input[pos];
            if byte == b'"' {
                if let Some(start) = self.open_quote.take() {
                    self.out
                        .push_span(TokenKind::String, start, pos - (start + 1));
                } else {
                    self.open_quote = Some(pos);
                }
            } else if let Some(kind) = STRUCT_KIND_LUT[byte as usize] {
                self.out.push_span(kind, pos, 1);
            }
        }
    }

    #[inline(always)]
    fn process_masks(
        &mut self,
        bs_mask: u64,
        quote_mask: u64,
        struct_mask: u64,
        valid_mask: u64,
        base: usize,
        input: &[u8],
    ) {
        self.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            valid_mask,
            base,
            input,
            prefix_xor_u64,
        );
    }

    #[inline]
    fn finish(self) -> Result<(), JsonScanError> {
        if let Some(open_pos) = self.open_quote {
            self.out.clear();
            return Err(JsonScanError::UnclosedString { open_pos });
        }
        Ok(())
    }
}

/// تصنيف كتلة 64 بايت عبر SWAR محمول (8 كلمات `u64`) لإنتاج أقنعة 64-بت على المعماريات غير الداعمة لـ AVX2.
#[inline]
fn classify_block_64_portable(block: &[u8; 64]) -> (u64, u64, u64) {
    let mut bs_mask = 0u64;
    let mut quote_mask = 0u64;
    let mut struct_mask = 0u64;

    let (words, _) = block.as_chunks::<8>();
    for (i, chunk) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        let shift = i * 8;
        bs_mask |= u64::from(eq_mask_u64(word, b'\\')) << shift;
        quote_mask |= u64::from(eq_mask_u64(word, b'"')) << shift;
        let sm = eq_mask_u64(word, b'{')
            | eq_mask_u64(word, b'}')
            | eq_mask_u64(word, b'[')
            | eq_mask_u64(word, b']')
            | eq_mask_u64(word, b':')
            | eq_mask_u64(word, b',');
        struct_mask |= u64::from(sm) << shift;
    }

    (bs_mask, quote_mask, struct_mask)
}

#[inline]
fn scan_simd_portable_sink<S: crate::SpanSink<TokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    out.clear();
    let mut state = BlockState64::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let (bs_mask, quote_mask, struct_mask) = classify_block_64_portable(chunk);
        state.process_masks(bs_mask, quote_mask, struct_mask, valid_mask, base, input);
    });
    state.finish()
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) مع إعادة استخدام [`TokenSpanTape`].
pub fn scan_simd_portable_into(input: &[u8], out: &mut TokenSpanTape) -> Result<(), JsonScanError> {
    scan_simd_portable_sink(input, out)
}

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) عند غياب AVX2 أو على معماريات غير `x86_64`.
pub fn scan_simd_portable(input: &[u8]) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_portable_sink(input, &mut sink)?;
    Ok(sink.into_tape())
}

// جدول Nibble مشترك (16 بايت) لتصنيف الرموز الستة { } [ ] : , دفعة واحدة دون أي إيجابيات كاذبة:
// bit 0 (0x01): '[' (0x5B), ']' (0x5D), '{' (0x7B), '}' (0x7D) -> lo in {B, D}, hi in {5, 7}
// bit 1 (0x02): ':' (0x3A)                                     -> lo = A, hi = 3
// bit 2 (0x04): ',' (0x2C)                                     -> lo = C, hi = 2
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const STRUCT_LO_LANE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const STRUCT_HI_LANE: [u8; 16] = [0, 0, 0x04, 0x02, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];

/// الحلقة المشتركة للمرحلة 1 بـ **AVX2 (64 بايت لكل دورة عبر متجهي 32 بايت)** مع تخصص ثابت لدالة `prefix_xor`:
/// تصنيف متجهي بجدول Nibble (`_mm256_shuffle_epi8`) لستة رموز هيكلية معًا + `cmpeq` للشرطة المائلة وعلامة الاقتباس.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn scan_simd_avx2_with_sink<S, F>(
    _token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
    mut prefix_xor_fn: F,
) -> Result<(), JsonScanError>
where
    S: crate::SpanSink<TokenKind>,
    F: FnMut(u64) -> u64,
{
    use std::arch::x86_64::*;

    let lo_tbl = crate::simd_ops::broadcast_lut_128(&STRUCT_LO_LANE);
    let hi_tbl = crate::simd_ops::broadcast_lut_128(&STRUCT_HI_LANE);
    let mask_0f = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let v_bs = _mm256_set1_epi8(b'\\' as i8);
    let v_quote = _mm256_set1_epi8(b'"' as i8);

    #[target_feature(enable = "avx2")]
    #[inline]
    fn classify_64(
        chunk: &[u8; 64],
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
        zero: __m256i,
        v_bs: __m256i,
        v_quote: __m256i,
    ) -> (u64, u64, u64) {
        let (v0, v1) = crate::simd_ops::load_u8x64(chunk);
        let bs_mask = crate::simd_ops::eq_mask_64(v0, v1, v_bs);
        let quote_mask = crate::simd_ops::eq_mask_64(v0, v1, v_quote);
        let struct_mask =
            crate::simd_ops::nibble_lut_mask_64(v0, v1, lo_tbl, hi_tbl, mask_0f, zero);
        (bs_mask, quote_mask, struct_mask)
    }

    out.clear();
    let mut state = BlockState64::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let (bs_mask, quote_mask, struct_mask) =
            classify_64(chunk, lo_tbl, hi_tbl, mask_0f, zero, v_bs, v_quote);
        state.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            valid_mask,
            base,
            input,
            &mut prefix_xor_fn,
        );
    });
    state.finish()
}

/// المرحلة 1 بـ **AVX2 (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي داخل مصرف `SpanSink`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn scan_simd_avx2_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_avx2_with_sink(token, input, out, prefix_xor_u64)
}

/// المرحلة 1 بـ **AVX2 + PCLMULQDQ (`_mm_clmulepi64_si128`)** داخل مصرف `SpanSink`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,pclmulqdq")]
fn scan_simd_avx2_pclmul_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::Avx2PclmulToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_avx2_with_sink(token.avx2(), input, out, |mask| token.prefix_xor_u64(mask))
}

/// المرحلة 1 بـ **AVX2 (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي.
#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
fn scan_simd_avx2(
    token: crate::simd_ops::Avx2Token,
    input: &[u8],
) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_avx2_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

/// المرحلة 1 بـ **AVX2 + PCLMULQDQ (`_mm_clmulepi64_si128`)** مع تضمين مباشر لـ `prefix_xor` العتادي داخل الحلقة.
#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2,pclmulqdq")]
fn scan_simd_avx2_pclmul(
    token: crate::simd_ops::Avx2PclmulToken,
    input: &[u8],
) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_avx2_pclmul_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

/// الحلقة المشتركة للمرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة عبر 4 متجهات 128-بت)** مع تخصص ثابت لدالة `prefix_xor`:
/// تصنيف متجهي بجدول Nibble (`vqtbl1q_u8` + `vshrq_n_u8::<4>` + `vtstq_u8`) + `vceqq_u8` + اختزال `vpaddq_u8`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
fn scan_simd_neon_with_sink<S, F>(
    _token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
    mut prefix_xor_fn: F,
) -> Result<(), JsonScanError>
where
    S: crate::SpanSink<TokenKind>,
    F: FnMut(u64) -> u64,
{
    use std::arch::aarch64::*;

    let lo_tbl = crate::simd_ops::load_u8x16(&STRUCT_LO_LANE);
    let hi_tbl = crate::simd_ops::load_u8x16(&STRUCT_HI_LANE);
    let mask_0f = vdupq_n_u8(0x0F);
    let v_bs = vdupq_n_u8(b'\\');
    let v_quote = vdupq_n_u8(b'"');

    #[target_feature(enable = "neon")]
    #[inline]
    fn classify_64(
        chunk: &[u8; 64],
        lo_tbl: uint8x16_t,
        hi_tbl: uint8x16_t,
        mask_0f: uint8x16_t,
        v_bs: uint8x16_t,
        v_quote: uint8x16_t,
    ) -> (u64, u64, u64) {
        let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(chunk);
        let bs_mask = crate::simd_ops::eq_mask_64(v0, v1, v2, v3, v_bs);
        let quote_mask = crate::simd_ops::eq_mask_64(v0, v1, v2, v3, v_quote);
        let struct_mask =
            crate::simd_ops::nibble_lut_mask_64(v0, v1, v2, v3, lo_tbl, hi_tbl, mask_0f);
        (bs_mask, quote_mask, struct_mask)
    }

    out.clear();
    let mut state = BlockState64::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let (bs_mask, quote_mask, struct_mask) =
            classify_64(chunk, lo_tbl, hi_tbl, mask_0f, v_bs, v_quote);
        state.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            valid_mask,
            base,
            input,
            &mut prefix_xor_fn,
        );
    });
    state.finish()
}

/// المرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي داخل مصرف `SpanSink`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn scan_simd_neon_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_neon_with_sink(token, input, out, prefix_xor_u64)
}

/// المرحلة 1 بـ **ARM64 NEON + PMULL (`vmull_p64`)** داخل مصرف `SpanSink`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
fn scan_simd_neon_pmull_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_neon_with_sink(token.neon(), input, out, |mask| token.prefix_xor_u64(mask))
}

/// المرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي.
#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
fn scan_simd_neon(
    token: crate::simd_ops::NeonToken,
    input: &[u8],
) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_neon_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

/// المرحلة 1 بـ **ARM64 NEON + PMULL (`vmull_p64`)** مع تضمين مباشر لـ `prefix_xor` العتادي داخل الحلقة.
#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon,aes")]
fn scan_simd_neon_pmull(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_neon_pmull_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

#[inline]
fn scan_simd_sink<S: crate::SpanSink<TokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    crate::simd_ops::dispatch_simd_clmul!(
        avx2_pclmul: scan_simd_avx2_pclmul_sink,
        avx2: scan_simd_avx2_sink,
        neon_pmull: scan_simd_neon_pmull_sink,
        neon: scan_simd_neon_sink,
        fallback: scan_simd_portable_sink(input, out),
        args: (input, out)
    )
}

/// الماسح الهيكلي فائق السرعة بكتل 64 بايت مع إعادة استخدام شريط إزاحات [`TokenSpanTape`]
/// وتوجيه تلقائي وقت التشغيل إلى **AVX2 / PCLMULQDQ** (`x86_64`) أو **NEON / PMULL** (`aarch64`).
///
/// مغلق على الفشل: يعيد [`JsonScanError::UnclosedString`] عند وجود سلسلة نصية غير مغلقة عند `EOF`.
pub fn scan_simd_into(input: &[u8], out: &mut TokenSpanTape) -> Result<(), JsonScanError> {
    scan_simd_sink(input, out)
}

/// الماسح الهيكلي فائق السرعة بكتل 64 بايت مع توجيه تلقائي وقت التشغيل إلى **AVX2 / PCLMULQDQ** (`x86_64`)
/// أو **NEON / PMULL** (`aarch64`) ومسار احتياطي محمول آمن.
///
/// مغلق على الفشل: يعيد [`JsonScanError::UnclosedString`] عند وجود سلسلة نصية غير مغلقة عند `EOF`.
pub fn scan_simd(input: &[u8]) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_sink(input, &mut sink)?;
    Ok(sink.into_tape())
}

/// توليد حمولة JSON حتمية للاختبارات وقياسات الأداء (`criterion`).
pub fn sample_json_payload(records: usize) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(records * 64 + 2);
    out.push('[');
    for i in 0..records {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":"rec_"#);
        let _ = write!(&mut out, "{i}");
        out.push_str(r#"","msg":"skip {a,b:[1:2]} \"ok\"","tags":["fast","swar"]}"#);
    }
    out.push(']');
    out.into_bytes()
}

#[cfg(test)]
#[path = "scanner_tests.rs"]
mod tests;
