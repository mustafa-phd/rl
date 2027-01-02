//! ماسح هيكلي فائق السرعة بنمط **SIMD (`AVX2` — 64 بايت دفعة واحدة)** و **SWAR (`u64` — 8 بايت)**
//! مع أقنعة بتّية (`Bitmasks`) وقناع تهريب بلا تفرّع (`simdjson` escape algorithm)
//! وشريط مسطّح صفري النسخ (`Flat Tape`) — النواة الهندسية وراء `simdjson` و `gigatoken` و `simdxml`.

pub(crate) mod kernels;

use std::fmt;

use kernels::{scan_simd_portable_sink, scan_simd_sink};

/// أخطاء ماسح JSON الهيكلي المغلق على الفشل (`Fail-Closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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

/// الشريط المسطّح (`Flat Tape`): مصفوفة متجاورة في الذاكرة بدل شجرة AST مبعثرة على ذاكرة الكومة (`Heap`).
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
        let extra_offset = usize::from(matches!(self.kind(), TokenKind::String));
        self.checked_slice_with_offset(input, extra_offset)
    }

    /// تحويل مدخل الإزاحة إلى [`Token`] يحمل الشريحة المستعارة من `input`، أو `None` عند تجاوز الحدود.
    #[inline]
    pub fn to_token<'a>(&self, input: &'a [u8]) -> Option<Token<'a>> {
        Some(Token {
            kind: *self.kind(),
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
                slice: buf.get(start..start + len).unwrap_or_default(),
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

    let xored = word ^ (LO * u64::from(target));
    let has_zero = !(((xored & MASK_7F) + MASK_7F) | xored | MASK_7F);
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
    let mut idx = 0usize;
    while idx < 256 {
        #[expect(
            clippy::indexing_slicing,
            reason = "const LUT initialization with idx < 256"
        )]
        {
            lut[idx] = match idx as u8 {
                b'{' => Some(TokenKind::LBrace),
                b'}' => Some(TokenKind::RBrace),
                b'[' => Some(TokenKind::LBracket),
                b']' => Some(TokenKind::RBracket),
                b':' => Some(TokenKind::Colon),
                b',' => Some(TokenKind::Comma),
                _ => None,
            };
        }
        idx += 1;
    }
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
            let Some(&byte) = input.get(pos) else {
                continue;
            };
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
        if let Some(dst) = tail.get_mut(..remainder.len()) {
            dst.copy_from_slice(remainder);
        }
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
            let Some(&byte) = input.get(pos) else {
                continue;
            };
            if byte == b'"' {
                if let Some(start) = self.open_quote.take() {
                    self.out
                        .push_span(TokenKind::String, start, pos - (start + 1));
                } else {
                    self.open_quote = Some(pos);
                }
            } else if let Some(kind) = STRUCT_KIND_LUT.get(byte as usize).copied().flatten() {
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
