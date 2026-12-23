//! ماسح هيكلي فائق السرعة بنمط **SIMD (`AVX2` — 64 بايت دفعة واحدة)** و **SWAR (`u64` — 8 بايت)**
//! مع أقنعة بتّية (`Bitmasks`) وقناع تهريب بلا تفرّع (`simdjson` escape algorithm)
//! وشريط مسطّح صفري النسخ (`Flat Tape`) — النواة الهندسية وراء `simdjson` و `gigatoken` و `simdxml`.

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

/// حساب `prefix_xor` لـ 64 بت بتعليمة العتاد `PCLMULQDQ` (`_mm_clmulepi64_si128`) على `x86_64`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[inline]
unsafe fn prefix_xor_u64_pclmul(mask: u64) -> u64 {
    use std::arch::x86_64::*;

    let v = _mm_set_epi64x(0, mask as i64);
    let all_ones = _mm_set1_epi8(-1);
    let res = _mm_clmulepi64_si128(v, all_ones, 0x00);
    _mm_cvtsi128_si64(res) as u64
}

/// حساب `prefix_xor` لـ 64 بت بتعليمة العتاد `PMULL` (`vmull_p64`) على `aarch64`.
///
/// في حقل غالوا GF(2)، الضرب بلا حمل في `u64::MAX` (`0xFFFF_FFFF_FFFF_FFFF`) يكافئ
/// XOR التراكمي لجميع البتات في تعليمة واحدة.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn prefix_xor_u64_pmull(mask: u64) -> u64 {
    use std::arch::aarch64::*;

    vmull_p64(mask, !0u64) as u64
}

/// حساب `prefix_xor` لـ 64 بت مع توجيه تلقائي وقت التشغيل إلى `PCLMULQDQ` (`x86_64`)
/// أو `PMULL` (`aarch64`) أو المسار القياسي الآمن [`prefix_xor_u64`].
#[inline]
pub fn prefix_xor_u64_simd(mask: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("pclmulqdq") {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `pclmulqdq`.
        return unsafe { prefix_xor_u64_pclmul(mask) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
    {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `aes` و `pmull` (تعليمة `vmull_p64`).
        return unsafe { prefix_xor_u64_pmull(mask) };
    }
    prefix_xor_u64(mask)
}

/// حساب قناع البايتات المُهرَّبة بعد `\` بلا تفرّع على كتلة 8 بايت (`simdjson` odd/even run algorithm).
#[inline]
fn compute_escaped_mask(bs_mask: u8, prev_escaped: &mut u8) -> u8 {
    const EVEN_BITS: u8 = 0x55;
    const ODD_BITS: u8 = 0xAA;

    let prev = *prev_escaped;
    let bs = bs_mask & !prev;
    let starts = bs & !(bs << 1);
    let even_starts = starts & EVEN_BITS;
    let odd_starts = starts & ODD_BITS;

    let even_carries = bs.wrapping_add(even_starts);
    let (odd_carries, odd_overflow) = bs.overflowing_add(odd_starts);
    *prev_escaped = u8::from(odd_overflow);

    let escaped = ((even_carries ^ bs) & ODD_BITS) | ((odd_carries ^ bs) & EVEN_BITS);
    escaped | prev
}

/// حساب قناع البايتات المُهرَّبة بعد `\` بلا تفرّع على كتلة 64 بايت مع ترحيل الحالة عبر الحدود.
///
/// يعتمد على خوارزمية `simdjson` لتحديد سلاسل الشرطات المائلة (`\`) الزوجية والفردية عبر `overflowing_add`.
#[inline]
fn compute_escaped_mask_u64(bs_mask: u64, prev_escaped: &mut u64) -> u64 {
    const EVEN_BITS: u64 = 0x5555_5555_5555_5555;
    const ODD_BITS: u64 = 0xAAAA_AAAA_AAAA_AAAA;

    let prev = *prev_escaped;
    let bs = bs_mask & !prev;
    let starts = bs & !(bs << 1);
    let even_starts = starts & EVEN_BITS;
    let odd_starts = starts & ODD_BITS;

    let even_carries = bs.wrapping_add(even_starts);
    let (odd_carries, odd_overflow) = bs.overflowing_add(odd_starts);
    *prev_escaped = u64::from(odd_overflow);

    let escaped = ((even_carries ^ bs) & ODD_BITS) | ((odd_carries ^ bs) & EVEN_BITS);
    escaped | prev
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

/// خط الأساس الساذج: مسح بايتًا تلو الآخر مع تفرعات شرطية في كل دورة.
pub fn scan_naive(input: &[u8]) -> Tape<'_> {
    let mut tape = Vec::with_capacity(input.len() / 4);
    let mut in_string = false;
    let mut escaped = false;
    let mut open_quote = 0usize;

    for (pos, &b) in input.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'"' {
                tape.push(Token {
                    kind: TokenKind::String,
                    pos: open_quote,
                    slice: &input[open_quote + 1..pos],
                });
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
            tape.push(Token {
                kind,
                pos,
                slice: &input[pos..pos + 1],
            });
        }
    }

    tape
}

/// حالة الترحيل بين كتل 8 بايت في ماسح SWAR.
struct SwarState<'a> {
    prev_escaped: u8,
    prev_in_string: u8,
    open_quote: Option<usize>,
    tape: Tape<'a>,
}

impl<'a> SwarState<'a> {
    /// معالجة كتلة 8 بايت واحدة (أو ذيل مُقنَّع بـ `valid_mask`) وتحديث الشريط المسطّح.
    #[inline]
    fn process_word(&mut self, word: u64, base: usize, valid_mask: u8, input: &'a [u8]) {
        // المرحلة 1 (Stage 1): تصنيف 8 بايت دفعة واحدة إلى أقنعة بتّية بلا تفرّع
        let bs_mask = eq_mask_u64(word, b'\\') & valid_mask;
        let escaped = compute_escaped_mask(bs_mask, &mut self.prev_escaped);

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
                    self.tape.push(Token {
                        kind: TokenKind::String,
                        pos: start,
                        slice: &input[start + 1..pos],
                    });
                } else {
                    self.open_quote = Some(pos);
                }
            } else if let Some(kind) = structural_kind(byte) {
                self.tape.push(Token {
                    kind,
                    pos,
                    slice: &input[pos..pos + 1],
                });
            }
        }
    }
}

/// الماسح الهيكلي السريع بنمط **SWAR (`u64`)** مع قناع تهريب ونصوص بلا تفرّع وشريط `Tape` مسطّح صفري النسخ.
pub fn scan_swar(input: &[u8]) -> Tape<'_> {
    let mut state = SwarState {
        prev_escaped: 0,
        prev_in_string: 0,
        open_quote: None,
        tape: Vec::with_capacity(input.len() / 4),
    };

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

    state.tape
}

/// حالة الترحيل بين كتل 64 بايت في ماسح SIMD (AVX2 أو المسار المحمول).
struct BlockState64<'a> {
    prev_escaped: u64,
    prev_in_string: u64,
    open_quote: Option<usize>,
    tape: Tape<'a>,
}

impl<'a> BlockState64<'a> {
    #[inline]
    fn with_capacity(cap: usize) -> Self {
        Self {
            prev_escaped: 0,
            prev_in_string: 0,
            open_quote: None,
            tape: Vec::with_capacity(cap),
        }
    }

    /// المرحلة 1.5 (تهريب + قناع نصوص 64-بت) والمرحلة 2 (بناء الشريط المسطّح `Flat Tape`).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn process_masks_with<F>(
        &mut self,
        bs_mask: u64,
        quote_mask: u64,
        struct_mask: u64,
        valid_mask: u64,
        base: usize,
        input: &'a [u8],
        mut prefix_xor_fn: F,
    ) where
        F: FnMut(u64) -> u64,
    {
        let bs = bs_mask & valid_mask;
        let escaped = compute_escaped_mask_u64(bs, &mut self.prev_escaped);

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
                    self.tape.push(Token {
                        kind: TokenKind::String,
                        pos: start,
                        slice: &input[start + 1..pos],
                    });
                } else {
                    self.open_quote = Some(pos);
                }
            } else if let Some(kind) = STRUCT_KIND_LUT[byte as usize] {
                self.tape.push(Token {
                    kind,
                    pos,
                    slice: &input[pos..pos + 1],
                });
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
        input: &'a [u8],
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

/// المسار الاحتياطي المحمول (64 بايت لكل كتلة) عند غياب AVX2 أو على معماريات غير `x86_64`.
fn scan_simd_portable(input: &[u8]) -> Tape<'_> {
    let mut state = BlockState64::with_capacity(input.len() / 4);
    let (chunks, remainder) = input.as_chunks::<64>();

    for (idx, chunk) in chunks.iter().enumerate() {
        let (bs_mask, quote_mask, struct_mask) = classify_block_64_portable(chunk);
        state.process_masks(bs_mask, quote_mask, struct_mask, u64::MAX, idx * 64, input);
    }

    if !remainder.is_empty() {
        let mut tail = [0u8; 64];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u64 << remainder.len()) - 1;
        let (bs_mask, quote_mask, struct_mask) = classify_block_64_portable(&tail);
        state.process_masks(
            bs_mask,
            quote_mask,
            struct_mask,
            valid_mask,
            chunks.len() * 64,
            input,
        );
    }

    state.tape
}

/// الحلقة المشتركة للمرحلة 1 بـ **AVX2 (64 بايت لكل دورة عبر متجهي 32 بايت)** مع تخصص ثابت لدالة `prefix_xor`:
/// تصنيف متجهي بجدول Nibble (`_mm256_shuffle_epi8`) لستة رموز هيكلية معًا + `cmpeq` للشرطة المائلة وعلامة الاقتباس.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn scan_simd_avx2_with<F>(input: &[u8], mut prefix_xor_fn: F) -> Tape<'_>
where
    F: FnMut(u64) -> u64,
{
    use std::arch::x86_64::*;

    // جدول Nibble لتصنيف الرموز الستة { } [ ] : , دفعة واحدة دون أي إيجابيات كاذبة:
    // bit 0 (0x01): '[' (0x5B), ']' (0x5D), '{' (0x7B), '}' (0x7D) -> lo in {B, D}, hi in {5, 7}
    // bit 1 (0x02): ':' (0x3A)                                     -> lo = A, hi = 3
    // bit 2 (0x04): ',' (0x2C)                                     -> lo = C, hi = 2
    // SAFETY: المستدعي يضمن تفعيل `avx2` (`#[target_feature(enable = "avx2")]`).
    let (lo_tbl, hi_tbl, mask_0f, zero, v_bs, v_quote) = unsafe {
        (
            _mm256_setr_epi8(
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0,
            ),
            _mm256_setr_epi8(
                0, 0, 0x04, 0x02, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x02, 0,
                0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0,
            ),
            _mm256_set1_epi8(0x0F),
            _mm256_setzero_si256(),
            _mm256_set1_epi8(b'\\' as i8),
            _mm256_set1_epi8(b'"' as i8),
        )
    };

    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn classify_64(
        ptr: *const u8,
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
        zero: __m256i,
        v_bs: __m256i,
        v_quote: __m256i,
    ) -> (u64, u64, u64) {
        // SAFETY: المستدعي يضمن صلاحية قراءة 64 بايت متتالية بدءًا من `ptr`، و `loadu` لا يشترط محاذاة 32B.
        let (v0, v1) = unsafe {
            (
                _mm256_loadu_si256(ptr as *const __m256i),
                _mm256_loadu_si256(ptr.add(32) as *const __m256i),
            )
        };

        let bs0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_bs)) as u32 as u64;
        let bs1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_bs)) as u32 as u64;
        let bs_mask = bs0 | (bs1 << 32);

        let q0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_quote)) as u32 as u64;
        let q1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_quote)) as u32 as u64;
        let quote_mask = q0 | (q1 << 32);

        let lo0 = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v0, mask_0f));
        let hi0 = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask_0f));
        let non_s0 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo0, hi0), zero)) as u32 as u64;

        let lo1 = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v1, mask_0f));
        let hi1 = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask_0f));
        let non_s1 =
            _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo1, hi1), zero)) as u32 as u64;

        let struct_mask = !(non_s0 | (non_s1 << 32));
        (bs_mask, quote_mask, struct_mask)
    }

    let mut state = BlockState64::with_capacity(input.len() / 4);
    let (chunks, remainder) = input.as_chunks::<64>();

    for (idx, chunk) in chunks.iter().enumerate() {
        // SAFETY: `chunk` بطول 64 بايت بالضبط (`&[u8; 64]`)، ونحن داخل دالة `avx2`.
        let (bs_mask, quote_mask, struct_mask) =
            unsafe { classify_64(chunk.as_ptr(), lo_tbl, hi_tbl, mask_0f, zero, v_bs, v_quote) };
        state.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            u64::MAX,
            idx * 64,
            input,
            &mut prefix_xor_fn,
        );
    }

    // معالجة الذيل غير المحاذي (< 64 بايت) عبر مخزن مكدس `[0u8; 64]` وقناع `valid_mask` دون قراءة خارج الحدود
    if !remainder.is_empty() {
        let mut tail = [0u8; 64];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u64 << remainder.len()) - 1;
        // SAFETY: `tail` مصفوفة مكدس بطول 64 بايت بالضبط (`[u8; 64]`)، ونحن داخل دالة `avx2`.
        let (bs_mask, quote_mask, struct_mask) =
            unsafe { classify_64(tail.as_ptr(), lo_tbl, hi_tbl, mask_0f, zero, v_bs, v_quote) };
        state.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            valid_mask,
            chunks.len() * 64,
            input,
            &mut prefix_xor_fn,
        );
    }

    state.tape
}

/// المرحلة 1 بـ **AVX2 (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_simd_avx2(input: &[u8]) -> Tape<'_> {
    // SAFETY: نحن داخل دالة `#[target_feature(enable = "avx2")]`.
    unsafe { scan_simd_avx2_with(input, prefix_xor_u64) }
}

/// المرحلة 1 بـ **AVX2 + PCLMULQDQ (`_mm_clmulepi64_si128`)** مع تضمين مباشر لـ `prefix_xor_u64_pclmul` داخل الحلقة.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,pclmulqdq")]
unsafe fn scan_simd_avx2_pclmul(input: &[u8]) -> Tape<'_> {
    let prefix_xor_fn = |mask| {
        // SAFETY: نحن داخل دالة `#[target_feature(enable = "avx2,pclmulqdq")]`، و `prefix_xor_u64_pclmul`
        // يتطلب `pclmulqdq` فقط فيُضمِّنه LLVM مباشرةً داخل الحلقة وكتلة الذيل.
        unsafe { prefix_xor_u64_pclmul(mask) }
    };
    // SAFETY: نحن داخل دالة `#[target_feature(enable = "avx2,pclmulqdq")]`.
    unsafe { scan_simd_avx2_with(input, prefix_xor_fn) }
}

/// اختزال 4 متجهات مقارنة NEON (كل منها 16 بايت `0xFF`/`0x00`) إلى قناع `u64` واحد (64 بت).
///
/// لأن ARM64 NEON لا يملك تعليمة `movemask` مباشرة مثل `x86_64` (`_mm256_movemask_epi8`)،
/// نضرب كل مسار بوزنه البتّي `[1, 2, 4, 8, 16, 32, 64, 128]` عبر `vandq_u8` ثم نجمع الأزواج
/// ثلاث مرات بـ `vpaddq_u8` لتجميع الـ 64 بتًا داخل أدنى كلمة `u64`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn neon_movemask_64(
    p0: std::arch::aarch64::uint8x16_t,
    p1: std::arch::aarch64::uint8x16_t,
    p2: std::arch::aarch64::uint8x16_t,
    p3: std::arch::aarch64::uint8x16_t,
) -> u64 {
    use std::arch::aarch64::*;

    const BIT_WEIGHTS: [u8; 16] = [
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
        0x80,
    ];
    // SAFETY: `BIT_WEIGHTS` مصفوفة ثابتة صالحة بطول 16 بايت.
    let bit_mask = unsafe { vld1q_u8(BIT_WEIGHTS.as_ptr()) };
    let t0 = vandq_u8(p0, bit_mask);
    let t1 = vandq_u8(p1, bit_mask);
    let t2 = vandq_u8(p2, bit_mask);
    let t3 = vandq_u8(p3, bit_mask);

    let sum0 = vpaddq_u8(t0, t1);
    let sum1 = vpaddq_u8(t2, t3);
    let sum0 = vpaddq_u8(sum0, sum1);
    let sum0 = vpaddq_u8(sum0, sum0);
    vgetq_lane_u64(vreinterpretq_u64_u8(sum0), 0)
}

/// الحلقة المشتركة للمرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة عبر 4 متجهات 128-بت)** مع تخصص ثابت لدالة `prefix_xor`:
/// تصنيف متجهي بجدول Nibble (`vqtbl1q_u8` + `vshrq_n_u8::<4>` + `vtstq_u8`) + `vceqq_u8` + اختزال `vpaddq_u8`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn scan_simd_neon_with<F>(input: &[u8], mut prefix_xor_fn: F) -> Tape<'_>
where
    F: FnMut(u64) -> u64,
{
    use std::arch::aarch64::*;

    const LO_LANE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0];
    const HI_LANE: [u8; 16] = [0, 0, 0x04, 0x02, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];

    // SAFETY: المستدعي يضمن تفعيل `neon`، و `LO_LANE` و `HI_LANE` مصفوفتان ثابتتان بطول 16 بايت بالضبط.
    let (lo_tbl, hi_tbl, mask_0f, v_bs, v_quote) = unsafe {
        (
            vld1q_u8(LO_LANE.as_ptr()),
            vld1q_u8(HI_LANE.as_ptr()),
            vdupq_n_u8(0x0F),
            vdupq_n_u8(b'\\'),
            vdupq_n_u8(b'"'),
        )
    };

    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn classify_64(
        ptr: *const u8,
        lo_tbl: uint8x16_t,
        hi_tbl: uint8x16_t,
        mask_0f: uint8x16_t,
        v_bs: uint8x16_t,
        v_quote: uint8x16_t,
    ) -> (u64, u64, u64) {
        // SAFETY: المستدعي يضمن صلاحية قراءة 64 بايت متتالية بدءًا من `ptr`.
        let (v0, v1, v2, v3) = unsafe {
            (
                vld1q_u8(ptr),
                vld1q_u8(ptr.add(16)),
                vld1q_u8(ptr.add(32)),
                vld1q_u8(ptr.add(48)),
            )
        };

        // SAFETY: نحن داخل دالة `#[target_feature(enable = "neon")]` و `vceqq_u8` تعيد أقنعة 0xFF/0x00.
        let bs_mask = unsafe {
            neon_movemask_64(
                vceqq_u8(v0, v_bs),
                vceqq_u8(v1, v_bs),
                vceqq_u8(v2, v_bs),
                vceqq_u8(v3, v_bs),
            )
        };
        // SAFETY: نحن داخل دالة `#[target_feature(enable = "neon")]` و `vceqq_u8` تعيد أقنعة 0xFF/0x00.
        let quote_mask = unsafe {
            neon_movemask_64(
                vceqq_u8(v0, v_quote),
                vceqq_u8(v1, v_quote),
                vceqq_u8(v2, v_quote),
                vceqq_u8(v3, v_quote),
            )
        };

        // NEON يملك إزاحة بايتية مباشرة `vshrq_n_u8::<4>` واختبار بت غير صفري `vtstq_u8` في تعليمة واحدة
        let s0 = vtstq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v0, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v0)),
        );
        let s1 = vtstq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v1, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v1)),
        );
        let s2 = vtstq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v2, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v2)),
        );
        let s3 = vtstq_u8(
            vqtbl1q_u8(lo_tbl, vandq_u8(v3, mask_0f)),
            vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v3)),
        );
        // SAFETY: نحن داخل دالة `#[target_feature(enable = "neon")]` و `s0..s3` أقنعة 0xFF/0x00 من `vtstq_u8`.
        let struct_mask = unsafe { neon_movemask_64(s0, s1, s2, s3) };
        (bs_mask, quote_mask, struct_mask)
    }

    let mut state = BlockState64::with_capacity(input.len() / 4);
    let (chunks, remainder) = input.as_chunks::<64>();

    for (idx, chunk) in chunks.iter().enumerate() {
        // SAFETY: `chunk` بطول 64 بايت بالضبط (`&[u8; 64]`).
        let (bs_mask, quote_mask, struct_mask) =
            unsafe { classify_64(chunk.as_ptr(), lo_tbl, hi_tbl, mask_0f, v_bs, v_quote) };
        state.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            u64::MAX,
            idx * 64,
            input,
            &mut prefix_xor_fn,
        );
    }

    if !remainder.is_empty() {
        let mut tail = [0u8; 64];
        tail[..remainder.len()].copy_from_slice(remainder);
        let valid_mask = (1u64 << remainder.len()) - 1;
        // SAFETY: `tail` مصفوفة مكدس بطول 64 بايت بالضبط (`[u8; 64]`).
        let (bs_mask, quote_mask, struct_mask) =
            unsafe { classify_64(tail.as_ptr(), lo_tbl, hi_tbl, mask_0f, v_bs, v_quote) };
        state.process_masks_with(
            bs_mask,
            quote_mask,
            struct_mask,
            valid_mask,
            chunks.len() * 64,
            input,
            &mut prefix_xor_fn,
        );
    }

    state.tape
}

/// المرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn scan_simd_neon(input: &[u8]) -> Tape<'_> {
    // SAFETY: نحن داخل دالة `#[target_feature(enable = "neon")]`.
    unsafe { scan_simd_neon_with(input, prefix_xor_u64) }
}

/// المرحلة 1 بـ **ARM64 NEON + PMULL (`vmull_p64`)** مع تضمين مباشر لـ `prefix_xor_u64_pmull` داخل الحلقة.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
unsafe fn scan_simd_neon_pmull(input: &[u8]) -> Tape<'_> {
    let prefix_xor_fn = |mask| {
        // SAFETY: نحن داخل دالة `#[target_feature(enable = "neon,aes")]`، و `prefix_xor_u64_pmull`
        // يتطلب `neon,aes` (`vmull_p64`) فيُضمِّنه LLVM مباشرةً داخل الحلقة وكتلة الذيل.
        unsafe { prefix_xor_u64_pmull(mask) }
    };
    // SAFETY: نحن داخل دالة `#[target_feature(enable = "neon,aes")]`.
    unsafe { scan_simd_neon_with(input, prefix_xor_fn) }
}

/// الماسح الهيكلي فائق السرعة بكتل 64 بايت مع توجيه تلقائي وقت التشغيل إلى **AVX2 / PCLMULQDQ** (`x86_64`)
/// أو **NEON / PMULL** (`aarch64`) ومسار احتياطي محمول آمن.
pub fn scan_simd(input: &[u8]) -> Tape<'_> {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `avx2` و `pclmulqdq`، وكل تحميلات الذاكرة
            // تستخدم `_mm256_loadu_si256` على كتل 64 بايت كاملة أو مخزن ذيل `[0u8; 64]` على المكدس.
            return unsafe { scan_simd_avx2_pclmul(input) };
        }
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم AVX2، وكل تحميلات الذاكرة تستخدم `_mm256_loadu_si256`
        // على كتل 64 بايت كاملة أو مخزن ذيل `[0u8; 64]` على المكدس.
        return unsafe { scan_simd_avx2(input) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            // SAFETY: تحقّقنا وقت التشغيل من دعم `neon` و `aes` و `pmull` (تعليمة `vmull_p64`)،
            // وكل تحميلات الذاكرة تستخدم `vld1q_u8` على كتل 64 بايت كاملة أو مخزن ذيل `[0u8; 64]`.
            return unsafe { scan_simd_neon_pmull(input) };
        }
        // SAFETY: تحقّقنا وقت التشغيل من دعم NEON، وكل تحميلات الذاكرة تستخدم `vld1q_u8`
        // على كتل 64 بايت كاملة أو مخزن ذيل `[0u8; 64]`.
        return unsafe { scan_simd_neon(input) };
    }
    scan_simd_portable(input)
}

/// توليد حمولة JSON حتمية للاختبارات وقياسات الأداء (`criterion`).
pub fn sample_json_payload(records: usize) -> Vec<u8> {
    let mut out = String::with_capacity(records * 64 + 2);
    out.push('[');
    for i in 0..records {
        if i > 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":"rec_"#);
        out.push_str(&i.to_string());
        out.push_str(r#"","msg":"skip {a,b:[1:2]} \"ok\"","tags":["fast","swar"]}"#);
    }
    out.push(']');
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// التحقق من تطابق جميع الماسحات (الساذج، SWAR، المحمول 64B، و SIMD/AVX2) بايتًا لبايت.
    fn assert_all_scanners_match(input: &[u8]) {
        let naive = scan_naive(input);
        let swar = scan_swar(input);
        let portable = scan_simd_portable(input);
        let simd = scan_simd(input);

        let label = String::from_utf8_lossy(input);
        assert_eq!(swar, naive, "scan_swar mismatch on {label}");
        assert_eq!(portable, naive, "scan_simd_portable mismatch on {label}");
        assert_eq!(simd, naive, "scan_simd mismatch on {label}");

        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: تحقّقنا من دعم AVX2 وقت التشغيل.
            let avx2 = unsafe { scan_simd_avx2(input) };
            assert_eq!(avx2, naive, "scan_simd_avx2 mismatch on {label}");
            if std::arch::is_x86_feature_detected!("pclmulqdq") {
                // SAFETY: تحقّقنا من دعم AVX2 و PCLMULQDQ وقت التشغيل.
                let avx2_pclmul = unsafe { scan_simd_avx2_pclmul(input) };
                assert_eq!(
                    avx2_pclmul, naive,
                    "scan_simd_avx2_pclmul mismatch on {label}"
                );
            }
        }

        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: تحقّقنا من دعم NEON وقت التشغيل.
            let neon = unsafe { scan_simd_neon(input) };
            assert_eq!(neon, naive, "scan_simd_neon mismatch on {label}");
            if std::arch::is_aarch64_feature_detected!("aes")
                && std::arch::is_aarch64_feature_detected!("pmull")
            {
                // SAFETY: تحقّقنا من دعم NEON و AES و PMULL وقت التشغيل.
                let neon_pmull = unsafe { scan_simd_neon_pmull(input) };
                assert_eq!(
                    neon_pmull, naive,
                    "scan_simd_neon_pmull mismatch on {label}"
                );
            }
        }
    }

    #[test]
    fn eq_mask_u64_matches_all_256_bit_patterns() {
        for expected in 0u8..=255 {
            let mut bytes = [b'x'; 8];
            for (i, slot) in bytes.iter_mut().enumerate() {
                if (expected & (1 << i)) != 0 {
                    *slot = b',';
                }
            }
            let word = u64::from_le_bytes(bytes);
            assert_eq!(eq_mask_u64(word, b','), expected);
        }
    }

    #[test]
    fn branchless_escape_mask_u8_matches_scalar_reference_exhaustively() {
        for prev_init in [0u8, 1u8] {
            for bs_mask in 0u8..=255 {
                let mut ref_escaped = 0u8;
                let mut ref_prev = prev_init != 0;
                for i in 0..8 {
                    if ref_prev {
                        ref_escaped |= 1 << i;
                        ref_prev = false;
                    } else if (bs_mask & (1 << i)) != 0 {
                        ref_prev = true;
                    }
                }

                let mut branchless_prev = prev_init;
                let got = compute_escaped_mask(bs_mask, &mut branchless_prev);
                assert_eq!(
                    got, ref_escaped,
                    "u8 escaped mismatch for bs={bs_mask:#010b}, prev={prev_init}"
                );
                assert_eq!(
                    branchless_prev,
                    u8::from(ref_prev),
                    "u8 carry mismatch for bs={bs_mask:#010b}, prev={prev_init}"
                );
            }
        }
    }

    #[test]
    fn handles_empty_and_unaligned_tail_lengths() {
        assert!(scan_swar(b"").is_empty());
        assert!(scan_simd(b"").is_empty());
        assert_all_scanners_match(b"");

        let samples: &[&[u8]] = &[
            b"{",
            b"{}",
            b"[1,2]",
            b"{\"k\":1}",
            b"{\"a\":\"b\"}",
            b"{\"a\":\"{,}\",\"c\":[1,2,3]}",
            "{\"ar\":\"مرحبا {1,2}\",\"n\":42}".as_bytes(),
        ];
        for &s in samples {
            assert_all_scanners_match(s);
        }

        // اختبار جميع الأطوال من 1 إلى 130 بايت (عبور حدود 8 و 32 و 64 و 128 بايت)
        let base = sample_json_payload(4);
        for len in 1..=130.min(base.len()) {
            assert_all_scanners_match(&base[..len]);
        }
    }

    #[test]
    fn ignores_structural_bytes_inside_strings_and_zero_copy_slices() {
        let input = br#"{"k":"{a:[1,2]:3}","x":[1,2]}"#;
        assert_all_scanners_match(input);
        let tape = scan_simd(input);

        let strings: Vec<&[u8]> = tape
            .iter()
            .filter(|t| t.kind == TokenKind::String)
            .map(|t| t.slice)
            .collect();
        assert_eq!(strings, vec![&b"k"[..], &b"{a:[1,2]:3}"[..], &b"x"[..]]);

        // التحقق أن الشرائح صفرية النسخ وتشير مباشرة إلى داخل ذاكرة `input`
        let base_ptr = input.as_ptr() as usize;
        let end_ptr = base_ptr + input.len();
        for tok in &tape {
            let p = tok.slice.as_ptr() as usize;
            assert!(p >= base_ptr && p + tok.slice.len() <= end_ptr);
        }
    }

    #[test]
    fn handles_escaped_quotes_and_backslashes_across_chunk_boundaries() {
        // وضع `\"` و `\\"` و `\\\"` عبر حدود 8 بايت و 64 بايت بدقة
        let cases: &[&[u8]] = &[
            br#"{"a":"x\"y{,}z","b":1}"#,
            br#"{"a":"123456\"78","b":"end\\"}"#,
            br#"{"p":"0123456\\","q":"{}"}"#,
            br#"{"t":"a\\\"{,}b","u":"c\\\\\"d","v":"e\\\\"{}"}"#,
            br#"{"unterminated":"{,}"#,
        ];
        for &c in cases {
            assert_all_scanners_match(c);
        }

        // اختبار عبور حدود 64 بايت بعدد شرطات مائلة من 1 إلى 6 (مواضع 60..66)
        for prefix_len in 55..=66 {
            for bs_count in 1..=6 {
                let mut buf = Vec::with_capacity(128);
                buf.extend_from_slice(b"{\"s\":\"");
                buf.resize(prefix_len, b'a');
                buf.extend(std::iter::repeat_n(b'\\', bs_count));
                buf.extend_from_slice(br#""{,}:[]","after":[1,2]}"#);
                assert_all_scanners_match(&buf);
            }
        }
    }

    #[test]
    fn backslashes_outside_strings_preserve_structural_parity() {
        // مدخلات مشوّهة تحتوي شرطات مائلة `\` خارج النصوص قبل رموز هيكلية
        let malformed_cases: &[&[u8]] = &[
            br"a\{b}",
            br"\{,}:[]",
            br"\\{a:1}\,[2]",
            br#"a\{b}"c\"d"\{e}"#,
            br"\\\:a\,b\[c\]",
        ];
        for &case in malformed_cases {
            assert_all_scanners_match(case);
        }

        // التحقق الصريح من إخراج `a\{b}`: يجب إصدار `{` عند الموضع 2 و `}` عند الموضع 4
        let input = br"a\{b}";
        let expected = vec![
            Token {
                kind: TokenKind::LBrace,
                pos: 2,
                slice: &input[2..3],
            },
            Token {
                kind: TokenKind::RBrace,
                pos: 4,
                slice: &input[4..5],
            },
        ];
        assert_eq!(scan_naive(input), expected);
        assert_eq!(scan_swar(input), expected);
        assert_eq!(scan_simd_portable(input), expected);
        assert_eq!(scan_simd(input), expected);

        // شرطات مائلة خارج النصوص على حدود كتل 8 بايت و 64 بايت متبوعة برموز هيكلية
        for boundary in [7usize, 8, 62, 63, 64] {
            for bs_count in 1..=3 {
                let mut buf = vec![b'x'; boundary];
                buf.extend(std::iter::repeat_n(b'\\', bs_count));
                buf.extend_from_slice(br#"{a:1,"s":"x\"y",b:[2,3]}"#);
                assert_all_scanners_match(&buf);
            }
        }
    }

    #[test]
    fn swar_and_simd_match_naive_on_large_payload() {
        let payload = sample_json_payload(256);
        assert_all_scanners_match(&payload);
        assert!(!scan_simd(&payload).is_empty());
    }

    #[test]
    fn eq_mask_u64_exhaustive_all_65536_byte_pairs_for_scanner_targets() {
        const TARGETS: [u8; 10] = [b'\\', b'"', b'{', b'}', b'[', b']', b':', b',', 0x00, 0xFF];

        for target in TARGETS {
            for b0 in 0u8..=255 {
                for b1 in 0u8..=255 {
                    let bytes = [b0, b1, b0, b1, b1, b0, b1, b0];
                    let mut expected = 0u8;
                    for (lane, &b) in bytes.iter().enumerate() {
                        if b == target {
                            expected |= 1 << lane;
                        }
                    }
                    let word = u64::from_le_bytes(bytes);
                    let got = eq_mask_u64(word, target);
                    assert_eq!(
                        got, expected,
                        "eq_mask_u64 mismatch for target={target:#04x}, pair=({b0:#04x}, {b1:#04x})"
                    );
                }
            }
        }
    }

    #[test]
    fn all_scanners_match_naive_on_all_65536_byte_pairs() {
        for b0 in 0u8..=255 {
            for b1 in 0u8..=255 {
                let pair = [b0, b1];
                assert_all_scanners_match(&pair);

                // نُلحق `{` لكشف أي إفساد لحالة `in_string` (باستثناء `\"` غير المقتبَس خارج النصوص)
                if !(b0 == b'\\' && b1 == b'"') {
                    let with_brace = [b0, b1, b'{'];
                    assert_all_scanners_match(&with_brace);
                }
            }
        }
    }

    #[test]
    fn handles_negative_numbers_after_commas_without_false_positive_comma() {
        // `'-'` (0x2D) == `','` (0x2C) ^ 1: صيغة Mycroft تُضيء بتًا كاذبًا على `'-'` بعد `','`
        let input = br"[1,-2]";
        assert_all_scanners_match(input);

        let expected = vec![
            Token {
                kind: TokenKind::LBracket,
                pos: 0,
                slice: &input[0..1],
            },
            Token {
                kind: TokenKind::Comma,
                pos: 2,
                slice: &input[2..3],
            },
            Token {
                kind: TokenKind::RBracket,
                pos: 5,
                slice: &input[5..6],
            },
        ];
        assert_eq!(scan_naive(input), expected);
        assert_eq!(scan_swar(input), expected);
        assert_eq!(scan_simd_portable(input), expected);
        assert_eq!(scan_simd(input), expected);

        let more_negatives = br#"[-1,-2,-3,{"n":-42,"arr":[0,-9,-10]}]"#;
        assert_all_scanners_match(more_negatives);
    }

    #[test]
    fn handles_hash_after_quote_without_leaking_inner_structural_tokens() {
        // `'#'` (0x23) == `'"'` (0x22) ^ 1: صيغة Mycroft تُضيء اقتباسًا كاذبًا على `'#'` فتُسرّب `{`
        let input = br##"{"a":"#{"}"##;
        assert_all_scanners_match(input);

        let expected = vec![
            Token {
                kind: TokenKind::LBrace,
                pos: 0,
                slice: &input[0..1],
            },
            Token {
                kind: TokenKind::String,
                pos: 1,
                slice: b"a",
            },
            Token {
                kind: TokenKind::Colon,
                pos: 4,
                slice: &input[4..5],
            },
            Token {
                kind: TokenKind::String,
                pos: 5,
                slice: b"#{",
            },
            Token {
                kind: TokenKind::RBrace,
                pos: 9,
                slice: &input[9..10],
            },
        ];
        assert_eq!(scan_naive(input), expected);
        assert_eq!(scan_swar(input), expected);
        assert_eq!(scan_simd_portable(input), expected);
        assert_eq!(scan_simd(input), expected);

        let more_cases: &[&[u8]] = &[
            br###"{"a":"#{,}","b":"##[]:"}"###,
            br###"["#{","##{,}","\"#{"]"###,
        ];
        for &case in more_cases {
            assert_all_scanners_match(case);
        }
    }

    #[test]
    fn stage2_defense_in_depth_ignores_non_structural_bytes() {
        // التحقق أن المرحلة 2 ترفض أي بت هيكلي كاذب يشير إلى بايت غير هيكلي (مثل `'-'`)
        let input = br"[1,-2]";
        let mut state = BlockState64::with_capacity(8);
        let bogus_struct_mask = (1u64 << 0) | (1u64 << 2) | (1u64 << 3) | (1u64 << 5);
        state.process_masks(0, 0, bogus_struct_mask, (1u64 << input.len()) - 1, 0, input);
        assert_eq!(state.tape, scan_naive(input));
    }

    #[test]
    fn prefix_xor_u64_simd_matches_scalar_reference() {
        let patterns: [u64; 10] = [
            0,
            1,
            u64::MAX,
            1u64 << 63,
            (1u64 << 2) | (1u64 << 6) | (1u64 << 60),
            0x5555_5555_5555_5555,
            0xAAAA_AAAA_AAAA_AAAA,
            0x0123_4567_89AB_CDEF,
            0xF0F0_0F0F_FF00_00FF,
            0x8000_0000_0000_0001,
        ];
        for mask in patterns {
            assert_eq!(
                prefix_xor_u64_simd(mask),
                prefix_xor_u64(mask),
                "prefix_xor_u64_simd mismatch for {mask:#018x}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn scan_simd_avx2_pclmul_matches_avx2_and_naive() {
        if !(std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("pclmulqdq"))
        {
            return;
        }

        let multi_block = sample_json_payload(8);
        let tail_cases: &[&[u8]] = &[
            b"",
            b"{}",
            br#"{"a":"x\"y{,}z","b":[1,2]}"#,
            br#"{"t":"a\\\"{,}b","u":"c\\\\\"d","v":"e\\\\"{}"}"#,
            &multi_block[..13],
            &multi_block[..63],
            &multi_block[..64],
            &multi_block[..65],
            &multi_block[..127],
            &multi_block[..128],
            &multi_block[..129],
            &multi_block,
        ];

        for &input in tail_cases {
            let naive = scan_naive(input);
            // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `avx2`.
            let avx2 = unsafe { scan_simd_avx2(input) };
            // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `avx2` و `pclmulqdq`.
            let avx2_pclmul = unsafe { scan_simd_avx2_pclmul(input) };
            assert_eq!(avx2_pclmul, avx2, "avx2_pclmul vs avx2 mismatch");
            assert_eq!(avx2_pclmul, naive, "avx2_pclmul vs naive mismatch");
        }

        // عبور حدود 64 بايت مع سلاسل شرطات مائلة فردية وزوجية قبل علامات الاقتباس
        for prefix_len in 58..=66 {
            for bs_count in 1..=6 {
                let mut buf = Vec::with_capacity(128);
                buf.extend_from_slice(b"{\"s\":\"");
                buf.resize(prefix_len, b'a');
                buf.extend(std::iter::repeat_n(b'\\', bs_count));
                buf.extend_from_slice(br#""{,}:[]","after":[1,2]}"#);

                let naive = scan_naive(&buf);
                // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `avx2`.
                let avx2 = unsafe { scan_simd_avx2(&buf) };
                // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `avx2` و `pclmulqdq`.
                let avx2_pclmul = unsafe { scan_simd_avx2_pclmul(&buf) };
                assert_eq!(
                    avx2_pclmul, avx2,
                    "avx2_pclmul vs avx2 mismatch (prefix={prefix_len}, bs={bs_count})"
                );
                assert_eq!(
                    avx2_pclmul, naive,
                    "avx2_pclmul vs naive mismatch (prefix={prefix_len}, bs={bs_count})"
                );
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn scan_simd_neon_pmull_matches_neon_and_naive() {
        if !(std::arch::is_aarch64_feature_detected!("neon")
            && std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull"))
        {
            return;
        }

        let multi_block = sample_json_payload(8);
        let tail_cases: &[&[u8]] = &[
            b"",
            b"{}",
            br#"{"a":"x\"y{,}z","b":[1,2]}"#,
            br#"{"t":"a\\\"{,}b","u":"c\\\\\"d","v":"e\\\\"{}"}"#,
            &multi_block[..13],
            &multi_block[..63],
            &multi_block[..64],
            &multi_block[..65],
            &multi_block[..127],
            &multi_block[..128],
            &multi_block[..129],
            &multi_block,
        ];

        for &input in tail_cases {
            let naive = scan_naive(input);
            // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `neon`.
            let neon = unsafe { scan_simd_neon(input) };
            // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `neon` و `aes` و `pmull`.
            let neon_pmull = unsafe { scan_simd_neon_pmull(input) };
            assert_eq!(neon_pmull, neon, "neon_pmull vs neon mismatch");
            assert_eq!(neon_pmull, naive, "neon_pmull vs naive mismatch");
        }

        // عبور حدود 64 بايت مع سلاسل شرطات مائلة فردية وزوجية قبل علامات الاقتباس
        for prefix_len in 58..=66 {
            for bs_count in 1..=6 {
                let mut buf = Vec::with_capacity(128);
                buf.extend_from_slice(b"{\"s\":\"");
                buf.resize(prefix_len, b'a');
                buf.extend(std::iter::repeat_n(b'\\', bs_count));
                buf.extend_from_slice(br#""{,}:[]","after":[1,2]}"#);

                let naive = scan_naive(&buf);
                // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `neon`.
                let neon = unsafe { scan_simd_neon(&buf) };
                // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `neon` و `aes` و `pmull`.
                let neon_pmull = unsafe { scan_simd_neon_pmull(&buf) };
                assert_eq!(
                    neon_pmull, neon,
                    "neon_pmull vs neon mismatch (prefix={prefix_len}, bs={bs_count})"
                );
                assert_eq!(
                    neon_pmull, naive,
                    "neon_pmull vs naive mismatch (prefix={prefix_len}, bs={bs_count})"
                );
            }
        }
    }
}
