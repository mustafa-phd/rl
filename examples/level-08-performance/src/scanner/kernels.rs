//! أنوية المرحلة 1 لماسح JSON الهيكلي (المحمول 64-بايت، AVX2/PCLMULQDQ، وARM64 NEON/PMULL).

use super::{BlockState64, JsonScanError, TokenKind, eq_mask_u64, prefix_xor_u64};
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
use super::{Tape, tape_sink};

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
pub(super) fn scan_simd_portable_sink<S: crate::SpanSink<TokenKind>>(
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
pub(crate) fn scan_simd_avx2_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_avx2_with_sink(token, input, out, prefix_xor_u64)
}

/// المرحلة 1 بـ **AVX2 + PCLMULQDQ (`_mm_clmulepi64_si128`)** داخل مصرف `SpanSink`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,pclmulqdq")]
pub(crate) fn scan_simd_avx2_pclmul_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::Avx2PclmulToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_avx2_with_sink(token.avx2(), input, out, |mask| token.prefix_xor_u64(mask))
}

/// المرحلة 1 بـ **AVX2 (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي.
#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) fn scan_simd_avx2(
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
pub(crate) fn scan_simd_avx2_pclmul(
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
pub(crate) fn scan_simd_neon_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_neon_with_sink(token, input, out, prefix_xor_u64)
}

/// المرحلة 1 بـ **ARM64 NEON + PMULL (`vmull_p64`)** داخل مصرف `SpanSink`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
pub(crate) fn scan_simd_neon_pmull_sink<S: crate::SpanSink<TokenKind>>(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    scan_simd_neon_with_sink(token.neon(), input, out, |mask| token.prefix_xor_u64(mask))
}

/// المرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة)** مع `prefix_xor_u64` القياسي.
#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
pub(crate) fn scan_simd_neon(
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
pub(crate) fn scan_simd_neon_pmull(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
) -> Result<Tape<'_>, JsonScanError> {
    let mut sink = tape_sink(input);
    scan_simd_neon_pmull_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

#[inline]
pub(super) fn scan_simd_sink<S: crate::SpanSink<TokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), JsonScanError> {
    crate::simd_ops::dispatch_simd_clmul!(
        avx2_pclmul: crate::simd_ops::kernels::scan_simd_avx2_pclmul_sink,
        avx2: crate::simd_ops::kernels::scan_simd_avx2_sink,
        neon_pmull: crate::simd_ops::kernels::scan_simd_neon_pmull_sink,
        neon: crate::simd_ops::kernels::scan_simd_neon_sink,
        fallback: scan_simd_portable_sink(input, out),
        args: (input, out)
    )
}
