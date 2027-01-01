//! أنوية المرحلة 1 لماسح XML (`simdxml`): المسار المحمول، AVX2/PCLMULQDQ، وARM64 NEON/PMULL.

use crate::scanner::{eq_mask_u64, prefix_xor_u64};

use super::XmlScanState;
use super::types::{XmlBlockMasks, XmlScanError, XmlTokenKind};
#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
use super::types::{XmlTape, xml_tape_sink};

/// تصنيف كتلة 64 بايت عبر المسار المحمول (إعادة استخدام `eq_mask_u64` من `scanner.rs`).
#[inline]
pub(super) fn classify_xml_64_portable(block: &[u8; 64]) -> XmlBlockMasks {
    let mut masks = XmlBlockMasks::default();
    let (words, _) = block.as_chunks::<8>();

    for (word_idx, chunk) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*chunk);
        let shift = word_idx * 8;

        let lt = eq_mask_u64(word, b'<');
        let gt = eq_mask_u64(word, b'>');
        let slash = eq_mask_u64(word, b'/');
        let bang = eq_mask_u64(word, b'!');
        let question = eq_mask_u64(word, b'?');
        let lbracket = eq_mask_u64(word, b'[');
        let rbracket = eq_mask_u64(word, b']');
        let eq = eq_mask_u64(word, b'=');
        let dquote = eq_mask_u64(word, b'"');
        let squote = eq_mask_u64(word, b'\'');
        let dash = eq_mask_u64(word, b'-');

        masks.lt |= u64::from(lt) << shift;
        masks.gt |= u64::from(gt) << shift;
        masks.rbracket |= u64::from(rbracket) << shift;
        masks.dquote |= u64::from(dquote) << shift;
        masks.squote |= u64::from(squote) << shift;
        masks.dash |= u64::from(dash) << shift;
        masks.structural |= u64::from(
            lt | gt | slash | bang | question | lbracket | rbracket | eq | dquote | squote | dash,
        ) << shift;
    }

    masks
}

#[inline]
pub(super) fn scan_xml_simd_portable_sink<S: crate::SpanSink<XmlTokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), XmlScanError> {
    out.clear();
    let mut state = XmlScanState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_xml_64_portable(chunk);
        state.process_block(masks, valid_mask, base, input)?;
    });
    state.finish(input.len())
}

// جدول Nibble مشترك (16 بايت) لتصنيف الرموز الإحدى عشر (`11` رمزًا) (< > / ! ? [ ] = " ' -) دون أي إيجابيات كاذبة:
// bit 0 (0x01): '!'(0x21), '"'(0x22), '\''(0x27), '-'(0x2D), '/'(0x2F) -> hi = 2, lo in {1, 2, 7, D, F}
// bit 1 (0x02): '<'(0x3C), '='(0x3D), '>'(0x3E), '?'(0x3F)             -> hi = 3, lo in {C, D, E, F}
// bit 2 (0x04): '['(0x5B), ']'(0x5D)                                   -> hi = 5, lo in {B, D}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const XML_LO_LANE: [u8; 16] = [
    0, 0x01, 0x01, 0, 0, 0, 0, 0x01, 0, 0, 0, 0x04, 0x02, 0x07, 0x02, 0x03,
];
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const XML_HI_LANE: [u8; 16] = [0, 0, 0x01, 0x02, 0, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// الحلقة المشتركة للمرحلة 1 بـ **AVX2 (64 بايت لكل دورة)** مع تخصص ثابت لدالة `prefix_xor`:
/// جدول Nibble (`_mm256_shuffle_epi8`) لتصنيف المحارف الهيكلية الإحدى عشر (`11` محرفًا) معًا (`< > / ! ? [ ] = " ' -`)
/// + `_mm256_cmpeq_epi8`/`_mm256_movemask_epi8` لإنتاج الأقنعة الفردية للمحدّدات المزاحة.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn scan_xml_simd_avx2_with_sink<S, F>(
    _token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
    mut prefix_xor_fn: F,
) -> Result<(), XmlScanError>
where
    S: crate::SpanSink<XmlTokenKind>,
    F: FnMut(u64) -> u64,
{
    use std::arch::x86_64::*;

    struct Avx2Tables {
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
        zero: __m256i,
        v_lt: __m256i,
        v_gt: __m256i,
        v_rbracket: __m256i,
        v_dquote: __m256i,
        v_squote: __m256i,
        v_dash: __m256i,
    }

    let tbl = Avx2Tables {
        lo_tbl: crate::simd_ops::broadcast_lut_128(&XML_LO_LANE),
        hi_tbl: crate::simd_ops::broadcast_lut_128(&XML_HI_LANE),
        mask_0f: _mm256_set1_epi8(0x0F),
        zero: _mm256_setzero_si256(),
        v_lt: _mm256_set1_epi8(b'<' as i8),
        v_gt: _mm256_set1_epi8(b'>' as i8),
        v_rbracket: _mm256_set1_epi8(b']' as i8),
        v_dquote: _mm256_set1_epi8(b'"' as i8),
        v_squote: _mm256_set1_epi8(b'\'' as i8),
        v_dash: _mm256_set1_epi8(b'-' as i8),
    };

    #[target_feature(enable = "avx2")]
    #[inline]
    fn classify_64(chunk: &[u8; 64], tables: &Avx2Tables) -> XmlBlockMasks {
        let (v0, v1) = crate::simd_ops::load_u8x64(chunk);
        let structural = crate::simd_ops::nibble_lut_mask_64(
            v0,
            v1,
            tables.lo_tbl,
            tables.hi_tbl,
            tables.mask_0f,
            tables.zero,
        );
        if structural == 0 {
            return XmlBlockMasks::default();
        }
        XmlBlockMasks {
            lt: crate::simd_ops::eq_mask_64(v0, v1, tables.v_lt),
            gt: crate::simd_ops::eq_mask_64(v0, v1, tables.v_gt),
            rbracket: crate::simd_ops::eq_mask_64(v0, v1, tables.v_rbracket),
            dquote: crate::simd_ops::eq_mask_64(v0, v1, tables.v_dquote),
            squote: crate::simd_ops::eq_mask_64(v0, v1, tables.v_squote),
            dash: crate::simd_ops::eq_mask_64(v0, v1, tables.v_dash),
            structural,
        }
    }

    out.clear();
    let mut state = XmlScanState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_64(chunk, &tbl);
        state.process_block_with(masks, valid_mask, base, input, &mut prefix_xor_fn)?;
    });
    state.finish(input.len())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(crate) fn scan_xml_simd_avx2_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::Avx2Token,
    input: &[u8],
    out: &mut S,
) -> Result<(), XmlScanError> {
    scan_xml_simd_avx2_with_sink(token, input, out, prefix_xor_u64)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,pclmulqdq")]
pub(crate) fn scan_xml_simd_avx2_pclmul_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::Avx2PclmulToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), XmlScanError> {
    scan_xml_simd_avx2_with_sink(token.avx2(), input, out, |mask| token.prefix_xor_u64(mask))
}

#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
pub(crate) fn scan_xml_simd_avx2(
    token: crate::simd_ops::Avx2Token,
    input: &[u8],
) -> Result<XmlTape<'_>, XmlScanError> {
    let mut sink = xml_tape_sink(input);
    scan_xml_simd_avx2_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "avx2,pclmulqdq")]
pub(crate) fn scan_xml_simd_avx2_pclmul(
    token: crate::simd_ops::Avx2PclmulToken,
    input: &[u8],
) -> Result<XmlTape<'_>, XmlScanError> {
    let mut sink = xml_tape_sink(input);
    scan_xml_simd_avx2_pclmul_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

/// الحلقة المشتركة للمرحلة 1 بـ **ARM64 NEON (64 بايت لكل دورة عبر 4 متجهات 128-بت)** مع تخصص ثابت لدالة `prefix_xor`:
/// جدول Nibble (`vqtbl1q_u8` + `vshrq_n_u8::<4>` + `vtstq_u8`) لتصنيف المحارف الهيكلية الإحدى عشر (`11` محرفًا) معًا
/// (`< > / ! ? [ ] = " ' -`) + `vceqq_u8` و `simd_ops::neon_movemask_64` لإنتاج الأقنعة الفردية.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
fn scan_xml_simd_neon_with_sink<S, F>(
    _token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
    mut prefix_xor_fn: F,
) -> Result<(), XmlScanError>
where
    S: crate::SpanSink<XmlTokenKind>,
    F: FnMut(u64) -> u64,
{
    use std::arch::aarch64::*;

    struct NeonTables {
        lo_tbl: uint8x16_t,
        hi_tbl: uint8x16_t,
        mask_0f: uint8x16_t,
        v_lt: uint8x16_t,
        v_gt: uint8x16_t,
        v_rbracket: uint8x16_t,
        v_dquote: uint8x16_t,
        v_squote: uint8x16_t,
        v_dash: uint8x16_t,
    }

    let lo_tbl = crate::simd_ops::load_u8x16(&XML_LO_LANE);
    let hi_tbl = crate::simd_ops::load_u8x16(&XML_HI_LANE);
    let tbl = NeonTables {
        lo_tbl,
        hi_tbl,
        mask_0f: vdupq_n_u8(0x0F),
        v_lt: vdupq_n_u8(b'<'),
        v_gt: vdupq_n_u8(b'>'),
        v_rbracket: vdupq_n_u8(b']'),
        v_dquote: vdupq_n_u8(b'"'),
        v_squote: vdupq_n_u8(b'\''),
        v_dash: vdupq_n_u8(b'-'),
    };

    #[target_feature(enable = "neon")]
    #[inline]
    fn classify_64(chunk: &[u8; 64], tables: &NeonTables) -> XmlBlockMasks {
        let (v0, v1, v2, v3) = crate::simd_ops::load_u8x64(chunk);
        let structural = crate::simd_ops::nibble_lut_mask_64(
            v0,
            v1,
            v2,
            v3,
            tables.lo_tbl,
            tables.hi_tbl,
            tables.mask_0f,
        );
        if structural == 0 {
            return XmlBlockMasks::default();
        }
        XmlBlockMasks {
            lt: crate::simd_ops::eq_mask_64(v0, v1, v2, v3, tables.v_lt),
            gt: crate::simd_ops::eq_mask_64(v0, v1, v2, v3, tables.v_gt),
            rbracket: crate::simd_ops::eq_mask_64(v0, v1, v2, v3, tables.v_rbracket),
            dquote: crate::simd_ops::eq_mask_64(v0, v1, v2, v3, tables.v_dquote),
            squote: crate::simd_ops::eq_mask_64(v0, v1, v2, v3, tables.v_squote),
            dash: crate::simd_ops::eq_mask_64(v0, v1, v2, v3, tables.v_dash),
            structural,
        }
    }

    out.clear();
    let mut state = XmlScanState::new(out);
    crate::simd_ops::for_each_block_64!(input, |chunk, valid_mask, base| {
        let masks = classify_64(chunk, &tbl);
        state.process_block_with(masks, valid_mask, base, input, &mut prefix_xor_fn)?;
    });
    state.finish(input.len())
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub(crate) fn scan_xml_simd_neon_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::NeonToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), XmlScanError> {
    scan_xml_simd_neon_with_sink(token, input, out, prefix_xor_u64)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
pub(crate) fn scan_xml_simd_neon_pmull_sink<S: crate::SpanSink<XmlTokenKind>>(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
    out: &mut S,
) -> Result<(), XmlScanError> {
    scan_xml_simd_neon_with_sink(token.neon(), input, out, |mask| token.prefix_xor_u64(mask))
}

#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon")]
pub(crate) fn scan_xml_simd_neon(
    token: crate::simd_ops::NeonToken,
    input: &[u8],
) -> Result<XmlTape<'_>, XmlScanError> {
    let mut sink = xml_tape_sink(input);
    scan_xml_simd_neon_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

#[cfg(all(test, target_arch = "aarch64"))]
#[target_feature(enable = "neon,aes")]
pub(crate) fn scan_xml_simd_neon_pmull(
    token: crate::simd_ops::NeonPmullToken,
    input: &[u8],
) -> Result<XmlTape<'_>, XmlScanError> {
    let mut sink = xml_tape_sink(input);
    scan_xml_simd_neon_pmull_sink(token, input, &mut sink)?;
    Ok(sink.into_tape())
}

#[inline]
pub(super) fn scan_xml_simd_sink<S: crate::SpanSink<XmlTokenKind>>(
    input: &[u8],
    out: &mut S,
) -> Result<(), XmlScanError> {
    crate::simd_ops::dispatch_simd_clmul!(
        avx2_pclmul: crate::simd_ops::kernels::scan_xml_simd_avx2_pclmul_sink,
        avx2: crate::simd_ops::kernels::scan_xml_simd_avx2_sink,
        neon_pmull: crate::simd_ops::kernels::scan_xml_simd_neon_pmull_sink,
        neon: crate::simd_ops::kernels::scan_xml_simd_neon_sink,
        fallback: scan_xml_simd_portable_sink(input, out),
        args: (input, out)
    )
}
