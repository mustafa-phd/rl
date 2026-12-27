//! مغلّفات استدعاء آمنة مربوطة ميزةً بميزة بين رموز القدرات الملموسة (`Avx2Token`، `Avx2PclmulToken`،
//! `NeonToken`، `NeonPmullToken`) وبين نوى `#[target_feature]` المسمّاة داخل الحزمة.
//!
//! لا تقبل أي دالة هنا مؤشر `unsafe fn`؛ وبذلك يستحيل على الوحدات المحمية بـ `#[forbid(unsafe_code)]`
//! تمرير دالة غير آمنة عشوائية أو استدعاء نواة برمز قدرة غير مطابق.

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    add_i32x8_avx2 => crate::add_i32x8_avx2,
    [],
    (a: [i32; 8], b: [i32; 8]) -> [i32; 8]
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    add_i32x8_neon => crate::add_i32x8_neon,
    [],
    (a: [i32; 8], b: [i32; 8]) -> [i32; 8]
);

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    add_slices_i32_avx2 => crate::add_slices_i32_avx2,
    [],
    (a: &[i32], b: &[i32], out: &mut [i32])
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    add_slices_i32_neon => crate::add_slices_i32_neon,
    [],
    (a: &[i32], b: &[i32], out: &mut [i32])
);

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    utf8_continuation_mask_64_avx2 => crate::gigatoken::utf8_continuation_mask_64_avx2,
    [],
    (block: &[u8; 64]) -> u64
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    utf8_continuation_mask_64_neon => crate::gigatoken::utf8_continuation_mask_64_neon,
    [],
    (block: &[u8; 64]) -> u64
);

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    tokenize_simd_avx2_sink => crate::gigatoken::tokenize_simd_avx2_sink,
    [S: crate::SpanSink<crate::gigatoken::PreTokenKind>],
    (input: &[u8], out: &mut S)
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    tokenize_simd_neon_sink => crate::gigatoken::tokenize_simd_neon_sink,
    [S: crate::SpanSink<crate::gigatoken::PreTokenKind>],
    (input: &[u8], out: &mut S)
);

#[cfg(all(test, target_arch = "x86_64"))]
define_avx2_kernel!(
    tokenize_simd_avx2 => crate::gigatoken::tokenize_simd_avx2,
    ['a],
    (input: &'a [u8]) -> crate::gigatoken::TokenTape<'a>
);

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    validate_utf8_avx2 => crate::utf8::validate_utf8_avx2,
    [],
    (input: &[u8]) -> bool
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    validate_utf8_neon => crate::utf8::validate_utf8_neon,
    [],
    (input: &[u8]) -> bool
);

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    scan_simd_avx2_sink => crate::scanner::kernels::scan_simd_avx2_sink,
    [S: crate::SpanSink<crate::scanner::TokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::scanner::JsonScanError>
);

#[cfg(target_arch = "x86_64")]
define_avx2_pclmul_kernel!(
    scan_simd_avx2_pclmul_sink => crate::scanner::kernels::scan_simd_avx2_pclmul_sink,
    [S: crate::SpanSink<crate::scanner::TokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::scanner::JsonScanError>
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    scan_simd_neon_sink => crate::scanner::kernels::scan_simd_neon_sink,
    [S: crate::SpanSink<crate::scanner::TokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::scanner::JsonScanError>
);

#[cfg(target_arch = "aarch64")]
define_neon_pmull_kernel!(
    scan_simd_neon_pmull_sink => crate::scanner::kernels::scan_simd_neon_pmull_sink,
    [S: crate::SpanSink<crate::scanner::TokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::scanner::JsonScanError>
);

#[cfg(all(test, target_arch = "x86_64"))]
define_avx2_kernel!(
    scan_simd_avx2 => crate::scanner::kernels::scan_simd_avx2,
    ['a],
    (input: &'a [u8]) -> Result<crate::scanner::Tape<'a>, crate::scanner::JsonScanError>
);

#[cfg(all(test, target_arch = "x86_64"))]
define_avx2_pclmul_kernel!(
    scan_simd_avx2_pclmul => crate::scanner::kernels::scan_simd_avx2_pclmul,
    ['a],
    (input: &'a [u8]) -> Result<crate::scanner::Tape<'a>, crate::scanner::JsonScanError>
);

#[cfg(all(test, target_arch = "aarch64"))]
define_neon_kernel!(
    scan_simd_neon => crate::scanner::kernels::scan_simd_neon,
    ['a],
    (input: &'a [u8]) -> Result<crate::scanner::Tape<'a>, crate::scanner::JsonScanError>
);

#[cfg(all(test, target_arch = "aarch64"))]
define_neon_pmull_kernel!(
    scan_simd_neon_pmull => crate::scanner::kernels::scan_simd_neon_pmull,
    ['a],
    (input: &'a [u8]) -> Result<crate::scanner::Tape<'a>, crate::scanner::JsonScanError>
);

#[cfg(target_arch = "x86_64")]
define_avx2_kernel!(
    scan_xml_simd_avx2_sink => crate::simdxml::kernels::scan_xml_simd_avx2_sink,
    [S: crate::SpanSink<crate::simdxml::XmlTokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::simdxml::XmlScanError>
);

#[cfg(target_arch = "x86_64")]
define_avx2_pclmul_kernel!(
    scan_xml_simd_avx2_pclmul_sink => crate::simdxml::kernels::scan_xml_simd_avx2_pclmul_sink,
    [S: crate::SpanSink<crate::simdxml::XmlTokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::simdxml::XmlScanError>
);

#[cfg(target_arch = "aarch64")]
define_neon_kernel!(
    scan_xml_simd_neon_sink => crate::simdxml::kernels::scan_xml_simd_neon_sink,
    [S: crate::SpanSink<crate::simdxml::XmlTokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::simdxml::XmlScanError>
);

#[cfg(target_arch = "aarch64")]
define_neon_pmull_kernel!(
    scan_xml_simd_neon_pmull_sink => crate::simdxml::kernels::scan_xml_simd_neon_pmull_sink,
    [S: crate::SpanSink<crate::simdxml::XmlTokenKind>],
    (input: &[u8], out: &mut S) -> Result<(), crate::simdxml::XmlScanError>
);

#[cfg(all(test, target_arch = "x86_64"))]
define_avx2_kernel!(
    scan_xml_simd_avx2 => crate::simdxml::kernels::scan_xml_simd_avx2,
    ['a],
    (input: &'a [u8]) -> Result<crate::simdxml::XmlTape<'a>, crate::simdxml::XmlScanError>
);

#[cfg(all(test, target_arch = "x86_64"))]
define_avx2_pclmul_kernel!(
    scan_xml_simd_avx2_pclmul => crate::simdxml::kernels::scan_xml_simd_avx2_pclmul,
    ['a],
    (input: &'a [u8]) -> Result<crate::simdxml::XmlTape<'a>, crate::simdxml::XmlScanError>
);

#[cfg(all(test, target_arch = "aarch64"))]
define_neon_kernel!(
    scan_xml_simd_neon => crate::simdxml::kernels::scan_xml_simd_neon,
    ['a],
    (input: &'a [u8]) -> Result<crate::simdxml::XmlTape<'a>, crate::simdxml::XmlScanError>
);

#[cfg(all(test, target_arch = "aarch64"))]
define_neon_pmull_kernel!(
    scan_xml_simd_neon_pmull => crate::simdxml::kernels::scan_xml_simd_neon_pmull,
    ['a],
    (input: &'a [u8]) -> Result<crate::simdxml::XmlTape<'a>, crate::simdxml::XmlScanError>
);
