use std::arch::aarch64::{
    int8x16_t, int32x4_t, uint8x16_t, vandq_u8, vceqq_u8, vcltq_s8, vgetq_lane_u64, vld1q_s32,
    vld1q_u8, vmull_p64, vpaddq_u8, vqtbl1q_u8, vreinterpretq_s8_u8, vreinterpretq_u64_u8,
    vshrq_n_u8, vst1q_s32, vtstq_u8,
};

use super::SimdToken;

/// حساب `prefix_xor` لـ 64 بت بتعليمة العتاد `PMULL` (`vmull_p64`) على `aarch64`.
///
/// في حقل غالوا GF(2)، الضرب بلا حمل في `u64::MAX` (`0xFFFF_FFFF_FFFF_FFFF`) يكافئ
/// XOR التراكمي لجميع البتات في تعليمة واحدة.
#[target_feature(enable = "neon,aes")]
#[inline]
fn prefix_xor_u64_pmull(mask: u64) -> u64 {
    vmull_p64(mask, !0u64) as u64
}

/// رمز قدرة صفري الحجم (`ZST`) يثبت التحقق وقت التشغيل من دعم المعالج لتعليمات `NEON`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NeonToken {
    _private: (),
}

impl SimdToken for NeonToken {}

impl NeonToken {
    /// التحقق مرة واحدة وقت التشغيل عند الحد الآمن وإرجاع رمز القدرة عند توفر `NEON`.
    #[inline]
    pub(crate) fn summon() -> Option<Self> {
        if std::arch::is_aarch64_feature_detected!("neon") {
            Some(Self { _private: () })
        } else {
            None
        }
    }
}

/// رمز قدرة صفري الحجم (`ZST`) يثبت التحقق وقت التشغيل من دعم `NEON` و `AES` و `PMULL` معًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NeonPmullToken {
    _private: (),
}

impl SimdToken for NeonPmullToken {}

impl NeonPmullToken {
    /// التحقق مرة واحدة وقت التشغيل عند الحد الآمن وإرجاع رمز القدرة عند توفر `NEON` و `AES` و `PMULL`.
    #[inline]
    pub(crate) fn summon() -> Option<Self> {
        if std::arch::is_aarch64_feature_detected!("neon")
            && std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    /// اشتقاق رمز `NeonToken` من `NeonPmullToken` بلا أي كلفة تشغيلية.
    #[inline(always)]
    pub(crate) fn neon(self) -> NeonToken {
        NeonToken { _private: () }
    }

    /// حساب `prefix_xor` لـ 64 بت بتعليمة `PMULL` (`vmull_p64`) استنادًا إلى إثبات القدرة.
    #[inline(always)]
    pub(crate) fn prefix_xor_u64(self, mask: u64) -> u64 {
        // SAFETY: وجود `self: NeonPmullToken` يثبت التحقق وقت التشغيل من دعم `neon` و `aes` و `pmull`.
        unsafe { prefix_xor_u64_pmull(mask) }
    }
}

/// تحميل 16 بايت من مرجع مصفوفة ثابت الطول `&[u8; 16]` إلى `uint8x16_t`.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn load_u8x16(src: &[u8; 16]) -> uint8x16_t {
    // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بطول 16 بايت بالضبط، و `vld1q_u8` لا يشترط محاذاة 16B.
    unsafe { vld1q_u8(src.as_ptr()) }
}

/// تحميل كتلة 64 بايت من `&[u8; 64]` إلى 4 متجهات `uint8x16_t` دون أي `unsafe` إضافي.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn load_u8x64(src: &[u8; 64]) -> (uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t) {
    let (quarters, _) = src.as_chunks::<16>();
    (
        load_u8x16(&quarters[0]),
        load_u8x16(&quarters[1]),
        load_u8x16(&quarters[2]),
        load_u8x16(&quarters[3]),
    )
}

/// تحميل 4 عناصر `i32` (16 بايت) من `&[i32; 4]` إلى `int32x4_t`.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn load_i32x4(src: &[i32; 4]) -> int32x4_t {
    // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بطول `[i32; 4]` (16 بايت).
    unsafe { vld1q_s32(src.as_ptr()) }
}

/// تخزين `int32x4_t` في مرجع مصفوفة حصرية `&mut [i32; 4]` (16 بايت).
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn store_i32x4(dst: &mut [i32; 4], v: int32x4_t) {
    // SAFETY: `dst` مرجع حصري صالح للكتابة بطول `[i32; 4]` (16 بايت).
    unsafe { vst1q_s32(dst.as_mut_ptr(), v) };
}

/// تحميل 8 عناصر `i32` من `&[i32; 8]` إلى متجهَين `int32x4_t`.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn load_i32x8(src: &[i32; 8]) -> (int32x4_t, int32x4_t) {
    let (halves, _) = src.as_chunks::<4>();
    (load_i32x4(&halves[0]), load_i32x4(&halves[1]))
}

/// تخزين متجهَين `int32x4_t` في مرجع مصفوفة حصرية `&mut [i32; 8]`.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn store_i32x8(dst: &mut [i32; 8], v: (int32x4_t, int32x4_t)) {
    let (halves, _) = dst.as_chunks_mut::<4>();
    store_i32x4(&mut halves[0], v.0);
    store_i32x4(&mut halves[1], v.1);
}

/// اختزال 4 متجهات مقارنة NEON (كل منها 16 بايت `0xFF`/`0x00`) إلى قناع `u64` واحد (64 بت).
///
/// لأن ARM64 NEON لا يملك تعليمة `movemask` مباشرة مثل `x86_64` (`_mm256_movemask_epi8`)،
/// نضرب كل مسار بوزنه البتّي `[1, 2, 4, 8, 16, 32, 64, 128]` عبر `vandq_u8` ثم نجمع الأزواج
/// ثلاث مرات بـ `vpaddq_u8` لتجميع الـ 64 بتًا داخل أدنى كلمة `u64`.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn neon_movemask_64(
    p0: uint8x16_t,
    p1: uint8x16_t,
    p2: uint8x16_t,
    p3: uint8x16_t,
) -> u64 {
    const BIT_WEIGHTS: [u8; 16] = [
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
        0x80,
    ];
    let bit_mask = load_u8x16(&BIT_WEIGHTS);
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

/// مقارنة 64 بايت (`v0..v3`) ببايت هدف مبثوث `target` وإرجاع قناع 64 بت.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn eq_mask_64(
    v0: uint8x16_t,
    v1: uint8x16_t,
    v2: uint8x16_t,
    v3: uint8x16_t,
    target: uint8x16_t,
) -> u64 {
    neon_movemask_64(
        vceqq_u8(v0, target),
        vceqq_u8(v1, target),
        vceqq_u8(v2, target),
        vceqq_u8(v3, target),
    )
}

/// مقارنة 64 بايت موقّع (`i8 < threshold`) وإرجاع قناع 64 بت (مثل كشف بايتات استمرار UTF-8: `i8 < -64`).
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn lt_i8_mask_64(
    v0: uint8x16_t,
    v1: uint8x16_t,
    v2: uint8x16_t,
    v3: uint8x16_t,
    threshold: int8x16_t,
) -> u64 {
    neon_movemask_64(
        vcltq_s8(vreinterpretq_s8_u8(v0), threshold),
        vcltq_s8(vreinterpretq_s8_u8(v1), threshold),
        vcltq_s8(vreinterpretq_s8_u8(v2), threshold),
        vcltq_s8(vreinterpretq_s8_u8(v3), threshold),
    )
}

/// تصنيف متجه 16 بايت عبر جدولَي Nibble (`lo_tbl` للنصف السفلي و `hi_tbl` للنصف العلوي).
#[target_feature(enable = "neon")]
#[inline]
fn nibble_classify_16(
    v: uint8x16_t,
    lo_tbl: uint8x16_t,
    hi_tbl: uint8x16_t,
    mask_0f: uint8x16_t,
) -> uint8x16_t {
    vandq_u8(
        vqtbl1q_u8(lo_tbl, vandq_u8(v, mask_0f)),
        vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v)),
    )
}

/// تصنيف 64 بايت (`v0..v3`) عبر جدولَي Nibble وإرجاع 4 متجهات فئات بتّية لاستخراج عدة أقنعة.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn nibble_classify_64(
    v0: uint8x16_t,
    v1: uint8x16_t,
    v2: uint8x16_t,
    v3: uint8x16_t,
    lo_tbl: uint8x16_t,
    hi_tbl: uint8x16_t,
    mask_0f: uint8x16_t,
) -> (uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t) {
    (
        nibble_classify_16(v0, lo_tbl, hi_tbl, mask_0f),
        nibble_classify_16(v1, lo_tbl, hi_tbl, mask_0f),
        nibble_classify_16(v2, lo_tbl, hi_tbl, mask_0f),
        nibble_classify_16(v3, lo_tbl, hi_tbl, mask_0f),
    )
}

/// استخراج قناع 64 بت للبايتات التي تشترك مع `planes` في بت غير صفري واحد على الأقل.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn plane_mask_64(
    c0: uint8x16_t,
    c1: uint8x16_t,
    c2: uint8x16_t,
    c3: uint8x16_t,
    planes: uint8x16_t,
) -> u64 {
    neon_movemask_64(
        vtstq_u8(c0, planes),
        vtstq_u8(c1, planes),
        vtstq_u8(c2, planes),
        vtstq_u8(c3, planes),
    )
}

/// تصنيف 64 بايت عبر جدولَي Nibble باستخدام `vtstq_u8` مباشرة وإرجاع قناع 64 بت.
#[target_feature(enable = "neon")]
#[inline]
pub(crate) fn nibble_lut_mask_64(
    v0: uint8x16_t,
    v1: uint8x16_t,
    v2: uint8x16_t,
    v3: uint8x16_t,
    lo_tbl: uint8x16_t,
    hi_tbl: uint8x16_t,
    mask_0f: uint8x16_t,
) -> u64 {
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
    neon_movemask_64(s0, s1, s2, s3)
}
