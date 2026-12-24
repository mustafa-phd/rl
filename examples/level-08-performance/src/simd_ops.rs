//! بدائيات تحميل وتخزين متجهية آمنة بمراجع مصفوفات ثابتة الطول (`&[u8; 32]`، `&[u8; 16]`، `&[i32; 8]`، `&mut [i32; 8]`)،
//! ومحرك كتل 64 بايت مشترك ([`for_each_block_64!`])،
//! ورموز قدرات معالج صفرية الحجم (`Zero-Sized CPU Capability Tokens`: [`Avx2Token`]، [`PclmulToken`]، [`Avx2PclmulToken`]، [`NeonToken`]، [`NeonPmullToken`]).
//!
//! يعزل هذا الملف كتل `unsafe` الخاصة بتعليمات الذاكرة غير المحاذية (`loadu`/`storeu` و `vld1q`/`vst1q`)
//! وتعليمات الضرب بلا حمل (`PCLMULQDQ` / `PMULL`) في موضع واحد مُدقَّق، بحيث تبقى أجسام النوى المتجهية
//! ودوال `classify_64` خاليةً تمامًا من `unsafe` تحت قواعد Rust 2024 (`target_feature_11`).

/// محرك كتل 64 بايت مشترك يكرّر على جميع الكتل الكاملة (`as_chunks::<64>`) ثم الذيل غير المحاذي
/// (`< 64` بايت) عبر مخزن مكدس `[0u8; 64]` وقناع `valid_mask` دون قراءة خارج الحدود.
///
/// يوسَّع الماكرو مباشرةً داخل الدالة المستدعية ليحافظ على سياق `#[target_feature]` والتضمين الكامل
/// دون أي حاجز إغلاق (`FnMut`) ودون تكرار حلقة الكتل والذيل عبر الماسحات الثلاثة.
macro_rules! for_each_block_64 {
    ($input:expr, |$block:ident, $valid_mask:ident, $base:ident| $body:block) => {{
        let (chunks, remainder) = ($input).as_chunks::<64>();
        for (idx, $block) in chunks.iter().enumerate() {
            let $valid_mask = u64::MAX;
            let $base = idx * 64;
            $body
        }
        if !remainder.is_empty() {
            let mut tail = [0u8; 64];
            tail[..remainder.len()].copy_from_slice(remainder);
            let $block = &tail;
            let $valid_mask = (1u64 << remainder.len()) - 1;
            let $base = chunks.len() * 64;
            $body
        }
    }};
}

pub(crate) use for_each_block_64;

#[cfg(target_arch = "x86_64")]
mod arch_x86_64 {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_loadu_si128, _mm_set_epi64x,
        _mm_set1_epi8, _mm256_broadcastsi128_si256, _mm256_loadu_si256, _mm256_storeu_si256,
    };

    /// حساب `prefix_xor` لـ 64 بت بتعليمة العتاد `PCLMULQDQ` (`_mm_clmulepi64_si128`) على `x86_64`.
    #[target_feature(enable = "pclmulqdq")]
    #[inline]
    fn prefix_xor_u64_pclmul(mask: u64) -> u64 {
        let v = _mm_set_epi64x(0, mask as i64);
        let all_ones = _mm_set1_epi8(-1);
        let res = _mm_clmulepi64_si128(v, all_ones, 0x00);
        _mm_cvtsi128_si64(res) as u64
    }

    /// رمز قدرة صفري الحجم (`ZST`) يثبت التحقق وقت التشغيل من دعم المعالج لتعليمات `AVX2`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Avx2Token {
        _private: (),
    }

    impl Avx2Token {
        /// التحقق مرة واحدة وقت التشغيل عند الحد الآمن وإرجاع رمز القدرة عند توفر `AVX2`.
        #[inline]
        pub(crate) fn summon() -> Option<Self> {
            if std::arch::is_x86_feature_detected!("avx2") {
                Some(Self { _private: () })
            } else {
                None
            }
        }
    }

    /// رمز قدرة صفري الحجم (`ZST`) يثبت التحقق وقت التشغيل من دعم المعالج لتعليمة `PCLMULQDQ`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct PclmulToken {
        _private: (),
    }

    impl PclmulToken {
        /// التحقق مرة واحدة وقت التشغيل عند الحد الآمن وإرجاع رمز القدرة عند توفر `PCLMULQDQ`.
        #[inline]
        pub(crate) fn summon() -> Option<Self> {
            if std::arch::is_x86_feature_detected!("pclmulqdq") {
                Some(Self { _private: () })
            } else {
                None
            }
        }

        /// حساب `prefix_xor` لـ 64 بت بتعليمة `PCLMULQDQ` استنادًا إلى إثبات القدرة.
        #[inline(always)]
        pub(crate) fn prefix_xor_u64(self, mask: u64) -> u64 {
            // SAFETY: وجود `self: PclmulToken` يثبت التحقق وقت التشغيل من دعم `pclmulqdq`.
            unsafe { prefix_xor_u64_pclmul(mask) }
        }
    }

    /// رمز قدرة صفري الحجم (`ZST`) يثبت التحقق وقت التشغيل من دعم `AVX2` و `PCLMULQDQ` معًا.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Avx2PclmulToken {
        _private: (),
    }

    impl Avx2PclmulToken {
        /// التحقق مرة واحدة وقت التشغيل عند الحد الآمن وإرجاع رمز القدرة عند توفر `AVX2` و `PCLMULQDQ`.
        #[inline]
        pub(crate) fn summon() -> Option<Self> {
            if std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("pclmulqdq")
            {
                Some(Self { _private: () })
            } else {
                None
            }
        }

        /// اشتقاق رمز `Avx2Token` من `Avx2PclmulToken` بلا أي كلفة تشغيلية.
        #[inline(always)]
        pub(crate) fn avx2(self) -> Avx2Token {
            Avx2Token { _private: () }
        }

        /// اشتقاق رمز `PclmulToken` من `Avx2PclmulToken` بلا أي كلفة تشغيلية.
        #[inline(always)]
        pub(crate) fn pclmul(self) -> PclmulToken {
            PclmulToken { _private: () }
        }

        /// حساب `prefix_xor` لـ 64 بت بتعليمة `PCLMULQDQ` استنادًا إلى إثبات القدرة.
        #[inline(always)]
        pub(crate) fn prefix_xor_u64(self, mask: u64) -> u64 {
            self.pclmul().prefix_xor_u64(mask)
        }
    }

    /// تحميل 16 بايت من مرجع مصفوفة ثابت الطول `&[u8; 16]` إلى `__m128i` دون اشتراط محاذاة 16B.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load_u8x16(src: &[u8; 16]) -> __m128i {
        // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بطول 16 بايت بالضبط، و `_mm_loadu_si128` لا يشترط محاذاة 16B.
        unsafe { _mm_loadu_si128(src.as_ptr().cast()) }
    }

    /// تحميل جدول Nibble من 16 بايت (`&[u8; 16]`) وبثّه إلى كلا مسارَي الـ 128-بت في `__m256i`
    /// عبر `_mm256_broadcastsi128_si256` بدل تكرار 32 معاملًا يدويًا في `_mm256_setr_epi8`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn broadcast_lut_128(lane: &[u8; 16]) -> __m256i {
        _mm256_broadcastsi128_si256(load_u8x16(lane))
    }

    /// تحميل 32 بايت من مرجع مصفوفة ثابت الطول `&[u8; 32]` إلى `__m256i` دون اشتراط محاذاة 32B.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load_u8x32(src: &[u8; 32]) -> __m256i {
        // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بطول 32 بايت بالضبط، و `_mm256_loadu_si256` لا يشترط محاذاة 32B.
        unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }
    }

    /// تحميل كتلة 64 بايت من `&[u8; 64]` إلى متجهَين `__m256i` دون أي `unsafe` إضافي.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load_u8x64(src: &[u8; 64]) -> (__m256i, __m256i) {
        let (halves, _) = src.as_chunks::<32>();
        (load_u8x32(&halves[0]), load_u8x32(&halves[1]))
    }

    /// تحميل 8 عناصر `i32` (32 بايت) من `&[i32; 8]` إلى `__m256i` دون اشتراط محاذاة 32B.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load_i32x8(src: &[i32; 8]) -> __m256i {
        // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بحجم 32 بايت بالضبط، و `_mm256_loadu_si256` لا يشترط محاذاة 32B.
        unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }
    }

    /// تخزين `__m256i` في مرجع مصفوفة حصرية `&mut [i32; 8]` (32 بايت) دون اشتراط محاذاة 32B.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn store_i32x8(dst: &mut [i32; 8], v: __m256i) {
        // SAFETY: `dst` مرجع حصري صالح للكتابة بحجم 32 بايت بالضبط، و `_mm256_storeu_si256` لا يشترط محاذاة 32B.
        unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), v) };
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) use arch_x86_64::{
    Avx2PclmulToken, Avx2Token, PclmulToken, broadcast_lut_128, load_i32x8, load_u8x16, load_u8x32,
    load_u8x64, store_i32x8,
};

#[cfg(target_arch = "aarch64")]
mod arch_aarch64 {
    use std::arch::aarch64::{int32x4_t, uint8x16_t, vld1q_s32, vld1q_u8, vmull_p64, vst1q_s32};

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
}

#[cfg(target_arch = "aarch64")]
pub(crate) use arch_aarch64::{
    NeonPmullToken, NeonToken, load_i32x4, load_i32x8, load_u8x16, load_u8x64, store_i32x4,
    store_i32x8,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_capability_tokens_are_zero_sized_and_roundtrip_i32x8() {
        assert_eq!(std::mem::size_of::<Avx2Token>(), 0);
        assert_eq!(std::mem::size_of::<PclmulToken>(), 0);
        assert_eq!(std::mem::size_of::<Avx2PclmulToken>(), 0);

        if let Some(_token) = Avx2Token::summon() {
            #[target_feature(enable = "avx2")]
            fn roundtrip(src: &[i32; 8]) -> [i32; 8] {
                let v = load_i32x8(src);
                let mut out = [0i32; 8];
                store_i32x8(&mut out, v);
                out
            }

            let input = [1, -2, 3, -4, i32::MAX, i32::MIN, 0, 42];
            // SAFETY: `_token: Avx2Token` يثبت توفر `avx2` وقت التشغيل.
            let got = unsafe { roundtrip(&input) };
            assert_eq!(got, input);

            #[target_feature(enable = "avx2")]
            fn broadcast_bytes(lane: &[u8; 16]) -> [u8; 32] {
                let v = broadcast_lut_128(lane);
                let mut out = [0i32; 8];
                store_i32x8(&mut out, v);
                let mut bytes = [0u8; 32];
                for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(out) {
                    *dst = word.to_le_bytes();
                }
                bytes
            }

            let lane: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(11) ^ 0x5A);
            // SAFETY: `_token: Avx2Token` يثبت توفر `avx2` وقت التشغيل.
            let broadcast = unsafe { broadcast_bytes(&lane) };
            assert_eq!(&broadcast[..16], &lane);
            assert_eq!(&broadcast[16..], &lane);
        }

        if let Some(pclmul) = PclmulToken::summon() {
            for mask in [0u64, 1, u64::MAX, 0x0123_4567_89AB_CDEF, 1u64 << 63] {
                assert_eq!(
                    pclmul.prefix_xor_u64(mask),
                    crate::scanner::prefix_xor_u64(mask)
                );
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn aarch64_capability_tokens_are_zero_sized_and_roundtrip_i32x8() {
        assert_eq!(std::mem::size_of::<NeonToken>(), 0);
        assert_eq!(std::mem::size_of::<NeonPmullToken>(), 0);

        if let Some(_token) = NeonToken::summon() {
            #[target_feature(enable = "neon")]
            fn roundtrip(src: &[i32; 8]) -> [i32; 8] {
                let v = load_i32x8(src);
                let mut out = [0i32; 8];
                store_i32x8(&mut out, v);
                out
            }

            let input = [1, -2, 3, -4, i32::MAX, i32::MIN, 0, 42];
            // SAFETY: `_token: NeonToken` يثبت توفر `neon` وقت التشغيل.
            let got = unsafe { roundtrip(&input) };
            assert_eq!(got, input);
        }
    }
}
