//! بدائيات تحميل وتخزين متجهية آمنة بمراجع مصفوفات ثابتة الطول (`&[u8; 32]`، `&[u8; 16]`، `&[i32; 8]`، `&mut [i32; 8]`)،
//! وبدائيات استخراج الأقنعة البتّية بكتل 64 بايت (`eq_mask_64`، `lt_i8_mask_64`، `nibble_lut_mask_64`، `plane_mask_64`، `neon_movemask_64`)،
//! ومحرك كتل 64 بايت مشترك ([`for_each_block_64!`])، وحساب قناع التهريب الموحّد ([`compute_escaped_mask`])،
//! وموجّهات وقت التشغيل المقيّدة برموز القدرات (`Zero-Sized CPU Capability Tokens`: [`Avx2Token`]، [`PclmulToken`]، [`Avx2PclmulToken`]، [`NeonToken`]، [`NeonPmullToken`]).
//!
//! يعزل هذا الملف جميع كتل `unsafe` الخاصة بتعليمات الذاكرة غير المحاذية (`loadu`/`storeu` و `vld1q`/`vst1q`)
//! وتعليمات الضرب بلا حمل (`PCLMULQDQ` / `PMULL`) والتوجيه وقت التشغيل نحو نوى `#[target_feature]`
//! في موضع واحد مُدقَّق، بحيث تبقى بقية وحدات الحزمة خاليةً تمامًا من `unsafe` تحت قواعد Rust 2024 (`target_feature_11`).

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

/// سمة داخلية مختومة تربط رموز قدرات المعالج الصفرية الحجم (`ZST`) بجسر الاستدعاء الآمن [`call_with_token!`].
pub(crate) trait SimdToken: Copy {}

/// تحقق نوعي صفري الكلفة يضمن أن الوسيط الأول الممرَّر إلى [`call_with_token!`] هو رمز قدرة معالج معتمد.
#[inline(always)]
pub(crate) const fn assert_simd_token<T: SimdToken>(token: T) -> T {
    token
}

/// استدعاء آمن لنواة `#[target_feature]` مقيّدة برمز قدرة معالج (`Avx2Token` / `Avx2PclmulToken` / `NeonToken` / `NeonPmullToken`).
macro_rules! call_with_token {
    ($token:expr, $func:path, ($($arg:expr),* $(,)?)) => {{
        let token = $crate::simd_ops::assert_simd_token($token);
        // SAFETY: `token` رمز قدرة معالج صفري الحجم (`SimdToken`) يثبت التحقق وقت التشغيل من الميزة المطلوبة لنواة `$func`.
        unsafe { $func(token, $($arg),*) }
    }};
}

pub(crate) use call_with_token;

/// توجيه آمن وقت التشغيل بين نواة `AVX2` (`x86_64`) ونواة `NEON` (`aarch64`) ومسار احتياطي محمول.
macro_rules! dispatch_simd {
    (
        avx2: $avx2:path,
        neon: $neon:path,
        fallback: $fallback:expr,
        args: ($($arg:expr),* $(,)?)
    ) => {{
        #[cfg(target_arch = "x86_64")]
        {
            if let Some(token) = $crate::simd_ops::Avx2Token::summon() {
                $crate::simd_ops::call_with_token!(token, $avx2, ($($arg),*))
            } else {
                $fallback
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(token) = $crate::simd_ops::NeonToken::summon() {
                $crate::simd_ops::call_with_token!(token, $neon, ($($arg),*))
            } else {
                $fallback
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            $fallback
        }
    }};
}

pub(crate) use dispatch_simd;

/// توجيه آمن وقت التشغيل للماسحات التي تستفيد من الضرب بلا حمل (`AVX2+PCLMULQDQ` ثم `AVX2` على `x86_64`،
/// أو `NEON+PMULL` ثم `NEON` على `aarch64`) مع مسار احتياطي محمول.
macro_rules! dispatch_simd_clmul {
    (
        avx2_pclmul: $avx2_pclmul:path,
        avx2: $avx2:path,
        neon_pmull: $neon_pmull:path,
        neon: $neon:path,
        fallback: $fallback:expr,
        args: ($($arg:expr),* $(,)?)
    ) => {{
        #[cfg(target_arch = "x86_64")]
        {
            if let Some(token) = $crate::simd_ops::Avx2PclmulToken::summon() {
                $crate::simd_ops::call_with_token!(token, $avx2_pclmul, ($($arg),*))
            } else if let Some(token) = $crate::simd_ops::Avx2Token::summon() {
                $crate::simd_ops::call_with_token!(token, $avx2, ($($arg),*))
            } else {
                $fallback
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(token) = $crate::simd_ops::NeonPmullToken::summon() {
                $crate::simd_ops::call_with_token!(token, $neon_pmull, ($($arg),*))
            } else if let Some(token) = $crate::simd_ops::NeonToken::summon() {
                $crate::simd_ops::call_with_token!(token, $neon, ($($arg),*))
            } else {
                $fallback
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            $fallback
        }
    }};
}

pub(crate) use dispatch_simd_clmul;

/// توجيه آمن وقت التشغيل لحساب `prefix_xor` لـ 64 بت عبر `PCLMULQDQ` (`x86_64`) أو `PMULL` (`aarch64`) أو المسار القياسي.
#[inline]
pub(crate) fn dispatch_prefix_xor_u64(mask: u64, fallback: fn(u64) -> u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if let Some(token) = PclmulToken::summon() {
        return token.prefix_xor_u64(mask);
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(token) = NeonPmullToken::summon() {
        return token.prefix_xor_u64(mask);
    }
    fallback(mask)
}

/// سمة داخلية موحِّدة لأقنعة التهريب (`u8` لكتل 8 بايت SWAR و `u64` لكتل 64 بايت SIMD)
/// لإزالة التكرار بين حساب قناع التهريب بعرض 8 بت و 64 بت مع تضمين أحادي صفري الكلفة.
pub(crate) trait EscapeMaskWord: Copy {
    const EVEN_BITS: Self;
    const ODD_BITS: Self;
    fn bit_not(self) -> Self;
    fn bit_and(self, rhs: Self) -> Self;
    fn bit_or(self, rhs: Self) -> Self;
    fn bit_xor(self, rhs: Self) -> Self;
    fn shl1(self) -> Self;
    fn wrapping_add(self, rhs: Self) -> Self;
    fn overflowing_add(self, rhs: Self) -> (Self, bool);
    fn from_bool(flag: bool) -> Self;
}

impl EscapeMaskWord for u8 {
    const EVEN_BITS: Self = 0x55;
    const ODD_BITS: Self = 0xAA;

    #[inline(always)]
    fn bit_not(self) -> Self {
        !self
    }
    #[inline(always)]
    fn bit_and(self, rhs: Self) -> Self {
        self & rhs
    }
    #[inline(always)]
    fn bit_or(self, rhs: Self) -> Self {
        self | rhs
    }
    #[inline(always)]
    fn bit_xor(self, rhs: Self) -> Self {
        self ^ rhs
    }
    #[inline(always)]
    fn shl1(self) -> Self {
        self << 1
    }
    #[inline(always)]
    fn wrapping_add(self, rhs: Self) -> Self {
        self.wrapping_add(rhs)
    }
    #[inline(always)]
    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        self.overflowing_add(rhs)
    }
    #[inline(always)]
    fn from_bool(flag: bool) -> Self {
        Self::from(flag)
    }
}

impl EscapeMaskWord for u64 {
    const EVEN_BITS: Self = 0x5555_5555_5555_5555;
    const ODD_BITS: Self = 0xAAAA_AAAA_AAAA_AAAA;

    #[inline(always)]
    fn bit_not(self) -> Self {
        !self
    }
    #[inline(always)]
    fn bit_and(self, rhs: Self) -> Self {
        self & rhs
    }
    #[inline(always)]
    fn bit_or(self, rhs: Self) -> Self {
        self | rhs
    }
    #[inline(always)]
    fn bit_xor(self, rhs: Self) -> Self {
        self ^ rhs
    }
    #[inline(always)]
    fn shl1(self) -> Self {
        self << 1
    }
    #[inline(always)]
    fn wrapping_add(self, rhs: Self) -> Self {
        self.wrapping_add(rhs)
    }
    #[inline(always)]
    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        self.overflowing_add(rhs)
    }
    #[inline(always)]
    fn from_bool(flag: bool) -> Self {
        Self::from(flag)
    }
}

/// حساب قناع البايتات المُهرَّبة بعد `\` بلا تفرّع (`simdjson` odd/even run algorithm)
/// بعرض موحّد (`u8` لكتل 8 بايت أو `u64` لكتل 64 بايت) مع ترحيل الحالة عبر الحدود.
#[inline(always)]
pub(crate) fn compute_escaped_mask<W: EscapeMaskWord>(bs_mask: W, prev_escaped: &mut W) -> W {
    let prev = *prev_escaped;
    let bs = bs_mask.bit_and(prev.bit_not());
    let starts = bs.bit_and(bs.shl1().bit_not());
    let even_starts = starts.bit_and(W::EVEN_BITS);
    let odd_starts = starts.bit_and(W::ODD_BITS);

    let even_carries = bs.wrapping_add(even_starts);
    let (odd_carries, odd_overflow) = bs.overflowing_add(odd_starts);
    *prev_escaped = W::from_bool(odd_overflow);

    let escaped = even_carries
        .bit_xor(bs)
        .bit_and(W::ODD_BITS)
        .bit_or(odd_carries.bit_xor(bs).bit_and(W::EVEN_BITS));
    escaped.bit_or(prev)
}

#[cfg(target_arch = "x86_64")]
mod arch_x86_64 {
    use std::arch::x86_64::{
        __m128i, __m256i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_loadu_si128, _mm_set_epi64x,
        _mm_set1_epi8, _mm256_and_si256, _mm256_broadcastsi128_si256, _mm256_cmpeq_epi8,
        _mm256_cmpgt_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_shuffle_epi8,
        _mm256_srli_epi16, _mm256_storeu_si256,
    };

    use super::SimdToken;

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

    impl SimdToken for Avx2Token {}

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

    impl SimdToken for PclmulToken {}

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

    impl SimdToken for Avx2PclmulToken {}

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
    fn load_u8x16(src: &[u8; 16]) -> __m128i {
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

    /// مقارنة 64 بايت (`v0`, `v1`) ببايت هدف مبثوث `target` وإرجاع قناع 64 بت.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn eq_mask_64(v0: __m256i, v1: __m256i, target: __m256i) -> u64 {
        let m0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, target)) as u32 as u64;
        let m1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, target)) as u32 as u64;
        m0 | (m1 << 32)
    }

    /// مقارنة 64 بايت موقّع (`i8 < threshold`) وإرجاع قناع 64 بت (مثل كشف بايتات استمرار UTF-8: `i8 < -64`).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn lt_i8_mask_64(v0: __m256i, v1: __m256i, threshold: __m256i) -> u64 {
        let m0 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(threshold, v0)) as u32 as u64;
        let m1 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(threshold, v1)) as u32 as u64;
        m0 | (m1 << 32)
    }

    /// تصنيف متجه 32 بايت عبر جدولَي Nibble (`lo_tbl` للنصف السفلي و `hi_tbl` للنصف العلوي).
    #[target_feature(enable = "avx2")]
    #[inline]
    fn nibble_classify_32(
        v: __m256i,
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
    ) -> __m256i {
        let lo = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v, mask_0f));
        let hi = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v, 4), mask_0f));
        _mm256_and_si256(lo, hi)
    }

    /// تصنيف 64 بايت (`v0`, `v1`) عبر جدولَي Nibble وإرجاع متجهَي الفئات البتّية لاستخراج عدة أقنعة.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn nibble_classify_64(
        v0: __m256i,
        v1: __m256i,
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
    ) -> (__m256i, __m256i) {
        (
            nibble_classify_32(v0, lo_tbl, hi_tbl, mask_0f),
            nibble_classify_32(v1, lo_tbl, hi_tbl, mask_0f),
        )
    }

    /// استخراج قناع 64 بت للبايتات التي تشترك مع `planes` في بت غير صفري واحد على الأقل.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn plane_mask_64(
        cls0: __m256i,
        cls1: __m256i,
        planes: __m256i,
        zero: __m256i,
    ) -> u64 {
        !eq_mask_64(
            _mm256_and_si256(cls0, planes),
            _mm256_and_si256(cls1, planes),
            zero,
        )
    }

    /// تصنيف 64 بايت عبر جدولَي Nibble وإرجاع قناع 64 بت للبايتات المطابقة (نتيجة غير صفرية).
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn nibble_lut_mask_64(
        v0: __m256i,
        v1: __m256i,
        lo_tbl: __m256i,
        hi_tbl: __m256i,
        mask_0f: __m256i,
        zero: __m256i,
    ) -> u64 {
        let (c0, c1) = nibble_classify_64(v0, v1, lo_tbl, hi_tbl, mask_0f);
        !eq_mask_64(c0, c1, zero)
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) use arch_x86_64::{
    Avx2PclmulToken, Avx2Token, PclmulToken, broadcast_lut_128, eq_mask_64, load_i32x8, load_u8x32,
    load_u8x64, lt_i8_mask_64, nibble_classify_64, nibble_lut_mask_64, plane_mask_64, store_i32x8,
};

#[cfg(target_arch = "aarch64")]
mod arch_aarch64 {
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
            0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
            0x40, 0x80,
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
}

#[cfg(target_arch = "aarch64")]
pub(crate) use arch_aarch64::{
    NeonPmullToken, NeonToken, eq_mask_64, load_i32x4, load_i32x8, load_u8x16, load_u8x64,
    lt_i8_mask_64, neon_movemask_64, nibble_classify_64, nibble_lut_mask_64, plane_mask_64,
    store_i32x4, store_i32x8,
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
