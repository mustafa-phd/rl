//! بدائيات تحميل وتخزين متجهية آمنة بمراجع مصفوفات ثابتة الطول (`&[u8; 32]`، `&[u8; 16]`، `&[i32; 8]`، `&mut [i32; 8]`)،
//! وبدائيات استخراج الأقنعة البتّية بكتل 64 بايت (`eq_mask_64`، `lt_i8_mask_64`، `nibble_lut_mask_64`، `plane_mask_64`، `neon_movemask_64`)،
//! ومحرك كتل 64 بايت مشترك ([`for_each_block_64!`])، وحساب قناع التهريب الموحّد ([`compute_escaped_mask`])،
//! وموجّهات وقت التشغيل المقيّدة برموز القدرات (`Zero-Sized CPU Capability Tokens`: [`Avx2Token`]، [`PclmulToken`]، [`Avx2PclmulToken`]، [`NeonToken`]، [`NeonPmullToken`]) ومغلّفات النوى المرتبطة بالرموز ([`kernels`]).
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
            if let Some(dst) = tail.get_mut(..remainder.len()) {
                dst.copy_from_slice(remainder);
            }
            let $block = &tail;
            let $valid_mask = (1u64 << remainder.len()) - 1;
            let $base = chunks.len() * 64;
            $body
        }
    }};
}

pub(crate) use for_each_block_64;

/// توليد مغلّف استدعاء آمن مرتبط حصرًا برمز قدرة ملموس ونواة `#[target_feature]` محددة بالاسم،
/// دون قبول أي مؤشر `unsafe fn` اعتباطي من الوحدات المحمية بـ `#[forbid(unsafe_code)]`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
macro_rules! define_token_kernel_wrapper {
    (
        $(#[$meta:meta])*
        $wrapper:ident,
        token: $token_ty:ty,
        target: $target:path,
        generics: [$($gen:tt)*],
        args: ($($arg_name:ident : $arg_ty:ty),* $(,)?) $(-> $ret:ty)?
    ) => {
        $(#[$meta])*
        #[inline(always)]
        pub(crate) fn $wrapper<$($gen)*>(token: $token_ty, $($arg_name: $arg_ty),*) $(-> $ret)? {
            // SAFETY: وجود `token` من النوع الملموس يثبت التحقق وقت التشغيل من ميزة العتاد المطلوبة،
            // والمغلّف مربوط حصريًا بهذه النواة المسمّاة ولا يقبل أي مؤشر `unsafe fn` اعتباطي.
            unsafe { $target(token, $($arg_name),*) }
        }
    };
}

/// ربط نواة `#[target_feature(enable = "avx2")]` بمغلّف آمن يقبل [`Avx2Token`] فقط.
#[cfg(target_arch = "x86_64")]
macro_rules! define_avx2_kernel {
    ($(#[$meta:meta])* $wrapper:ident => $target:path, [$($gen:tt)*], ($($arg_name:ident : $arg_ty:ty),* $(,)?) $(-> $ret:ty)?) => {
        define_token_kernel_wrapper! {
            $(#[$meta])*
            $wrapper,
            token: $crate::simd_ops::Avx2Token,
            target: $target,
            generics: [$($gen)*],
            args: ($($arg_name : $arg_ty),*) $(-> $ret)?
        }
    };
}

/// ربط نواة `#[target_feature(enable = "avx2,pclmulqdq")]` بمغلّف آمن يقبل [`Avx2PclmulToken`] فقط.
#[cfg(target_arch = "x86_64")]
macro_rules! define_avx2_pclmul_kernel {
    ($(#[$meta:meta])* $wrapper:ident => $target:path, [$($gen:tt)*], ($($arg_name:ident : $arg_ty:ty),* $(,)?) $(-> $ret:ty)?) => {
        define_token_kernel_wrapper! {
            $(#[$meta])*
            $wrapper,
            token: $crate::simd_ops::Avx2PclmulToken,
            target: $target,
            generics: [$($gen)*],
            args: ($($arg_name : $arg_ty),*) $(-> $ret)?
        }
    };
}

/// ربط نواة `#[target_feature(enable = "neon")]` بمغلّف آمن يقبل [`NeonToken`] فقط.
#[cfg(target_arch = "aarch64")]
macro_rules! define_neon_kernel {
    ($(#[$meta:meta])* $wrapper:ident => $target:path, [$($gen:tt)*], ($($arg_name:ident : $arg_ty:ty),* $(,)?) $(-> $ret:ty)?) => {
        define_token_kernel_wrapper! {
            $(#[$meta])*
            $wrapper,
            token: $crate::simd_ops::NeonToken,
            target: $target,
            generics: [$($gen)*],
            args: ($($arg_name : $arg_ty),*) $(-> $ret)?
        }
    };
}

/// ربط نواة `#[target_feature(enable = "neon,aes")]` بمغلّف آمن يقبل [`NeonPmullToken`] فقط.
#[cfg(target_arch = "aarch64")]
macro_rules! define_neon_pmull_kernel {
    ($(#[$meta:meta])* $wrapper:ident => $target:path, [$($gen:tt)*], ($($arg_name:ident : $arg_ty:ty),* $(,)?) $(-> $ret:ty)?) => {
        define_token_kernel_wrapper! {
            $(#[$meta])*
            $wrapper,
            token: $crate::simd_ops::NeonPmullToken,
            target: $target,
            generics: [$($gen)*],
            args: ($($arg_name : $arg_ty),*) $(-> $ret)?
        }
    };
}

/// التحقق المتجهي من صلاحية `UTF-8` وتحويل الشريحة إلى `&str` في موضع مُدقَّق واحد داخل `simd_ops`
/// حتى تبقى وحدة `utf8` محميةً بالكامل بـ `#[forbid(unsafe_code)]`.
#[inline]
pub(crate) fn validate_utf8_to_str(input: &[u8]) -> Option<&str> {
    if crate::utf8::validate_utf8_simd(input) {
        // SAFETY: نجح `crate::utf8::validate_utf8_simd(input)` (خوارزمية Keiser-Lemire 3-LUT
        // المطابقة لـ `std::str::from_utf8`)، لذا فإن `input` شريحة UTF-8 صالحة تمامًا.
        Some(unsafe { std::str::from_utf8_unchecked(input) })
    } else {
        None
    }
}

/// توجيه آمن وقت التشغيل بين مغلّف `AVX2` (`x86_64`) ومغلّف `NEON` (`aarch64`) ومسار احتياطي محمول.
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
                $avx2(token, $($arg),*)
            } else {
                $fallback
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(token) = $crate::simd_ops::NeonToken::summon() {
                $neon(token, $($arg),*)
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
                $avx2_pclmul(token, $($arg),*)
            } else if let Some(token) = $crate::simd_ops::Avx2Token::summon() {
                $avx2(token, $($arg),*)
            } else {
                $fallback
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Some(token) = $crate::simd_ops::NeonPmullToken::summon() {
                $neon_pmull(token, $($arg),*)
            } else if let Some(token) = $crate::simd_ops::NeonToken::summon() {
                $neon(token, $($arg),*)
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

    /// حساب `prefix_xor` لـ 64 بت بتعليمة العتاد `PCLMULQDQ` (`_mm_clmulepi64_si128`) على `x86_64`.
    #[target_feature(enable = "pclmulqdq")]
    #[inline]
    fn prefix_xor_u64_pclmul(mask: u64) -> u64 {
        let vec = _mm_set_epi64x(0, mask as i64);
        let all_ones = _mm_set1_epi8(-1);
        let res = _mm_clmulepi64_si128(vec, all_ones, 0x00);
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
    fn load_u8x16(src: &[u8; 16]) -> __m128i {
        // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بطول 16 بايت بالضبط، و `_mm_loadu_si128` لا يشترط محاذاة 16B.
        unsafe { _mm_loadu_si128(src.as_ptr().cast()) }
    }

    /// تحميل جدول Nibble من 16 بايت (`&[u8; 16]`) وبثّه إلى كلا مسارَي `128-بت` في `__m256i`
    /// عبر `_mm256_broadcastsi128_si256` بدل تكرار 32 معاملًا يدويًا في `_mm256_setr_epi8`.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn broadcast_lut_128(lane: &[u8; 16]) -> __m256i {
        _mm256_broadcastsi128_si256(load_u8x16(lane))
    }

    /// تحميل 32 بايت من مرجع مصفوفة ثابت الطول `&[u8; 32]` إلى `__m256i` دون اشتراط محاذاة 32B.
    #[target_feature(enable = "avx2")]
    #[inline]
    fn load_u8x32(src: &[u8; 32]) -> __m256i {
        // SAFETY: `src` مرجع مصفوفة صالحة ومُهيّأة بطول 32 بايت بالضبط، و `_mm256_loadu_si256` لا يشترط محاذاة 32B.
        unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }
    }

    /// تحميل كتلة 64 بايت من `&[u8; 64]` إلى متجهَين `__m256i` دون أي `unsafe` إضافي.
    #[target_feature(enable = "avx2")]
    #[inline]
    pub(crate) fn load_u8x64(src: &[u8; 64]) -> (__m256i, __m256i) {
        let (halves, _) = src.as_chunks::<32>();
        #[expect(
            clippy::indexing_slicing,
            reason = "src is &[u8; 64], so as_chunks::<32>() always yields exactly 2 chunks"
        )]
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
    pub(crate) fn store_i32x8(dst: &mut [i32; 8], vec: __m256i) {
        // SAFETY: `dst` مرجع حصري صالح للكتابة بحجم 32 بايت بالضبط، و `_mm256_storeu_si256` لا يشترط محاذاة 32B.
        unsafe { _mm256_storeu_si256(dst.as_mut_ptr().cast(), vec) };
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
    Avx2PclmulToken, Avx2Token, PclmulToken, broadcast_lut_128, eq_mask_64, load_i32x8, load_u8x64,
    lt_i8_mask_64, nibble_classify_64, nibble_lut_mask_64, plane_mask_64, store_i32x8,
};

#[cfg(target_arch = "aarch64")]
#[path = "simd_ops_aarch64.rs"]
mod arch_aarch64;

#[cfg(target_arch = "aarch64")]
pub(crate) use arch_aarch64::{
    NeonPmullToken, NeonToken, eq_mask_64, load_i32x4, load_i32x8, load_u8x16, load_u8x64,
    lt_i8_mask_64, neon_movemask_64, nibble_classify_64, nibble_lut_mask_64, plane_mask_64,
    store_i32x4, store_i32x8,
};

#[path = "simd_ops_kernels.rs"]
pub(crate) mod kernels;

#[cfg(test)]
#[path = "simd_ops_tests.rs"]
mod tests;
