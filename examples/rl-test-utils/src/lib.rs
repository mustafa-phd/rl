#![no_std]
#![forbid(unsafe_code)]

//! أدوات تحقق وقت الترجمة والاختبار الحتمي المشتركة عبر مساحة عمل الدورة.
//!
//! تعمل هذه الحزمة تحت `#![no_std]` و`#![forbid(unsafe_code)]` بصفر اعتماديات وقت تشغيل
//! إلزامية، لتوحيد تأكيدات السمات السكونية ومولّد [`SplitMix64`] الحتمي، مع بوابة ميزة اختيارية:
//! - `zeroize`: للتحقق من [`zeroize::ZeroizeOnDrop`] في الحزم التشفيرية فقط.

use core::error::Error;
use core::future::Future;

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Copy`.
pub const fn assert_copy<T: Copy>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send`.
pub const fn assert_send<T: Send>() {}

/// يتحقق وقت الترجمة من أن المستقبل `F` يطبّق `Future + Send` ويعيده كما هو.
pub fn assert_send_future<F: Future + Send>(future: F) -> F {
    future
}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send + Sync`.
pub const fn assert_send_sync<T: Send + Sync>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send + Sync + 'static`.
pub const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// يتحقق وقت الترجمة من أن نوع الخطأ `E` يطبّق `Copy + Send + Sync + core::error::Error + 'static`.
pub const fn assert_copy_error<E: Copy + Send + Sync + Error + 'static>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `zeroize::ZeroizeOnDrop`.
#[cfg(feature = "zeroize")]
pub const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// مولّد أرقام شبه عشوائية حتمي `SplitMix64`: نفس البذرة تُنتج السلسلة نفسها بتًّا لبت دائمًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
    const MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
    const MUL_2: u64 = 0x94D0_49BB_1331_11EB;

    /// يُنشئ مولّدًا حتميًا من بذرة `seed` مع تمليح أوّلي بـ `GAMMA`.
    pub const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ Self::GAMMA,
        }
    }

    /// يُنشئ مولّدًا حتميًا من الحالة الداخلية الخام `state` مباشرةً دون تمليح إضافي.
    pub const fn from_state(state: u64) -> Self {
        Self { state }
    }

    /// يُنتج القيمة التالية (`u64`) بخطوة خلط SplitMix64 القياسية.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(Self::GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(Self::MUL_1);
        z = (z ^ (z >> 27)).wrapping_mul(Self::MUL_2);
        z ^ (z >> 31)
    }

    /// يُنتج البايت الأقل أهمية من القيمة التالية (`u8`).
    pub const fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct DummyError;

    impl fmt::Display for DummyError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("dummy")
        }
    }

    impl Error for DummyError {}

    #[test]
    fn trait_assertions_and_splitmix64_work_deterministically() {
        assert_copy::<SplitMix64>();
        assert_send::<SplitMix64>();
        assert_send_sync::<SplitMix64>();
        assert_send_sync_static::<SplitMix64>();
        assert_copy_error::<DummyError>();
        let _fut = assert_send_future(core::future::ready(42u8));

        let mut a = SplitMix64::new(2026);
        let mut b = SplitMix64::new(2026);
        for _ in 0..16 {
            assert_eq!(a.next_u64(), b.next_u64());
        }

        let mut raw_a = SplitMix64::from_state(0xDEAD_BEEF);
        let mut raw_b = SplitMix64::from_state(0xDEAD_BEEF);
        assert_eq!(raw_a.next_u64(), raw_b.next_u64());
        assert_eq!(raw_a.next_byte(), raw_b.next_byte());
    }
}
