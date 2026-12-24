//! وحدة التأطير الصفري النسخ في المستوى 10: نواة تحليل وتوثيق إطارات أمان (`SecureFrame`) بنمط `Typestate` مختوم (`Sealed Trait`) و`PhantomData<fn() -> State>` صالحة لـ `#![no_std]` وبلا `unsafe`.
//!
//! يثبت اختبار `compile_fail` استحالة تزوير حالة موثّقة عبر حزمة خارجية:
//!
//! ```compile_fail,E0277
//! use level_10_nostd::{FrameState, SecureFrame};
//!
//! struct ForgedVerified;
//! // ❌ خطأ ترجمة E0277: `FrameState` مختومة عبر `mod sealed` الخاص ولا يمكن تنفيذها خارج الحزمة
//! impl FrameState for ForgedVerified {}
//! let _ = core::mem::size_of::<SecureFrame<'_, ForgedVerified>>();
//! ```
//!
//! كما يثبت استحالة استدعاء `payload()` على إطار غير موثّق:
//!
//! ```compile_fail,E0599
//! use level_10_nostd::SecureFrame;
//!
//! let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
//! let unverified = SecureFrame::parse(&wire).unwrap();
//! // ❌ خطأ ترجمة E0599: `payload()` غير متاحة إلا على `SecureFrame<'a, Verified>`
//! let _ = unverified.payload();
//! ```

use core::hint::black_box;
use core::marker::PhantomData;

/// معرّف حزمة التشفير الهجينة المعتمدة (`X25519 + ML-KEM-768`).
pub const HYBRID_PQC_SUITE_ID: u16 = 0x0101;

mod sealed {
    /// سمة داخلية خاصة تمنع أي حزمة خارجية من حقن حالة مصطنعة في `SecureFrame<State>`.
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر حالات `SecureFrame` في الحالتين الشرعيتين فقط.
pub trait FrameState: sealed::Sealed {}

/// حالة ابتدائية لإطار مُحلَّل لم يُوثَّق وسمه بعد (صفر بايت، غير قابلة للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use level_10_nostd::Unverified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Unverified(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unverified(());

/// حالة موثَّقة تسمح بالوصول إلى بيانات الإطار وحمولته (صفر بايت، غير قابلة للإنشاء خارج الحزمة).
///
/// ```compile_fail,E0423
/// use level_10_nostd::Verified;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن اصطناع حالة التوثيق من خارج الوحدة
/// let _forged = Verified(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified(());

impl sealed::Sealed for Unverified {}
impl sealed::Sealed for Verified {}

impl FrameState for Unverified {}
impl FrameState for Verified {}

/// أخطاء نواة التحليل والتوثيق دون أي `panic!` أو تخصيص Heap.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelErr {
    /// الإطار أقصر من الترويسة (6 بايت) أو يخلو من حمولة.
    Truncated,
    /// معرّف حزمة التشفير غير مدعوم.
    UnsupportedSuite,
    /// فشل التحقق من وسم المصادقة.
    BadTag,
}

/// إطار شبكة صفري النسخ محمي بنمط `Typestate` مختوم لمنع استخدام الحمولة قبل التوثيق.
///
/// استخدام `PhantomData<fn() -> State>` بدل `PhantomData<State>` يفصل علامة الحالة عن الملكية
/// فلا يسرّب سمات `!Send`/`!Sync` أو `Drop`، مع إبقاء الحجم الإضافي صفر بايت.
///
/// كما يمنع نظام الأنواع استدعاء [`SecureFrame::verify_tag`] مرتين بعد الانتقال إلى [`Verified`]:
///
/// ```compile_fail,E0599
/// use level_10_nostd::SecureFrame;
///
/// let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
/// let verified = SecureFrame::parse(&wire).unwrap().verify_tag(0x30).unwrap();
/// // ❌ خطأ ترجمة E0599: `verify_tag()` غير متاحة إلا على `SecureFrame<'a, Unverified>`
/// let _ = verified.verify_tag(0x30);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct SecureFrame<'a, State: FrameState> {
    suite_id: u16,
    seq: u32,
    payload: &'a [u8],
    _state: PhantomData<fn() -> State>,
}

/// يحسب وسم XOR التعليمي لحمولة معيّنة (في الإنتاج يُستبدل بـ AEAD/HMAC).
pub fn compute_xor_tag(payload: &[u8]) -> u8 {
    payload.iter().fold(0u8, |acc, &b| acc ^ b)
}

impl<'a> SecureFrame<'a, Unverified> {
    /// يحلّل إطارًا خامًا بصيغة `[suite: u16 BE][seq: u32 BE][payload: >=1B]` دون نسخ أو `panic!`.
    pub fn parse(raw: &'a [u8]) -> Result<Self, KernelErr> {
        let (hdr, rest) = raw.split_at_checked(6).ok_or(KernelErr::Truncated)?;
        let suite_id = u16::from_be_bytes([hdr[0], hdr[1]]);
        if suite_id != HYBRID_PQC_SUITE_ID {
            return Err(KernelErr::UnsupportedSuite);
        }
        let seq = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
        if rest.is_empty() {
            return Err(KernelErr::Truncated);
        }
        Ok(Self {
            suite_id,
            seq,
            payload: rest,
            _state: PhantomData,
        })
    }

    /// يرقّي الإطار إلى `Verified` ويستهلك `Unverified`.
    ///
    /// تنبيه: وسم XOR لبايت واحد مع `core::hint::black_box` بديل تعليمي يعتمد على `core` فقط،
    /// وليس MAC حقيقيًا ولا يضمن تنفيذًا ثابت الزمن؛ في الإنتاج استخدم AEAD أو HMAC
    /// مع `subtle::ConstantTimeEq`.
    pub fn verify_tag(self, expected_xor: u8) -> Result<SecureFrame<'a, Verified>, KernelErr> {
        let actual = compute_xor_tag(self.payload);
        if black_box(actual ^ expected_xor) == 0 {
            Ok(SecureFrame {
                suite_id: self.suite_id,
                seq: self.seq,
                payload: self.payload,
                _state: PhantomData,
            })
        } else {
            Err(KernelErr::BadTag)
        }
    }
}

impl<'a> SecureFrame<'a, Verified> {
    /// معرّف حزمة التشفير الموثّقة.
    pub const fn suite_id(&self) -> u16 {
        self.suite_id
    }

    /// رقم التسلسل (Sequence Number) للإطار الموثّق.
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// شريحة الحمولة الصفرية النسخ المستعارة مباشرة من الإطار الأصلي.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_verifies_zero_copy_frame() {
        let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
        let tag = compute_xor_tag(&wire[6..]);
        assert_eq!(tag, 0x30);

        let frame = SecureFrame::parse(&wire).unwrap().verify_tag(tag).unwrap();
        assert_eq!(frame.suite_id(), HYBRID_PQC_SUITE_ID);
        assert_eq!(frame.seq(), 7);
        assert_eq!(frame.payload(), &[0x10, 0x20]);
        // التحقق من أن الحمولة صفرية النسخ (تشير مباشرة إلى نفس عنوان الذاكرة)
        assert_eq!(frame.payload().as_ptr(), wire[6..].as_ptr());
    }

    #[test]
    fn rejects_truncated_header_and_empty_payload() {
        assert_eq!(SecureFrame::parse(&[]), Err(KernelErr::Truncated));
        assert_eq!(
            SecureFrame::parse(&[0x01, 0x01, 0x00]),
            Err(KernelErr::Truncated)
        );
        // ترويسة كاملة (6 بايت) لكن بلا حمولة
        assert_eq!(
            SecureFrame::parse(&[0x01, 0x01, 0x00, 0x00, 0x00, 0x01]),
            Err(KernelErr::Truncated)
        );
    }

    #[test]
    fn rejects_unsupported_suite() {
        let wire = [0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0xAA];
        assert_eq!(SecureFrame::parse(&wire), Err(KernelErr::UnsupportedSuite));
    }

    #[test]
    fn rejects_bad_authentication_tag() {
        let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x09, 0x10, 0x20];
        let unverified = SecureFrame::parse(&wire).unwrap();
        assert_eq!(unverified.verify_tag(0x31), Err(KernelErr::BadTag));
    }

    #[test]
    fn sealed_typestate_marker_is_zero_sized_and_preserves_send_sync() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<SecureFrame<'_, Unverified>>();
        assert_send_sync::<SecureFrame<'_, Verified>>();
        assert_eq!(core::mem::size_of::<PhantomData<fn() -> Verified>>(), 0);
        assert_eq!(core::mem::size_of::<Verified>(), 0);
    }
}
