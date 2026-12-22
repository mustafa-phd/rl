//! # درس 9.1: البروتوكولات الثنائية والتأطير المحدود الصفري النسخ (`Bounded Zero-Copy Framing`)
//!
//! الهدف: بناء محلّل إطارات ثنائية صفري النسخ (`Zero-Copy`) يعمل مباشرةً على شريحة
//! الاستقبال `&'a [u8]` دون تخصيص `Vec` ودون أي `panic!` على المدخلات المقطوعة أو الخبيثة.
//!
//! ## شرح سريع لبنية Rust في هذا التمرين
//! - **`'a` (مدة الصلاحية — Lifetime):** تربط عمر الحقل `payload: &'a [u8]` وعمر الشريحة
//!   المتبقية بعمر المدخل `input: &'a [u8]`؛ فيضمن المترجم وقت الترجمة عدم نسخ البايتات
//!   وعدم تحرير المخزن الأصلي قبل انتهاء استخدام الإطار.
//! - **`Result<(BoundedFrame<'a>, &'a [u8]), FrameError>`:** يعيد إما نجاحًا يحمل الإطار
//!   المُحلَّل مع البايتات المتبقية (`remaining`) لإطارات تالية، أو خطأً مهيكلاً بلا `panic!`.
//! - **`split_at_checked(n)` و `u16::from_be_bytes`:** تفصل الشريحة بأمان وتفكّ طول الشبكة
//!   بترتيب `Big-Endian` دون فهرسة قد تنهار.

/// إصدار البروتوكول المدعوم حاليًا.
pub const PROTOCOL_VERSION: u8 = 1;

/// السقف الأمني الأقصى لطول الحمولة بالبايتات (يُفحص قبل أي اقتطاع أو تخصيص).
pub const MAX_PAYLOAD: u16 = 1024;

/// ترويسة إطار ثنائي مؤطَّر بالطول على السلك (`4` بايتات):
/// `[version: u8][flags: u8][len: u16 Big-Endian]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub flags: u8,
    pub len: u16,
}

/// إطار محلَّل صفري النسخ يستعير حمولته مباشرةً من مخزن الاستقبال `'a`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedFrame<'a> {
    pub header: FrameHeader,
    pub payload: &'a [u8],
}

/// أخطاء تحليل الإطار الثنائي (كلها مهيكلة بلا `panic!`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// المدخل مقطوع (أقل من الترويسة أو أقل من طول الحمولة المعلَن).
    Truncated,
    /// إصدار البروتوكول لا يطابق [`PROTOCOL_VERSION`].
    UnsupportedVersion(u8),
    /// طول الحمولة المعلَن يتجاوز [`MAX_PAYLOAD`].
    PayloadTooLarge(u16),
}

/// حلّل إطارًا ثنائيًا واحدًا بترتيب الشبكة (`Big-Endian`) دون نسخ ودون `panic!`.
///
/// تنسيق السلك: `[version: u8][flags: u8][len: u16 BE][payload: len bytes]`.
///
/// ## ترتيب التحقق الإلزامي (من الأعلى أولويةً للأدنى):
/// 1. افصل الترويسة الكاملة (`4` بايتات) أولًا عبر `input.split_at_checked(4)`؛
///    إن لم تتوفر 4 بايتات أعد `Err(FrameError::Truncated)`.
/// 2. افحص `version = hdr[0]`:
///    إذا كان `version != PROTOCOL_VERSION`، أعد `Err(FrameError::UnsupportedVersion(version))`.
/// 3. اقرأ `flags = hdr[1]` و `len = u16::from_be_bytes([hdr[2], hdr[3]])`.
/// 4. افحص السقف قبل اقتطاع الحمولة: إذا كان `len > MAX_PAYLOAD`،
///    أعد `Err(FrameError::PayloadTooLarge(len))`.
/// 5. اقتطع الحمولة عبر `rest.split_at_checked(usize::from(len))`؛
///    إن كانت ناقصة أعد `Err(FrameError::Truncated)`.
/// 6. أعد `Ok((BoundedFrame { header, payload }, remaining))`.
#[allow(unused_variables, clippy::needless_lifetimes)]
pub fn parse_bounded_frame<'a>(
    input: &'a [u8],
) -> Result<(BoundedFrame<'a>, &'a [u8]), FrameError> {
    todo!(
        "افصل الترويسة (4 بايت) أولًا ثم تحقق من الإصدار ثم MAX_PAYLOAD ثم اقتطع الحمولة بـ split_at_checked"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bounded_frame_decodes_valid_frame_and_trailing_bytes() {
        // [version=1, flags=0x0A, len=3 (BE), payload="ok!", trailing=0xFE, 0xED]
        let raw = [0x01, 0x0A, 0x00, 0x03, b'o', b'k', b'!', 0xFE, 0xED];
        let (frame, remaining) = parse_bounded_frame(&raw).expect("valid frame should parse");

        assert_eq!(
            frame.header,
            FrameHeader {
                version: 1,
                flags: 0x0A,
                len: 3,
            }
        );
        assert_eq!(frame.payload, b"ok!");
        assert_eq!(remaining, &[0xFE, 0xED]);
    }

    #[test]
    fn parse_bounded_frame_handles_empty_payload_and_big_endian_len() {
        // حمولة فارغة (len = 0)
        let empty_payload = [0x01, 0x00, 0x00, 0x00];
        let (frame, rem) = parse_bounded_frame(&empty_payload).expect("zero-length frame valid");
        assert_eq!(frame.header.len, 0);
        assert_eq!(frame.payload, b"");
        assert_eq!(rem, b"");

        // التحقق الصريح من Big-Endian: [0x01, 0x00] = 256 (وليس 1 كما في Little-Endian)
        let mut raw = vec![0x01, 0x02, 0x01, 0x00];
        raw.extend(std::iter::repeat_n(0xAB, 256));
        let (frame, rem) = parse_bounded_frame(&raw).expect("256-byte BE frame should parse");
        assert_eq!(frame.header.len, 256);
        assert_eq!(frame.payload.len(), 256);
        assert!(rem.is_empty());
    }

    #[test]
    fn parse_bounded_frame_rejects_bad_version_after_header_split() {
        // أي مدخل أقصر من ترويسة 4 بايتات يعيد Truncated قبل فحص الإصدار (تطابقًا مع المرجع)
        assert_eq!(parse_bounded_frame(&[0x02]), Err(FrameError::Truncated));
        assert_eq!(
            parse_bounded_frame(&[0x02, 0x00, 0x00]),
            Err(FrameError::Truncated)
        );
        // بعد اكتمال الترويسة (4 بايتات)، يُرفض الإصدار غير المدعوم قبل فحص الطول أو الحمولة
        assert_eq!(
            parse_bounded_frame(&[0x99, 0x00, 0xFF, 0xFF]),
            Err(FrameError::UnsupportedVersion(0x99))
        );
    }

    #[test]
    fn parse_bounded_frame_rejects_oversized_payload_before_slicing() {
        // الحد الدقيق المسموح: len == MAX_PAYLOAD (1024 بايت حمولة => 1028 بايت إجمالًا)
        let mut max_frame = Vec::with_capacity(4 + usize::from(MAX_PAYLOAD));
        max_frame.extend_from_slice(&[0x01, 0x05]);
        max_frame.extend_from_slice(&MAX_PAYLOAD.to_be_bytes());
        max_frame.extend(std::iter::repeat_n(0xCD, usize::from(MAX_PAYLOAD)));
        assert_eq!(max_frame.len(), 1028);
        let (frame, rem) =
            parse_bounded_frame(&max_frame).expect("exact MAX_PAYLOAD frame must parse");
        assert_eq!(frame.header.len, MAX_PAYLOAD);
        assert_eq!(frame.payload.len(), usize::from(MAX_PAYLOAD));
        assert!(rem.is_empty());

        // len = 1025 > MAX_PAYLOAD (1024)، بلا أي بايتات حمولة
        let oversized_hdr = [0x01, 0x00, 0x04, 0x01];
        assert_eq!(
            parse_bounded_frame(&oversized_hdr),
            Err(FrameError::PayloadTooLarge(1025))
        );
    }

    #[test]
    fn parse_bounded_frame_handles_incremental_truncation() {
        let valid = [0x01, 0x03, 0x00, 0x04, 0x10, 0x20, 0x30, 0x40];
        // كل بادئة ناقصة من 0 حتى 7 بايتات يجب أن تعيد Truncated دون panic!
        for cut in 0..valid.len() {
            assert_eq!(
                parse_bounded_frame(&valid[..cut]),
                Err(FrameError::Truncated),
                "prefix of length {cut} must return Truncated"
            );
        }
        assert!(parse_bounded_frame(&valid).is_ok());
    }
}
