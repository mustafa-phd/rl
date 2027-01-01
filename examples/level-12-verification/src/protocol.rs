//! بروتوكول ثنائي مؤطَّر بترتيب Big-Endian مع تحقق صارم من الحدود والسلامة دون أي `panic!`.
//!
//! تخطيط الإطار بصيغة النقل (`Wire Format` — `HEADER_LEN = 12` بايت + `payload`):
//! - `[0..2]`: رقم سحري `MAGIC = *b"RL"` (`0x524C`)
//! - `[2]`: إصدار البروتوكول `PROTOCOL_VERSION = 1`
//! - `[3]`: نوع الإطار `FrameKind` (`1 = Telemetry`, `2 = Command`, `3 = Heartbeat`)
//! - `[4..8]`: رقم التسلسل `seq: u32` بترتيب Big-Endian
//! - `[8..10]`: طول الحمولة `payload_len: u16` بترتيب Big-Endian (`<= MAX_PAYLOAD_LEN`)
//! - `[10..12]`: مجموع تحقق `Fletcher-16` بترتيب Big-Endian على الترويسة `[0..10]` والحمولة
//! - `[12..12 + payload_len]`: بايتات الحمولة

use stack_buf_primitives::{BufFull, FixedBuf};

/// الرقم السحري المميّز لإطارات مشروع التخرج (`"RL"`).
pub const MAGIC: [u8; 2] = *b"RL";
/// القيمة العددية للرقم السحري بترتيب Big-Endian.
pub const MAGIC_U16: u16 = u16::from_be_bytes(MAGIC);
/// إصدار البروتوكول المدعوم.
pub const PROTOCOL_VERSION: u8 = 1;
/// طول الترويسة الثابت بالبايتات.
pub const HEADER_LEN: usize = 12;
/// الحد الأقصى المسموح به لطول الحمولة لحماية الذاكرة من التضخم غير المحدود.
pub const MAX_PAYLOAD_LEN: usize = 1024;

/// أنواع الإطارات المعتمدة في البروتوكول.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    Telemetry = 1,
    Command = 2,
    Heartbeat = 3,
}

impl FrameKind {
    /// تحويل بايت غير موثوق إلى `FrameKind` مع رفض أي قيمة غير معروفة.
    pub const fn from_u8(raw: u8) -> Result<Self, ProtocolError> {
        match raw {
            1 => Ok(Self::Telemetry),
            2 => Ok(Self::Command),
            3 => Ok(Self::Heartbeat),
            other => Err(ProtocolError::UnknownKind { found: other }),
        }
    }

    /// تمثيل البايت بصيغة النقل (`Wire Format`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// أخطاء الترميز وفك الترميز الصريحة — لا توجد أي مسارات `panic!` على مدخلات غير موثوقة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolError {
    #[error("truncated header: got {actual} bytes, expected at least {expected}")]
    TruncatedHeader { actual: usize, expected: usize },
    #[error("invalid frame magic: 0x{found:04X} (expected 0x{MAGIC_U16:04X})")]
    InvalidMagic { found: u16 },
    #[error("unsupported protocol version: {found} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion { found: u8 },
    #[error("unknown frame kind: {found}")]
    UnknownKind { found: u8 },
    #[error("payload length {declared} exceeds max {max}")]
    PayloadTooLarge { declared: usize, max: usize },
    #[error("truncated payload: declared {declared} bytes, only {actual} available")]
    TruncatedPayload { declared: usize, actual: usize },
    #[error("unexpected {trailing} trailing bytes after frame")]
    TrailingBytes { trailing: usize },
    #[error("checksum mismatch: header=0x{expected:04X}, computed=0x{actual:04X}")]
    ChecksumMismatch { expected: u16, actual: u16 },
    #[error("destination buffer too small: need {required} bytes, have {available}")]
    BufferTooSmall { required: usize, available: usize },
}

/// إطار مملوك (`Owned`) بحمولة مكدّسة ثابتة السعة (`FixedBuf<MAX_PAYLOAD_LEN>`) جاهز للتمرير
/// عبر الطابور الحلقي وخدمة Tokio بصفر تخصيص على الكومة داخل القسم الحرج للقفل.
///
/// حقوله خاصة بحيث لا يمكن إنشاؤه أو تعديله خارج الوحدة دون المرور عبر [`Frame::new`]
/// الذي يفرض الثابت `payload.len() <= MAX_PAYLOAD_LEN`:
///
/// ```compile_fail,E0451
/// use level_12_verification::protocol::{Frame, FrameKind};
///
/// // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع إنشاء Frame مباشرةً خارج Frame::new
/// let _forged = Frame {
///     kind: FrameKind::Telemetry,
///     seq: 1,
///     payload: Default::default(),
/// };
/// ```
///
/// ```compile_fail,E0616
/// use level_12_verification::protocol::{Frame, FrameKind};
///
/// let mut frame = Frame::new(FrameKind::Telemetry, 1, []).unwrap();
/// // ❌ خطأ ترجمة E0616: لا يمكن تعديل الحمولة مباشرةً وكسر ثابت الطول الأقصى
/// frame.payload.clear();
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    kind: FrameKind,
    seq: u32,
    payload: FixedBuf<MAX_PAYLOAD_LEN>,
}

impl Frame {
    /// إنشاء إطار جديد مع نسخ الحمولة داخل [`FixedBuf<MAX_PAYLOAD_LEN>`] والتحقق من حد الطول.
    pub fn new(
        kind: FrameKind,
        seq: u32,
        payload: impl AsRef<[u8]>,
    ) -> Result<Self, ProtocolError> {
        let bytes = payload.as_ref();
        let mut buf = FixedBuf::<MAX_PAYLOAD_LEN>::new();
        buf.push_slice(bytes)
            .map_err(|BufFull| ProtocolError::PayloadTooLarge {
                declared: bytes.len(),
                max: MAX_PAYLOAD_LEN,
            })?;
        Ok(Self {
            kind,
            seq,
            payload: buf,
        })
    }

    /// نوع الإطار.
    pub const fn kind(&self) -> FrameKind {
        self.kind
    }

    /// رقم تسلسل الإطار.
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// استعارة شريحة الحمولة للقراءة فقط (مضمونة الطول `<= MAX_PAYLOAD_LEN`).
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// استهلاك الإطار واسترداد متجه الحمولة المملوك.
    pub fn into_payload(self) -> Vec<u8> {
        self.payload.as_bytes().to_vec()
    }

    /// استعارة عرض صفري النسخ (`Zero-Copy`) لهذا الإطار.
    pub fn as_ref(&self) -> FrameRef<'_> {
        FrameRef {
            kind: self.kind,
            seq: self.seq,
            payload: self.payload.as_bytes(),
        }
    }

    /// ترميز الإطار إلى `Vec<u8>` بترتيب Big-Endian دون إمكانية الفشل
    /// لأن ثابت `payload.len() <= MAX_PAYLOAD_LEN` مضمون منذ لحظة البناء.
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(self.as_ref())
    }
}

/// عرض صفري النسخ (`Zero-Copy`) لإطار مفكوك من شريحة بايتات واردة.
///
/// حقوله خاصة لضمان عدم بناء `FrameRef` بحمولة تتجاوز `MAX_PAYLOAD_LEN`:
///
/// ```compile_fail,E0451
/// use level_12_verification::protocol::{FrameKind, FrameRef, MAX_PAYLOAD_LEN};
///
/// let oversized = vec![0u8; MAX_PAYLOAD_LEN + 1];
/// // ❌ خطأ ترجمة E0451: الحقول خاصة لمنع إنشاء FrameRef غير متحقق من طوله
/// let _forged = FrameRef {
///     kind: FrameKind::Command,
///     seq: 7,
///     payload: &oversized,
/// };
/// ```
///
/// ```compile_fail,E0616
/// use level_12_verification::protocol::{FrameKind, FrameRef};
///
/// let mut frame = FrameRef::new(FrameKind::Heartbeat, 1, &[]).unwrap();
/// // ❌ خطأ ترجمة E0616: لا يمكن تعديل حقول FrameRef مباشرةً من خارج الوحدة
/// frame.seq = 2;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRef<'a> {
    kind: FrameKind,
    seq: u32,
    payload: &'a [u8],
}

impl<'a> FrameRef<'a> {
    /// إنشاء عرض إطار صفري النسخ مع التحقق من حد طول الحمولة `<= MAX_PAYLOAD_LEN`.
    pub const fn new(kind: FrameKind, seq: u32, payload: &'a [u8]) -> Result<Self, ProtocolError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(ProtocolError::PayloadTooLarge {
                declared: payload.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        Ok(Self { kind, seq, payload })
    }

    /// إنشاء داخلي سريع بعد التحقق المسبق من أن `payload.len() <= MAX_PAYLOAD_LEN`.
    pub(crate) const fn from_validated_parts(kind: FrameKind, seq: u32, payload: &'a [u8]) -> Self {
        Self { kind, seq, payload }
    }

    /// نوع الإطار.
    pub const fn kind(&self) -> FrameKind {
        self.kind
    }

    /// رقم تسلسل الإطار.
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// شريحة الحمولة المستعارة للقراءة فقط (مضمونة الطول `<= MAX_PAYLOAD_LEN`).
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// تحويل العرض الصفري النسخ إلى `Frame` مملوك عبر [`FixedBuf<MAX_PAYLOAD_LEN>`] بصفر تخصيص على الكومة.
    pub fn to_owned_frame(self) -> Frame {
        let mut payload = FixedBuf::<MAX_PAYLOAD_LEN>::new();
        // يضمن `FrameRef` منذ لحظة الإنشاء أن `self.payload.len() <= MAX_PAYLOAD_LEN`.
        let _ = payload.push_slice(self.payload);
        Frame {
            kind: self.kind,
            seq: self.seq,
            payload,
        }
    }
}

/// طيّ قيمة `u32` إلى باقي القسمة على `255` عبر الإزاحة والجمع دون أي تعليمة قسمة (`%` أو `/`).
///
/// يعتمد على المتطابقة الحسابية `2^16 ≡ 2^8 ≡ 1 (mod 255)` مع تطبيع القيمة الحدية `255 -> 0`.
#[inline]
const fn fold_mod255(mut acc: u32) -> u32 {
    acc = (acc & 0xFFFF) + (acc >> 16);
    acc = (acc & 0xFF) + (acc >> 8);
    acc = (acc & 0xFF) + (acc >> 8);
    if acc >= 255 { acc - 255 } else { acc }
}

/// حساب مجموع التحقق `Fletcher-16` على الترويسة (`[0..10]`) متبوعة بالحمولة دون أي فيضان
/// باستخدام تجميع مؤجّل على كتل `u32` وطيّ بالإزاحة البتية بدل القسمة `% 255` على كل بايت.
pub fn fletcher16(header_prefix: &[u8; 10], payload: &[u8]) -> u16 {
    // 4096 بايتًا تضمن بقاء `sum2 <= 255 * (1 + 4096 + 4096*4097/2) < 2^31` بهامش أمان يتجاوز الضعف.
    const BLOCK_LEN: usize = 4_096;

    let mut sum1: u32 = 0;
    let mut sum2: u32 = 0;

    for &byte in header_prefix {
        sum1 += u32::from(byte);
        sum2 += sum1;
    }
    sum1 = fold_mod255(sum1);
    sum2 = fold_mod255(sum2);

    for chunk in payload.chunks(BLOCK_LEN) {
        for &byte in chunk {
            sum1 += u32::from(byte);
            sum2 += sum1;
        }
        sum1 = fold_mod255(sum1);
        sum2 = fold_mod255(sum2);
    }

    ((sum2 as u16) << 8) | (sum1 as u16)
}

/// بناء مقدمة الترويسة (`[0..10]`) ومجموع التحقق `Fletcher-16` لإطار متحقق من ثوابته.
fn build_header(frame: FrameRef<'_>) -> ([u8; 10], [u8; 2]) {
    let seq_bytes = frame.seq.to_be_bytes();
    let len_bytes = (frame.payload.len() as u16).to_be_bytes();
    let header_prefix: [u8; 10] = [
        MAGIC[0],
        MAGIC[1],
        PROTOCOL_VERSION,
        frame.kind.as_u8(),
        seq_bytes[0],
        seq_bytes[1],
        seq_bytes[2],
        seq_bytes[3],
        len_bytes[0],
        len_bytes[1],
    ];
    let checksum = fletcher16(&header_prefix, frame.payload).to_be_bytes();
    (header_prefix, checksum)
}

/// ترميز إطار داخل مخزن مؤقت مستعار (`Zero-Alloc`) وإعادة عدد البايتات المكتوبة.
///
/// بما أن `FrameRef` يضمن `payload.len() <= MAX_PAYLOAD_LEN` منذ لحظة الإنشاء،
/// لا يفشل هذا المسار إلا عند صغر المخزن المؤقت (`ProtocolError::BufferTooSmall`).
pub fn encode_into(frame: FrameRef<'_>, dst: &mut [u8]) -> Result<usize, ProtocolError> {
    let payload_len = frame.payload.len();
    let total_len = HEADER_LEN + payload_len;

    if dst.len() < total_len {
        return Err(ProtocolError::BufferTooSmall {
            required: total_len,
            available: dst.len(),
        });
    }

    let (header_prefix, checksum) = build_header(frame);

    if let Some((hdr_slot, rest)) = dst.split_at_mut_checked(HEADER_LEN) {
        if let Some((prefix_slot, csum_slot)) = hdr_slot.split_at_mut_checked(10) {
            prefix_slot.copy_from_slice(&header_prefix);
            csum_slot.copy_from_slice(&checksum);
        } else {
            return Err(ProtocolError::BufferTooSmall {
                required: total_len,
                available: dst.len(),
            });
        }
        if let Some(payload_slot) = rest.get_mut(..payload_len) {
            payload_slot.copy_from_slice(frame.payload);
            return Ok(total_len);
        }
    }

    Err(ProtocolError::BufferTooSmall {
        required: total_len,
        available: dst.len(),
    })
}

/// ترميز إطار إلى `Vec<u8>` جديد دون إمكانية الفشل بفضل ثوابت [`FrameRef`].
pub fn encode_frame(frame: FrameRef<'_>) -> Vec<u8> {
    let (header_prefix, checksum) = build_header(frame);
    let mut buf = Vec::with_capacity(HEADER_LEN + frame.payload.len());
    buf.extend_from_slice(&header_prefix);
    buf.extend_from_slice(&checksum);
    buf.extend_from_slice(frame.payload);
    buf
}

/// فك ترميز إطار واحد من مقدمة تدفق بايتات غير موثوق، وإعادة `(FrameRef, consumed_bytes)`.
pub fn decode_frame(input: &[u8]) -> Result<(FrameRef<'_>, usize), ProtocolError> {
    let (hdr, rest) = input
        .split_at_checked(HEADER_LEN)
        .ok_or(ProtocolError::TruncatedHeader {
            actual: input.len(),
            expected: HEADER_LEN,
        })?;

    let header_prefix: [u8; 10] = [
        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9],
    ];

    let magic = u16::from_be_bytes([header_prefix[0], header_prefix[1]]);
    if magic != MAGIC_U16 {
        return Err(ProtocolError::InvalidMagic { found: magic });
    }

    let version = header_prefix[2];
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion { found: version });
    }

    let kind = FrameKind::from_u8(header_prefix[3])?;
    let seq = u32::from_be_bytes([
        header_prefix[4],
        header_prefix[5],
        header_prefix[6],
        header_prefix[7],
    ]);
    let declared_len = usize::from(u16::from_be_bytes([header_prefix[8], header_prefix[9]]));
    if declared_len > MAX_PAYLOAD_LEN {
        return Err(ProtocolError::PayloadTooLarge {
            declared: declared_len,
            max: MAX_PAYLOAD_LEN,
        });
    }

    let expected_checksum = u16::from_be_bytes([hdr[10], hdr[11]]);
    let payload = rest
        .get(..declared_len)
        .ok_or(ProtocolError::TruncatedPayload {
            declared: declared_len,
            actual: rest.len(),
        })?;

    let actual_checksum = fletcher16(&header_prefix, payload);
    if actual_checksum != expected_checksum {
        return Err(ProtocolError::ChecksumMismatch {
            expected: expected_checksum,
            actual: actual_checksum,
        });
    }

    let consumed = HEADER_LEN
        .checked_add(declared_len)
        .ok_or(ProtocolError::PayloadTooLarge {
            declared: declared_len,
            max: MAX_PAYLOAD_LEN,
        })?;

    Ok((FrameRef { kind, seq, payload }, consumed))
}

/// فك ترميز إطار واحد بالضبط من الشريحة الكاملة مع رفض أي بايتات زائدة.
pub fn decode_exact(input: &[u8]) -> Result<FrameRef<'_>, ProtocolError> {
    let (frame, consumed) = decode_frame(input)?;
    if consumed != input.len() {
        return Err(ProtocolError::TrailingBytes {
            trailing: input.len() - consumed,
        });
    }
    Ok(frame)
}

#[cfg(kani)]
mod verification {
    use super::*;

    impl kani::Arbitrary for FrameKind {
        fn any() -> Self {
            let tag: u8 = kani::any();
            kani::assume(tag < 3);
            match tag {
                0 => Self::Telemetry,
                1 => Self::Command,
                _ => Self::Heartbeat,
            }
        }
    }

    /// مدخل إطار رمزي محكوم السعة (`payload_len <= 8`) يطبّق `kani::Arbitrary` مباشرةً.
    #[derive(Clone, Copy)]
    struct BoundedFrameInput {
        kind: FrameKind,
        seq: u32,
        payload_buf: [u8; 8],
        payload_len: usize,
    }

    impl kani::Arbitrary for BoundedFrameInput {
        fn any() -> Self {
            let payload_len: usize = kani::any();
            kani::assume(payload_len <= 8);
            Self {
                kind: kani::any(),
                seq: kani::any(),
                payload_buf: kani::any(),
                payload_len,
            }
        }
    }

    /// برهان صوري: فك ترميز أي شريحة بطول `<= 24` بايت لا يسبّب `panic!` أبدًا ويحافظ على حدود الطول
    /// مع إثبات قابلية الوصول لفرعي القبول (`Ok`) والرفض (`Err`) عبر `kani::cover!`.
    #[kani::proof]
    #[kani::unwind(26)]
    fn prove_protocol_decode_never_panics() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());

        let slice = &buf[..len];
        match decode_frame(slice) {
            Ok((frame, consumed)) => {
                assert_eq!(consumed, HEADER_LEN + frame.payload().len());
                assert!(consumed <= len);
                assert!(frame.payload().len() <= MAX_PAYLOAD_LEN);
                kani::cover!(true, "valid frame branch is reachable");
            }
            Err(_) => {
                kani::cover!(true, "malformed frame branch is reachable");
            }
        }
        let _ = decode_exact(slice);
    }

    /// برهان صوري: أي إطار صالح مولَّد عبر `kani::Arbitrary` بحمولة حتى 8 بايتات يحقق خاصية Roundtrip دون أي فقد أو panic.
    #[kani::proof]
    #[kani::unwind(22)]
    fn prove_protocol_roundtrip_bounded() {
        let input: BoundedFrameInput = kani::any();
        let frame = FrameRef::new(
            input.kind,
            input.seq,
            &input.payload_buf[..input.payload_len],
        )
        .unwrap();

        let mut wire = [0u8; HEADER_LEN + 8];
        let written = encode_into(frame, &mut wire).unwrap();
        assert_eq!(written, HEADER_LEN + input.payload_len);

        let decoded = decode_exact(&wire[..written]).unwrap();
        assert_eq!(decoded.kind(), frame.kind());
        assert_eq!(decoded.seq(), frame.seq());
        assert_eq!(decoded.payload(), frame.payload());
    }
}
