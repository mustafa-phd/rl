//! التمرين 8 (مشروع التخرج — درس 12.5): محلّل ترويسة إطار Big-Endian بلا `panic!`.

/// الرقم السحري المعتمد لترويسة الإطار (`"RL"`).
pub const FRAME_MAGIC: [u8; 2] = *b"RL";
/// طول الترويسة الثابت بالبايتات: `magic(2) + version(1) + kind(1) + seq(4) + payload_len(2) = 10`.
pub const FRAME_HEADER_LEN: usize = 10;
/// الحد الأقصى المسموح به لطول الحمولة.
pub const MAX_FRAME_PAYLOAD: usize = 1024;

/// ترويسة إطار صالحة مفكوكة من بايتات Big-Endian.
///
/// محاولة بناء حقول `FrameHeader` مباشرةً من خارج الحزمة تفشل وقت الترجمة:
///
/// ```compile_fail,E0451
/// use ex_12_invariants::FrameHeader;
///
/// // ❌ الحقول خاصة لمنع تزوير ترويسة إطار بإصدار غير مدعوم أو طول يتجاوز الحد
/// let _forged = FrameHeader {
///     version: 99,
///     kind: 1,
///     seq: 0,
///     payload_len: u16::MAX,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    version: u8,
    kind: u8,
    seq: u32,
    payload_len: u16,
}

impl FrameHeader {
    /// ينشئ ترويسة إطار محقَّقة تفرض الإصدار `1` وسقف طول الحمولة [`MAX_FRAME_PAYLOAD`].
    pub const fn new(
        version: u8,
        kind: u8,
        seq: u32,
        payload_len: u16,
    ) -> Result<Self, FrameError> {
        if version != 1 {
            return Err(FrameError::UnsupportedVersion(version));
        }
        if (payload_len as usize) > MAX_FRAME_PAYLOAD {
            return Err(FrameError::PayloadTooLarge(payload_len as usize));
        }
        Ok(Self {
            version,
            kind,
            seq,
            payload_len,
        })
    }

    /// رقم إصدار البروتوكول المعتمد (`1`).
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// نوع الإطار (`kind`).
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// رقم التسلسل (`seq`).
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// طول الحمولة بالبايتات (لا يتجاوز [`MAX_FRAME_PAYLOAD`]).
    pub const fn payload_len(&self) -> u16 {
        self.payload_len
    }
}

/// أخطاء فك ترويسة الإطار الصريحة.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u8),
    PayloadTooLarge(usize),
}

/// حلّل ترويسة إطار ثنائي Big-Endian بطول `FRAME_HEADER_LEN` (10 بايت) دون أي `panic!`.
///
/// القواعد المطلوبة بالترتيب:
/// 1. إذا كان `raw.len() < FRAME_HEADER_LEN` أعد `Err(FrameError::Truncated)`.
/// 2. إذا لم يطابق `[raw[0], raw[1]]` القيمة `FRAME_MAGIC` أعد `Err(FrameError::InvalidMagic)`.
/// 3. إذا كان `version != 1` أعد `Err(FrameError::UnsupportedVersion(version))`.
/// 4. اقرأ `kind = raw[3]` و `seq` (Big-Endian `u32` من `raw[4..8]`) و `payload_len` (Big-Endian `u16` من `raw[8..10]`).
/// 5. إذا كان `usize::from(payload_len) > MAX_FRAME_PAYLOAD` أعد `Err(FrameError::PayloadTooLarge(usize::from(payload_len)))`.
/// 6. وإلا أعد `FrameHeader::new(version, kind, seq, payload_len)`.
pub fn parse_frame_header(_raw: &[u8]) -> Result<FrameHeader, FrameError> {
    todo!(
        "حلّل ترويسة الإطار Big-Endian مع التحقق من الطول والرقم السحري والإصدار وحد الحمولة بلا panic!"
    )
}

#[cfg(test)]
#[path = "frame_tests.rs"]
mod tests;
