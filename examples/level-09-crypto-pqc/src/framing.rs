//! الدرس 9.1: تحليل البروتوكولات الثنائية الصفري النسخ وتأطير تدفّق TCP بحدود صارمة.

use std::borrow::Borrow;
use std::io::{self, ErrorKind, Read};
use std::ops::Deref;
use std::time::Instant;

/// إصدار البروتوكول المدعوم في الترويسة.
pub const PROTOCOL_VERSION: u8 = 1;

/// قناع بتّات الأعلام المسموح بها في الترويسة (البتّات الأربعة الدنيا `0x0F`).
///
/// أي بتّ محجوز غير صفري (`flags & !ALLOWED_FLAGS_MASK != 0`) يُرفَض فورًا وفق مبدأ الإغلاق الآمن (`Fail-Closed`).
pub const ALLOWED_FLAGS_MASK: u8 = 0x0F;

/// طول الترويسة الثابت بالبايت: `[version: u8][flags: u8][len: u16 big-endian]`.
pub const HEADER_LEN: usize = 4;

/// السقف الأمني الأقصى لطول الحمولة لمنع استنزاف الذاكرة (OOM DoS).
pub const MAX_PAYLOAD: u16 = 1024;

/// السقف الافتراضي لعدد الإطارات الفارغة (`len == 0`) المتتالية المسموح بها قبل تسميم آلة الحالة
/// لحماية المعالج وحلقة الأحداث من هجمات `Empty-Frame / Ping Flood`.
pub const DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES: usize = 8;

/// إطار ثنائي مُستعار صفري النسخ يشير مباشرةً إلى بايتات مخزن الاستقبال.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub version: u8,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// أخطاء التحليل والترميز للإطارات الثنائية دون أي `panic!`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("truncated binary frame")]
    Truncated,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid reserved flags: 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("payload length {0} exceeds MAX_PAYLOAD ({MAX_PAYLOAD})")]
    PayloadTooLarge(usize),
}

/// ترويسة إطار ثنائي مُتحقَّق منها (`[version: u8][flags: u8][len: u16 big-endian]`).
///
/// يضمن النوع وقت الإنشاء أن `version == PROTOCOL_VERSION`، وأن بتّات الأعلام لا تخرج عن
/// [`ALLOWED_FLAGS_MASK`]، وأن `payload_len <= MAX_PAYLOAD`، بحيث تمر كل نقاط الدخول
/// ([`parse_frame`]، [`encode_frame`]، [`read_bounded_frame`]، [`read_bounded_frame_with_deadline`]،
/// و[`FrameDecoder::next_frame`]) عبر حدّ تحقق واحد قياسي.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    version: u8,
    flags: u8,
    payload_len: u16,
}

impl FrameHeader {
    /// ينشئ ترويسة إطار صالحة بعد التحقق من الإصدار وبتّات الأعلام وسقف طول الحمولة.
    pub fn new(version: u8, flags: u8, payload_len: usize) -> Result<Self, ParseError> {
        if version != PROTOCOL_VERSION {
            return Err(ParseError::UnsupportedVersion(version));
        }
        if flags & !ALLOWED_FLAGS_MASK != 0 {
            return Err(ParseError::InvalidFlags(flags));
        }
        if payload_len > usize::from(MAX_PAYLOAD) {
            return Err(ParseError::PayloadTooLarge(payload_len));
        }
        Ok(Self {
            version,
            flags,
            payload_len: payload_len as u16,
        })
    }

    /// يحلّل ترويسة خام بطول [`HEADER_LEN`] ويتحقق من جميع ثوابتها السلكية.
    pub fn parse(raw: [u8; HEADER_LEN]) -> Result<Self, ParseError> {
        let len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        Self::new(raw[0], raw[1], len)
    }

    /// يعيد رقم إصدار البروتوكول المُتحقَّق منه.
    pub const fn version(self) -> u8 {
        self.version
    }

    /// يعيد بتّات الأعلام المُتحقَّق منها.
    pub const fn flags(self) -> u8 {
        self.flags
    }

    /// يعيد طول الحمولة المُتحقَّق منه بالبايتات (`<= MAX_PAYLOAD`).
    pub const fn payload_len(self) -> u16 {
        self.payload_len
    }

    /// يرمّز الترويسة إلى بايتاتها السلكية بترتيب Big-Endian.
    pub const fn to_bytes(self) -> [u8; HEADER_LEN] {
        let [len_hi, len_lo] = self.payload_len.to_be_bytes();
        [self.version, self.flags, len_hi, len_lo]
    }
}

/// يحلّل إطارًا ثنائيًا صفري النسخ من شريحة بايتات ويرجع `(Frame, remaining_bytes)`.
///
/// يعتمد على `split_at_checked` و [`FrameHeader::parse`] بحيث لا يسبّب `panic!` أبدًا
/// مهما كانت المدخلات مشوّهة أو مقطوعة، ويرفض أي بتّات محجوزة غير صفرية خارج [`ALLOWED_FLAGS_MASK`].
///
/// **ملاحظة أمنية (فيضان الإطارات الفارغة — Empty Frame Flood):**
/// الإطار ذو الطول `len == 0` (مثل إطارات `Ping`/`Keepalive`) يُعدّ صالحًا بنيويًا ضمن `len <= MAX_PAYLOAD`،
/// لكن إغراق الاتصال بملايين الإطارات الفارغة ذات 4 بايتات يستنزف المعالج وحلقة الأحداث.
/// تفرض آلة الحالة [`FrameDecoder`] سقفًا للإطارات الفارغة المتتالية ([`DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES`])،
/// ويُكمَّل ذلك على طبقة الجلسة بسقف لمعدل الإطارات لكل اتصال (`MAX_FRAMES_PER_SEC`).
pub fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), ParseError> {
    let (hdr_bytes, rest) = input
        .split_at_checked(HEADER_LEN)
        .ok_or(ParseError::Truncated)?;
    let raw_hdr: [u8; HEADER_LEN] = hdr_bytes.try_into().map_err(|_| ParseError::Truncated)?;
    let hdr = FrameHeader::parse(raw_hdr)?;
    let (payload, tail) = rest
        .split_at_checked(usize::from(hdr.payload_len()))
        .ok_or(ParseError::Truncated)?;

    Ok((
        Frame {
            version: hdr.version(),
            flags: hdr.flags(),
            payload,
        },
        tail,
    ))
}

/// يرمّز إطارًا ثنائيًا صالحًا بترتيب Big-Endian بعد التحقق من الإصدار وبتّات الأعلام وسقف الحمولة.
pub fn encode_frame(version: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>, ParseError> {
    let hdr = FrameHeader::new(version, flags, payload.len())?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&hdr.to_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// يحلّل سجل TLV (`[tag: u8][len: u8][value: len bytes]`) بأمان صفري النسخ.
pub fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (hdr, rest) = input.split_at_checked(2)?;
    let tag = hdr[0];
    let len = usize::from(hdr[1]);
    let (value, tail) = rest.split_at_checked(len)?;
    Some((tag, value, tail))
}

/// الحد الأقصى الإجمالي لطول إطار كامل (الترويسة + الحمولة).
pub const MAX_FRAME_LEN: usize = HEADER_LEN + (MAX_PAYLOAD as usize);

/// السقف الافتراضي لمخزن آلة الحالة [`FrameDecoder`] لاستيعاب إطارين كاملين ملتصقين على الأقل.
pub const DEFAULT_DECODER_MAX_BUF: usize = 2 * MAX_FRAME_LEN;

/// أقصى قيمة صالحة في ترميز `QUIC Varint` ذي 62 بتًا وفق RFC 9000 القسم 16 (`2^62 - 1`).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

/// أخطاء ترميز وفك ترميز `QUIC Varint` (صيغة RFC 9000 §16) بملف تحصين قياسي صارم دون أي `panic!`.
///
/// ملاحظة معيارية: يسمح RFC 9000 القسم 16 بالترميزات غير الدنيا على السلك ما لم تمنعها قواعد حقل محدد؛
/// أما رفض [`QuicVarintError::NonCanonical`] هنا فهو خيار تحصين لملف قياسي صارم (`Strict Canonical Profile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuicVarintError {
    #[error("truncated QUIC varint")]
    Truncated,
    #[error("non-minimal (non-canonical) QUIC varint encoding")]
    NonCanonical,
    #[error("QUIC varint value exceeds maximum ({QUIC_VARINT_MAX})")]
    ValueOutOfRange,
}

/// تمثيل مكدسي ثابت السعة (`Copy`) لعدد `QUIC Varint` مُرمَّز (1 أو 2 أو 4 أو 8 بايتات) دون أي تخصيص كومة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedQuicVarint {
    buf: [u8; 8],
    len: u8,
}

impl EncodedQuicVarint {
    /// يعيد شريحة البايتات الفعالة (بطول 1 أو 2 أو 4 أو 8 بايتات).
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }

    /// يعيد طول الترميز بالبايتات (1 أو 2 أو 4 أو 8).
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// يعيد `false` دائمًا لأن أي `QUIC Varint` صالح يشغل بايتًا واحدًا على الأقل.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Deref for EncodedQuicVarint {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for EncodedQuicVarint {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for EncodedQuicVarint {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

/// يرمّز عددًا صحيحًا (`0..=2^62 - 1`) بأقصر تمثيل قياسي لـ `QUIC Varint` (1 أو 2 أو 4 أو 8 بايتات)
/// بترتيب **Big-Endian** (RFC 9000 §16) داخل قيمة مكدسية [`EncodedQuicVarint`] دون أي تخصيص كومة.
///
/// **تحذير بروتوكولي:** لا تخلط بين ترميز `QUIC Varint` (Big-Endian) وبين ترميز `LEB128`/Protobuf
/// (Little-Endian) داخل نفس الصيغة السلكية دون تحديد صريح؛ لأن خلط ترتيب البايتات يسبب سوء تفسير
/// صامتًا للأطوال وتباينًا بين المحلّلات (Parser Differentials).
pub fn encode_quic_varint(value: u64) -> Result<EncodedQuicVarint, QuicVarintError> {
    let mut buf = [0u8; 8];
    if value <= 0x3F {
        buf[0] = value as u8;
        Ok(EncodedQuicVarint { buf, len: 1 })
    } else if value <= 0x3FFF {
        let encoded = (value as u16) | 0x4000;
        buf[..2].copy_from_slice(&encoded.to_be_bytes());
        Ok(EncodedQuicVarint { buf, len: 2 })
    } else if value <= 0x3FFF_FFFF {
        let encoded = (value as u32) | 0x8000_0000;
        buf[..4].copy_from_slice(&encoded.to_be_bytes());
        Ok(EncodedQuicVarint { buf, len: 4 })
    } else if value <= QUIC_VARINT_MAX {
        let encoded = value | 0xC000_0000_0000_0000;
        buf.copy_from_slice(&encoded.to_be_bytes());
        Ok(EncodedQuicVarint { buf, len: 8 })
    } else {
        Err(QuicVarintError::ValueOutOfRange)
    }
}

/// يفك ترميز `QUIC Varint` صفري النسخ (صيغة RFC 9000 §16 بترتيب **Big-Endian**) ويرفض صراحةً أي ترميز غير أدنى
/// (`NonCanonical`) كخيار تحصين لملف قياسي صارم لمنع غموض التمثيل وتجاوز فحوصات البروتوكول
/// (بينما يسمح RFC 9000 §16 نفسه بالترميزات غير الدنيا على السلك ما لم يمنعها حقل محدد).
///
/// **تحذير بروتوكولي:** `QUIC Varint` يستخدم ترتيب **Big-Endian** مع بادئة طول من بتّين في البايت الأول؛
/// تجنّب خلطه مع حقول `LEB128`/Protobuf (**Little-Endian**) في نفس البروتوكول دون توثيق وحدود صريحة.
pub fn decode_quic_varint(input: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> {
    let &first = input.first().ok_or(QuicVarintError::Truncated)?;
    let (width, min_for_width) = match first {
        0x00..=0x3F => (1usize, 0u64),
        0x40..=0x7F => (2, 0x40),
        0x80..=0xBF => (4, 0x4000),
        0xC0..=0xFF => (8, 0x4000_0000),
    };
    let (raw, rest) = input
        .split_at_checked(width)
        .ok_or(QuicVarintError::Truncated)?;

    let mut value = u64::from(raw[0] & 0x3F);
    for &b in &raw[1..] {
        value = (value << 8) | u64::from(b);
    }

    if value < min_for_width {
        return Err(QuicVarintError::NonCanonical);
    }

    Ok((value, rest))
}

fn read_bounded_frame_inner(
    buf: &mut Vec<u8>,
    mut read_exact: impl FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    buf.clear();

    let mut raw_hdr = [0u8; HEADER_LEN];
    read_exact(&mut raw_hdr)?;

    let hdr =
        FrameHeader::parse(raw_hdr).map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;

    let frame_len = HEADER_LEN + usize::from(hdr.payload_len());
    buf.reserve(frame_len);
    buf.extend_from_slice(&raw_hdr);
    buf.resize(frame_len, 0);
    if let Err(err) = read_exact(&mut buf[HEADER_LEN..]) {
        buf.clear();
        return Err(err);
    }
    Ok(())
}

/// يقرأ إطارًا مؤطَّرًا من تدفّق (مثل `TcpStream`) داخل مخزن قابل لإعادة الاستخدام.
///
/// يفحص `version` و `len <= MAX_PAYLOAD` **قبل أي تخصيص ذاكرة** على `buf`
/// لحماية الخادم من هجمات استنزاف الذاكرة (OOM DoS)، ويُفرّغ `buf` عند فشل قراءة الحمولة
/// حتى لا تبقى بايتات جزئية فاسدة.
///
/// **ملاحظات أمنية للإنتاج:**
/// - **مهلة الإطار الإجمالية (Slowloris):** ضبط `set_read_timeout` لكل استدعاء `read()` وحده
///   لا يمنع مهاجمًا يرسل بايتًا واحدًا قبل انتهاء كل مهلة؛ استخدم [`read_bounded_frame_with_deadline`]
///   لفرض مهلة إجمالية (`Instant`) عبر قراءات الإطار الواحد (مقرونة بمهلة قراءة قصيرة على المقبس الحاجز
///   أو `tokio::time::timeout` في الشيفرة غير المتزامنة).
/// - **فيضان الإطارات الفارغة (`len == 0`):** قراءة إطار فارغ (4 بايتات) لا تخرق `MAX_PAYLOAD`؛
///   طبّق حدًّا لمعدل الإطارات (`MAX_FRAMES_PER_SEC`) على مستوى الاتصال لمنع Ping/Keepalive Flood.
pub fn read_bounded_frame<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<()> {
    read_bounded_frame_inner(buf, |dst| reader.read_exact(dst))
}

/// يقرأ كامل الشريحة `dst` من `reader` مع التحقق من عدم تجاوز المهلة الإجمالية `deadline`
/// عبر جميع استدعاءات `read()` المتتالية (مقاومة لهجمات التقطير البطيء Slowloris).
///
/// إذا أكملت القراءة الأخيرة تعبئة `dst` بالكامل، يُقبل الإطار ولا يُسقَط حتى لو عبرت الساعة `deadline`
/// أثناء تلك القراءة؛ ولا يُطبَّق فحص تجاوز المهلة بعد القراءة إلا عندما تبقى بايتات غير مقروءة (`!dst.is_empty()`).
fn read_exact_until_deadline<R: Read>(
    reader: &mut R,
    mut dst: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !dst.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "frame read exceeded total deadline",
            ));
        }
        match reader.read(dst) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                dst = &mut dst[n..];
                if !dst.is_empty() && Instant::now() > deadline {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "frame read exceeded total deadline",
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// يقرأ إطارًا مؤطَّرًا من تدفّق `Read` مع فرض **مهلة إجمالية للإطار الكامل (`deadline: Instant`)**
/// عبر جميع القراءات المجزَّأة لمنع هجمات التقطير البطيء (Slowloris).
///
/// يتحقق من `version` و `flags` (عبر [`ALLOWED_FLAGS_MASK`]) و `len <= MAX_PAYLOAD` قبل أي تخصيص في `buf`،
/// ويعيد `ErrorKind::TimedOut` مع إفراغ `buf` إذا تجاوز زمن قراءة الترويسة + الحمولة `deadline`.
///
/// **ملاحظة على المقابس الحاجزة (Blocking `TcpStream`):**
/// يجب أيضًا ضبط `set_read_timeout` قصير على المقبس حتى لا يحجب استدعاء `read()` واحد
/// إلى ما لا نهاية قبل عودة التحكم لفحص `deadline`؛ وفي الأنظمة غير المتزامنة استخدم `tokio::time::timeout`.
pub fn read_bounded_frame_with_deadline<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> io::Result<()> {
    read_bounded_frame_inner(buf, |dst| read_exact_until_deadline(reader, dst, deadline))
}

/// نسخة مملوكة اختيارية من [`Frame`] عندما يحتاج المستدعي للاحتفاظ بالحمولة خارج عمر مخزن [`FrameDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFrame {
    pub version: u8,
    pub flags: u8,
    pub payload: Vec<u8>,
}

impl From<Frame<'_>> for OwnedFrame {
    fn from(frame: Frame<'_>) -> Self {
        Self {
            version: frame.version,
            flags: frame.flags,
            payload: frame.payload.to_vec(),
        }
    }
}

/// أخطاء فك التجميع التراكمي للإطارات عبر التدفّقات المجزَّأة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("incremental decoder buffer exceeded configured capacity limit")]
    BufferOverflow,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid reserved flags: 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("payload length {0} exceeds MAX_PAYLOAD ({MAX_PAYLOAD})")]
    PayloadTooLarge(usize),
    #[error("consecutive empty frames exceeded configured limit")]
    EmptyFrameFlood,
    #[error("truncated frame at end of stream")]
    Truncated,
    #[error("decoder is poisoned after a fatal stream error")]
    Poisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    ReadingHeader,
    ReadingPayload { version: u8, flags: u8, len: usize },
    Poisoned,
}

/// آلة حالة تراكمية صفرية النسخ ومحدودة السعة تفك تجميع الإطارات من دفعات مجزَّأة أو ملتصقة
/// (مثل قراءات TCP غير الحاجزة) فوق مخزن متصل `Vec<u8>` ومؤشّر قراءة `read_pos`،
/// مع حالة طرفية مسمّمة (`Poisoned`) تغلق الاتصال بأمان (`Fail-Closed`) فور أي خطأ قاتل في التدفّق.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    read_pos: usize,
    state: DecoderState,
    max_buf: usize,
    consecutive_empty_frames: usize,
    max_consecutive_empty_frames: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    /// ينشئ محلّلًا تراكميًا بسقف تخزين افتراضي يساوي [`DEFAULT_DECODER_MAX_BUF`] (`2 * MAX_FRAME_LEN`)
    /// وسقف إطارات فارغة متتالية يساوي [`DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES`].
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_DECODER_MAX_BUF)
    }

    /// ينشئ محلّلًا تراكميًا بسقف تخزين مخصّص لا يقل عن [`MAX_FRAME_LEN`]،
    /// مع تخصيص مسبق لسعة `max_buf` لعدم إجراء أي تخصيص كومة إضافي في الحالة المستقرة.
    pub fn with_capacity(max_buf: usize) -> Self {
        let max_buf = max_buf.max(MAX_FRAME_LEN);
        Self {
            buf: Vec::with_capacity(max_buf),
            read_pos: 0,
            state: DecoderState::ReadingHeader,
            max_buf,
            consecutive_empty_frames: 0,
            max_consecutive_empty_frames: DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES,
        }
    }

    /// يضبط السقف الأقصى لعدد الإطارات الفارغة (`len == 0`) المتتالية قبل تسميم المحلّل بـ [`DecodeError::EmptyFrameFlood`].
    pub fn with_max_consecutive_empty_frames(mut self, limit: usize) -> Self {
        self.max_consecutive_empty_frames = limit;
        self
    }

    /// يعيد السقف الأقصى الفعلي لمخزن آلة الحالة بالبايتات.
    pub fn max_buf(&self) -> usize {
        self.max_buf
    }

    /// يعيد السقف الأقصى المضبوط لعدد الإطارات الفارغة المتتالية.
    pub fn max_consecutive_empty_frames(&self) -> usize {
        self.max_consecutive_empty_frames
    }

    /// يعيد عدد البايتات المعلّقة غير المستهلكة حاليًا داخل مخزن آلة الحالة.
    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.read_pos)
    }

    /// يعيد `true` إذا دخلت آلة الحالة الحالة الطرفية المسمّمة (`Poisoned`) بعد خطأ تدفّق قاتل.
    pub fn is_poisoned(&self) -> bool {
        self.state == DecoderState::Poisoned
    }

    /// يعيد `true` فقط عندما تكون آلة الحالة عند حدّ إطار نظيف وغير مسمّمة
    /// (في انتظار ترويسة جديدة ولا توجد بايتات غير مستهلكة).
    pub fn is_idle(&self) -> bool {
        self.state == DecoderState::ReadingHeader && self.buffered_len() == 0
    }

    fn poison(&mut self) {
        self.buf.clear();
        self.read_pos = 0;
        self.state = DecoderState::Poisoned;
        self.consecutive_empty_frames = 0;
    }

    fn compact(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        let unread = self.buffered_len();
        if unread == 0 {
            self.buf.clear();
        } else {
            self.buf.copy_within(self.read_pos.., 0);
            self.buf.truncate(unread);
        }
        self.read_pos = 0;
    }

    /// يغلق التدفّق عند نهاية الاتصال (`EOF`) وفق مبدأ الإغلاق الآمن (`Fail-Closed`):
    /// - يعيد `Err(DecodeError::Poisoned)` إذا كانت الآلة مسمّمة مسبقًا.
    /// - يعيد `Ok(())` فقط إذا كانت الآلة خاملة (`is_idle()`).
    /// - وإلا يسمّم الآلة ويفرّغ المخزن ويعيد `Err(DecodeError::Truncated)`.
    pub fn finish(&mut self) -> Result<(), DecodeError> {
        if self.is_poisoned() {
            return Err(DecodeError::Poisoned);
        }
        if self.is_idle() {
            self.buf.clear();
            self.read_pos = 0;
            return Ok(());
        }
        self.poison();
        Err(DecodeError::Truncated)
    }

    /// يغذّي آلة الحالة بدفعة بايتات جديدة مع رفض الحالة المسمّمة أو تجاوز السقف قبل أي توسعة أو ضغط.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), DecodeError> {
        if self.is_poisoned() {
            return Err(DecodeError::Poisoned);
        }
        let unread = self.buffered_len();
        if unread.saturating_add(chunk.len()) > self.max_buf {
            return Err(DecodeError::BufferOverflow);
        }
        if self.read_pos > 0
            && (unread == 0
                || self.buf.len().saturating_add(chunk.len()) > self.max_buf
                || self.read_pos >= self.max_buf / 2)
        {
            self.compact();
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// يستخرج الإطار المكتمل التالي (`Ok(Some(Frame<'_>))`) مستعارًا صفري النسخ مباشرةً من المخزن المتصل،
    /// أو يعيد `Ok(None)` عند الحاجة لمزيد من البايتات.
    ///
    /// عند أي خطأ قاتل في الترويسة (`UnsupportedVersion`، `InvalidFlags`، `PayloadTooLarge`)
    /// أو تجاوز سقف الإطارات الفارغة المتتالية (`EmptyFrameFlood`)، تنتقل الآلة نهائيًا إلى `Poisoned`
    /// وتفشل كل الاستدعاءات اللاحقة بـ [`DecodeError::Poisoned`] لمنع تهريب الإطارات.
    pub fn next_frame(&mut self) -> Result<Option<Frame<'_>>, DecodeError> {
        loop {
            match self.state {
                DecoderState::Poisoned => return Err(DecodeError::Poisoned),
                DecoderState::ReadingHeader => {
                    let Some(raw_hdr) = self
                        .buf
                        .get(self.read_pos..self.read_pos + HEADER_LEN)
                        .and_then(|slice| <[u8; HEADER_LEN]>::try_from(slice).ok())
                    else {
                        return Ok(None);
                    };
                    let hdr = match FrameHeader::parse(raw_hdr) {
                        Ok(hdr) => hdr,
                        Err(err) => {
                            self.poison();
                            return Err(match err {
                                ParseError::UnsupportedVersion(version) => {
                                    DecodeError::UnsupportedVersion(version)
                                }
                                ParseError::InvalidFlags(flags) => DecodeError::InvalidFlags(flags),
                                ParseError::PayloadTooLarge(len) => {
                                    DecodeError::PayloadTooLarge(len)
                                }
                                ParseError::Truncated => DecodeError::Truncated,
                            });
                        }
                    };
                    self.read_pos += HEADER_LEN;
                    self.state = DecoderState::ReadingPayload {
                        version: hdr.version(),
                        flags: hdr.flags(),
                        len: usize::from(hdr.payload_len()),
                    };
                }
                DecoderState::ReadingPayload {
                    version,
                    flags,
                    len,
                } => {
                    if self.buffered_len() < len {
                        return Ok(None);
                    }
                    if len == 0 {
                        self.consecutive_empty_frames =
                            self.consecutive_empty_frames.saturating_add(1);
                        if self.consecutive_empty_frames > self.max_consecutive_empty_frames {
                            self.poison();
                            return Err(DecodeError::EmptyFrameFlood);
                        }
                    } else {
                        self.consecutive_empty_frames = 0;
                    }
                    let start = self.read_pos;
                    let end = start + len;
                    self.read_pos = end;
                    self.state = DecoderState::ReadingHeader;
                    let payload = &self.buf[start..end];
                    return Ok(Some(Frame {
                        version,
                        flags,
                        payload,
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    const IO_TIMEOUT: Duration = Duration::from_millis(500);

    #[test]
    fn parse_and_encode_frame_roundtrip() {
        let encoded = encode_frame(PROTOCOL_VERSION, 0x04, b"ok!").unwrap();
        assert_eq!(encoded, [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!']);

        let mut with_tail = encoded.clone();
        with_tail.push(0xFF);
        let (frame, tail) = parse_frame(&with_tail).unwrap();
        assert_eq!(
            frame,
            Frame {
                version: 1,
                flags: 0x04,
                payload: b"ok!",
            }
        );
        assert_eq!(tail, &[0xFF]);
    }

    #[test]
    fn parse_frame_rejects_truncated_version_and_oversized() {
        assert_eq!(parse_frame(&[]), Err(ParseError::Truncated));
        assert_eq!(parse_frame(&[0x01, 0x00]), Err(ParseError::Truncated));
        assert_eq!(
            parse_frame(&[0x02, 0x00, 0x00, 0x00]),
            Err(ParseError::UnsupportedVersion(2))
        );
        assert_eq!(
            parse_frame(&[0x01, 0x00, 0x04, 0x01]),
            Err(ParseError::PayloadTooLarge(1025))
        );
        assert_eq!(
            parse_frame(&[0x01, 0x00, 0x00, 0x04, b'a', b'b']),
            Err(ParseError::Truncated)
        );
    }

    #[test]
    fn parse_tlv_handles_valid_and_truncated() {
        assert_eq!(
            parse_tlv(&[0x0A, 0x02, 0x11, 0x22, 0xFF]),
            Some((0x0A, &[0x11, 0x22][..], &[0xFF][..]))
        );
        assert_eq!(parse_tlv(&[0x0A, 0x05, 0x11]), None);
        assert_eq!(parse_tlv(&[]), None);
    }

    #[test]
    fn tcp_loopback_framed_io_handles_fragmentation_and_rejects_oversized_without_alloc() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || -> io::Result<()> {
            // اتصال 1: إطار صالح يصل مجزّأً على دفعتين عبر TCP
            let (mut s1, _) = listener.accept()?;
            s1.set_read_timeout(Some(IO_TIMEOUT))?;
            s1.set_write_timeout(Some(IO_TIMEOUT))?;
            let mut buf = Vec::new();
            read_bounded_frame(&mut s1, &mut buf)?;
            let (frame, tail) = parse_frame(&buf).expect("valid framed payload");
            assert!(tail.is_empty());
            assert_eq!(frame.flags, 0x04);
            assert_eq!(frame.payload, b"ok!");
            s1.write_all(b"ACK")?;

            // اتصال 2: ترويسة بطول يتجاوز MAX_PAYLOAD تُرفض قبل أي تخصيص
            let (mut s2, _) = listener.accept()?;
            s2.set_read_timeout(Some(IO_TIMEOUT))?;
            let mut fresh_buf = Vec::new();
            let err = read_bounded_frame(&mut s2, &mut fresh_buf).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(fresh_buf.capacity(), 0);
            Ok(())
        });

        let mut c1 = TcpStream::connect(addr).unwrap();
        c1.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        c1.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        c1.write_all(&[0x01, 0x04]).unwrap();
        c1.write_all(&[0x00, 0x03, b'o', b'k', b'!']).unwrap();
        let mut ack = [0u8; 3];
        c1.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"ACK");

        let mut c2 = TcpStream::connect(addr).unwrap();
        c2.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        c2.write_all(&[0x01, 0x00, 0x08, 0x00]).unwrap();
        drop(c2);

        server.join().expect("server thread panicked").unwrap();
    }

    #[test]
    fn read_bounded_frame_clears_buffer_on_mid_frame_unexpected_eof() {
        // ترويسة صالحة تعلن طول 5 بايت لكن التدفّق ينقطع بعد بايتين فقط
        let mut truncated_stream = io::Cursor::new(&[0x01, 0x02, 0x00, 0x05, b'a', b'b'][..]);
        let mut buf = vec![0xDE, 0xAD];
        let err = read_bounded_frame(&mut truncated_stream, &mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        assert!(buf.is_empty());
    }

    #[test]
    fn frame_decoder_handles_fragmentation_coalescing_and_bounds() {
        let f1 = encode_frame(PROTOCOL_VERSION, 0x01, b"hi").unwrap();
        let f2 = encode_frame(PROTOCOL_VERSION, 0x02, b"bye").unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&f1);
        wire.extend_from_slice(&f2);

        let mut dec = FrameDecoder::new();
        let mut decoded = Vec::new();

        // تغذية مجزّأة بايتًا تلو الآخر حتى منتصف الإطار الأول
        for &b in &wire[..5] {
            dec.push(&[b]).unwrap();
            if let Some(frame) = dec.next_frame().unwrap() {
                decoded.push(OwnedFrame::from(frame));
            }
        }
        assert!(decoded.is_empty());

        // تغذية الباقي دفعة واحدة (يكمل الإطار الأول ويحمل الإطار الثاني ملتصقًا)
        dec.push(&wire[5..]).unwrap();
        while let Some(frame) = dec.next_frame().unwrap() {
            decoded.push(OwnedFrame::from(frame));
        }
        assert_eq!(dec.buffered_len(), 0);
        assert_eq!(
            decoded,
            vec![
                OwnedFrame {
                    version: 1,
                    flags: 0x01,
                    payload: b"hi".to_vec(),
                },
                OwnedFrame {
                    version: 1,
                    flags: 0x02,
                    payload: b"bye".to_vec(),
                },
            ]
        );

        // رفض تجاوز سقف المخزن الافتراضي (2 * MAX_FRAME_LEN) قبل التخصيص دون تسميم الآلة
        let oversized_chunk = vec![0u8; DEFAULT_DECODER_MAX_BUF + 1];
        assert_eq!(dec.push(&oversized_chunk), Err(DecodeError::BufferOverflow));
        assert_eq!(dec.buffered_len(), 0);
        assert!(!dec.is_poisoned());
        assert!(dec.is_idle());

        // رفض إصدار غير مدعوم وتسميم الآلة لمنع تهريب بايتات الحمولة اللاحقة
        let mut bad_ver = FrameDecoder::new();
        bad_ver.push(&[0x09, 0x00, 0x00, 0x00, 0xAA]).unwrap();
        assert_eq!(
            bad_ver.next_frame(),
            Err(DecodeError::UnsupportedVersion(9))
        );
        assert_eq!(bad_ver.buffered_len(), 0);
        assert!(bad_ver.is_poisoned());
        assert!(!bad_ver.is_idle());
        assert_eq!(bad_ver.push(&f1), Err(DecodeError::Poisoned));
        assert_eq!(bad_ver.next_frame(), Err(DecodeError::Poisoned));
        assert_eq!(bad_ver.finish(), Err(DecodeError::Poisoned));

        let mut too_big = FrameDecoder::new();
        too_big.push(&[0x01, 0x00, 0x04, 0x01, 0xBB]).unwrap();
        assert_eq!(
            too_big.next_frame(),
            Err(DecodeError::PayloadTooLarge(1025))
        );
        assert_eq!(too_big.buffered_len(), 0);
        assert!(too_big.is_poisoned());
        assert!(!too_big.is_idle());
        assert_eq!(too_big.push(&f1), Err(DecodeError::Poisoned));
        assert_eq!(too_big.next_frame(), Err(DecodeError::Poisoned));
        assert_eq!(too_big.finish(), Err(DecodeError::Poisoned));
    }

    #[test]
    fn frame_decoder_accepts_two_coalesced_frames_exceeding_single_max_frame_len() {
        let p1 = vec![0xAAu8; usize::from(MAX_PAYLOAD)];
        let p2 = vec![0xBBu8; usize::from(MAX_PAYLOAD)];
        let f1 = encode_frame(PROTOCOL_VERSION, 0x01, &p1).unwrap();
        let f2 = encode_frame(PROTOCOL_VERSION, 0x02, &p2).unwrap();

        let mut coalesced = Vec::with_capacity(f1.len() + f2.len());
        coalesced.extend_from_slice(&f1);
        coalesced.extend_from_slice(&f2);
        assert!(coalesced.len() > MAX_FRAME_LEN);
        assert_eq!(coalesced.len(), DEFAULT_DECODER_MAX_BUF);

        let mut dec = FrameDecoder::new();
        dec.push(&coalesced).unwrap();
        {
            let first = dec.next_frame().unwrap().expect("first frame");
            assert_eq!(first.payload, p1.as_slice());
        }
        {
            let second = dec.next_frame().unwrap().expect("second frame");
            assert_eq!(second.payload, p2.as_slice());
        }
        assert!(dec.next_frame().unwrap().is_none());
        assert_eq!(dec.buffered_len(), 0);

        // with_capacity يرفع أي قيمة أصغر من MAX_FRAME_LEN إلى MAX_FRAME_LEN تلقائيًا
        let clamped = FrameDecoder::with_capacity(16);
        assert_eq!(clamped.max_buf(), MAX_FRAME_LEN);
    }

    #[test]
    fn quic_varint_canonical_roundtrip_and_non_minimal_rejection() {
        let boundary_values = [
            (0u64, 1usize),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (QUIC_VARINT_MAX, 8),
        ];

        for (val, expected_len) in boundary_values {
            let encoded = encode_quic_varint(val).unwrap();
            let copied = encoded;
            assert_eq!(copied.len(), expected_len);
            assert!(!copied.is_empty());
            let mut wire = encoded.to_vec();
            wire.push(0xEE);
            let (decoded, rest) = decode_quic_varint(&wire).unwrap();
            assert_eq!(decoded, val);
            assert_eq!(rest, &[0xEE]);
        }

        // رفض القيم الأكبر من 2^62 - 1
        assert_eq!(
            encode_quic_varint(QUIC_VARINT_MAX + 1),
            Err(QuicVarintError::ValueOutOfRange)
        );

        // رفض الترميزات غير الدنيا (Non-Canonical) لكل عرض
        assert_eq!(
            decode_quic_varint(&[0x40, 0x00]),
            Err(QuicVarintError::NonCanonical)
        );
        assert_eq!(
            decode_quic_varint(&[0x40, 0x3F]),
            Err(QuicVarintError::NonCanonical)
        );
        assert_eq!(
            decode_quic_varint(&[0x80, 0x00, 0x3F, 0xFF]),
            Err(QuicVarintError::NonCanonical)
        );
        assert_eq!(
            decode_quic_varint(&[0xC0, 0x00, 0x00, 0x00, 0x3F, 0xFF, 0xFF, 0xFF]),
            Err(QuicVarintError::NonCanonical)
        );

        // رفض المدخلات المقطوعة
        assert_eq!(decode_quic_varint(&[]), Err(QuicVarintError::Truncated));
        assert_eq!(decode_quic_varint(&[0x40]), Err(QuicVarintError::Truncated));
        assert_eq!(
            decode_quic_varint(&[0x80, 0x01, 0x02]),
            Err(QuicVarintError::Truncated)
        );
    }

    #[test]
    fn read_bounded_frame_with_deadline_succeeds_and_enforces_total_deadline() {
        struct SlowTrickleReader<'a> {
            data: &'a [u8],
            pos: usize,
            delay_per_byte: Duration,
        }

        impl Read for SlowTrickleReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                if !self.delay_per_byte.is_zero() {
                    thread::sleep(self.delay_per_byte);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }

        let wire = encode_frame(PROTOCOL_VERSION, 0x07, b"fast").unwrap();

        // 1) ينجح عند القراءة ضمن المهلة الإجمالية
        let mut fast_reader = SlowTrickleReader {
            data: &wire,
            pos: 0,
            delay_per_byte: Duration::ZERO,
        };
        let mut buf = Vec::new();
        read_bounded_frame_with_deadline(
            &mut fast_reader,
            &mut buf,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let (frame, tail) = parse_frame(&buf).unwrap();
        assert!(tail.is_empty());
        assert_eq!(frame.flags, 0x07);
        assert_eq!(frame.payload, b"fast");

        // 2) يرفض فورًا إذا كانت المهلة قد انقضت مسبقًا دون تخصيص
        let mut expired_reader = io::Cursor::new(&wire);
        let mut fresh_buf = Vec::new();
        let err = read_bounded_frame_with_deadline(
            &mut expired_reader,
            &mut fresh_buf,
            Instant::now() - Duration::from_millis(1),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert_eq!(fresh_buf.capacity(), 0);

        // 3) قارئ بطيء (Slowloris) يقطّر بايتًا واحدًا في كل مرة يتجاوز المهلة الإجمالية وسط الحمولة ويفرّغ buf
        let mut slow_reader = SlowTrickleReader {
            data: &wire,
            pos: 0,
            delay_per_byte: Duration::from_millis(10),
        };
        let mut partial_buf = vec![0xAA];
        let err = read_bounded_frame_with_deadline(
            &mut slow_reader,
            &mut partial_buf,
            Instant::now() + Duration::from_millis(55),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(partial_buf.is_empty());
    }

    #[test]
    fn bounded_frame_readers_clear_stale_buffer_on_all_header_errors() {
        let cases: [(&[u8], ErrorKind); 3] = [
            // 1) ترويسة مقطوعة قبل إتمام 4 بايتات
            (&[0x01, 0x00], ErrorKind::UnexpectedEof),
            // 2) إصدار بروتوكول غير مدعوم
            (&[0x09, 0x00, 0x00, 0x00], ErrorKind::InvalidData),
            // 3) طول حمولة يتجاوز MAX_PAYLOAD (1025)
            (&[0x01, 0x00, 0x04, 0x01], ErrorKind::InvalidData),
        ];

        for (wire, expected_kind) in cases {
            let mut buf = b"stale-previous-frame".to_vec();
            let err = read_bounded_frame(&mut io::Cursor::new(wire), &mut buf).unwrap_err();
            assert_eq!(err.kind(), expected_kind);
            assert!(buf.is_empty());

            let mut buf_deadline = b"stale-previous-frame".to_vec();
            let err = read_bounded_frame_with_deadline(
                &mut io::Cursor::new(wire),
                &mut buf_deadline,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap_err();
            assert_eq!(err.kind(), expected_kind);
            assert!(buf_deadline.is_empty());
        }
    }

    #[test]
    fn frame_decoder_decodes_many_coalesced_small_frames_in_large_buffer() {
        const FRAME_COUNT: usize = 4_096;
        let mut wire = Vec::with_capacity(FRAME_COUNT * (HEADER_LEN + 2));
        for i in 0..FRAME_COUNT {
            let flags = (i as u8) & ALLOWED_FLAGS_MASK;
            let payload = (i as u16).to_be_bytes();
            wire.extend_from_slice(&encode_frame(PROTOCOL_VERSION, flags, &payload).unwrap());
        }

        let mut dec = FrameDecoder::with_capacity(wire.len() + MAX_FRAME_LEN);
        dec.push(&wire).unwrap();
        assert_eq!(dec.buffered_len(), wire.len());

        for i in 0..FRAME_COUNT {
            let frame = dec.next_frame().unwrap().expect("coalesced frame");
            assert_eq!(frame.version, PROTOCOL_VERSION);
            assert_eq!(frame.flags, (i as u8) & ALLOWED_FLAGS_MASK);
            assert_eq!(frame.payload, (i as u16).to_be_bytes());
        }
        assert!(dec.next_frame().unwrap().is_none());
        assert_eq!(dec.buffered_len(), 0);

        // التأكد من تسميم المحلّل بالكامل عند حدوث خطأ بعد إطارات صالحة ملتصقة
        let mut mixed = encode_frame(PROTOCOL_VERSION, 0x01, b"ok").unwrap();
        mixed.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, 0xAA, 0xBB]);
        dec.push(&mixed).unwrap();
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(Frame {
                version: PROTOCOL_VERSION,
                flags: 0x01,
                payload: b"ok",
            })
        );
        assert_eq!(dec.next_frame(), Err(DecodeError::UnsupportedVersion(0xFF)));
        assert_eq!(dec.buffered_len(), 0);
        assert!(dec.is_poisoned());
        assert!(!dec.is_idle());
        assert_eq!(dec.next_frame(), Err(DecodeError::Poisoned));

        let mut dec_oversized = FrameDecoder::new();
        let mut oversized_tail = encode_frame(PROTOCOL_VERSION, 0x02, b"ok").unwrap();
        oversized_tail.extend_from_slice(&[PROTOCOL_VERSION, 0x00, 0x04, 0x01, 0xCC]);
        dec_oversized.push(&oversized_tail).unwrap();
        assert_eq!(
            dec_oversized.next_frame().unwrap(),
            Some(Frame {
                version: PROTOCOL_VERSION,
                flags: 0x02,
                payload: b"ok",
            })
        );
        assert_eq!(
            dec_oversized.next_frame(),
            Err(DecodeError::PayloadTooLarge(1025))
        );
        assert_eq!(dec_oversized.buffered_len(), 0);
        assert!(dec_oversized.is_poisoned());
        assert!(!dec_oversized.is_idle());
        assert_eq!(dec_oversized.push(&[0x01]), Err(DecodeError::Poisoned));
    }

    #[test]
    fn frame_decoder_finish_accepts_clean_eof_and_poisons_on_truncation() {
        // 1) نهاية تدفّق نظيفة على محلّل خامل جديد
        let mut dec = FrameDecoder::new();
        assert!(dec.is_idle());
        assert!(!dec.is_poisoned());
        assert_eq!(dec.finish(), Ok(()));
        assert!(dec.is_idle());
        assert_eq!(dec.buffered_len(), 0);

        // 2) نهاية تدفّق نظيفة بعد إطار مكتمل غير فارغ ثم إطار صفري الطول (len == 0)
        let full = encode_frame(PROTOCOL_VERSION, 0x01, b"ok").unwrap();
        let empty = encode_frame(PROTOCOL_VERSION, 0x02, b"").unwrap();
        dec.push(&full).unwrap();
        assert!(!dec.is_idle());
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(Frame {
                version: PROTOCOL_VERSION,
                flags: 0x01,
                payload: b"ok",
            })
        );
        assert!(dec.is_idle());
        assert_eq!(dec.finish(), Ok(()));

        dec.push(&empty).unwrap();
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(Frame {
                version: PROTOCOL_VERSION,
                flags: 0x02,
                payload: b"",
            })
        );
        assert!(dec.is_idle());
        assert_eq!(dec.finish(), Ok(()));

        // 3) نهاية تدفّق وسط الترويسة (بايتان فقط من أصل 4) -> Truncated ثم Poisoned
        let mut mid_hdr = FrameDecoder::new();
        mid_hdr.push(&[PROTOCOL_VERSION, 0x00]).unwrap();
        assert_eq!(mid_hdr.next_frame(), Ok(None));
        assert_eq!(mid_hdr.buffered_len(), 2);
        assert!(!mid_hdr.is_idle());
        assert_eq!(mid_hdr.finish(), Err(DecodeError::Truncated));
        assert!(mid_hdr.is_poisoned());
        assert!(!mid_hdr.is_idle());
        assert_eq!(mid_hdr.buffered_len(), 0);
        assert_eq!(mid_hdr.finish(), Err(DecodeError::Poisoned));
        assert_eq!(mid_hdr.push(&full), Err(DecodeError::Poisoned));
        assert_eq!(mid_hdr.next_frame(), Err(DecodeError::Poisoned));

        // 4) نهاية تدفّق فور سحب الترويسة: buffered_len() == 0 لكن الآلة تنتظر 4 بايتات حمولة
        let mut after_hdr = FrameDecoder::new();
        after_hdr
            .push(&[PROTOCOL_VERSION, 0x05, 0x00, 0x04])
            .unwrap();
        assert_eq!(after_hdr.next_frame(), Ok(None));
        assert_eq!(after_hdr.buffered_len(), 0);
        assert!(!after_hdr.is_idle());
        assert_eq!(after_hdr.finish(), Err(DecodeError::Truncated));
        assert!(after_hdr.is_poisoned());
        assert!(!after_hdr.is_idle());
        assert_eq!(after_hdr.buffered_len(), 0);
        assert_eq!(after_hdr.finish(), Err(DecodeError::Poisoned));

        // 5) نهاية تدفّق وسط الحمولة (ترويسة تطلب 4 بايتات ووصل بايتان فقط)
        let mut mid_payload = FrameDecoder::new();
        mid_payload
            .push(&[PROTOCOL_VERSION, 0x05, 0x00, 0x04, b'a', b'b'])
            .unwrap();
        assert_eq!(mid_payload.next_frame(), Ok(None));
        assert_eq!(mid_payload.buffered_len(), 2);
        assert!(!mid_payload.is_idle());
        assert_eq!(mid_payload.finish(), Err(DecodeError::Truncated));
        assert!(mid_payload.is_poisoned());
        assert!(!mid_payload.is_idle());
        assert_eq!(mid_payload.buffered_len(), 0);
        assert_eq!(mid_payload.next_frame(), Err(DecodeError::Poisoned));

        // 6) تنسيق رسالة العرض Display لأخطاء البتر والتسمّم
        assert_eq!(
            DecodeError::Truncated.to_string(),
            "truncated frame at end of stream"
        );
        assert_eq!(
            DecodeError::Poisoned.to_string(),
            "decoder is poisoned after a fatal stream error"
        );
    }

    #[test]
    fn reserved_flags_are_rejected_across_all_framing_entry_points() {
        for bad_flags in [0x10u8, 0x20, 0x80, 0xF0, 0xFF] {
            assert_eq!(
                encode_frame(PROTOCOL_VERSION, bad_flags, b"hi"),
                Err(ParseError::InvalidFlags(bad_flags))
            );
            let wire = [PROTOCOL_VERSION, bad_flags, 0x00, 0x02, b'h', b'i'];
            assert_eq!(parse_frame(&wire), Err(ParseError::InvalidFlags(bad_flags)));

            let mut buf = Vec::new();
            let err = read_bounded_frame(&mut io::Cursor::new(&wire), &mut buf).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(buf.capacity(), 0);

            let mut buf_deadline = Vec::new();
            let err = read_bounded_frame_with_deadline(
                &mut io::Cursor::new(&wire),
                &mut buf_deadline,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(buf_deadline.capacity(), 0);

            let mut dec = FrameDecoder::new();
            dec.push(&wire).unwrap();
            assert_eq!(dec.next_frame(), Err(DecodeError::InvalidFlags(bad_flags)));
            assert!(dec.is_poisoned());
            assert!(!dec.is_idle());
            assert_eq!(dec.buffered_len(), 0);
            assert_eq!(dec.push(&[PROTOCOL_VERSION]), Err(DecodeError::Poisoned));
            assert_eq!(dec.next_frame(), Err(DecodeError::Poisoned));
            assert_eq!(dec.finish(), Err(DecodeError::Poisoned));
        }
    }

    #[test]
    fn frame_decoder_caps_consecutive_empty_frames_and_resets_on_non_empty() {
        let empty = encode_frame(PROTOCOL_VERSION, 0x00, b"").unwrap();
        let non_empty = encode_frame(PROTOCOL_VERSION, 0x01, b"x").unwrap();

        let mut dec = FrameDecoder::new();
        assert_eq!(
            dec.max_consecutive_empty_frames(),
            DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES
        );

        // إرسال الحد الأقصى المسموح به (8) إطارات فارغة متتالية ينجح
        for _ in 0..DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES {
            dec.push(&empty).unwrap();
            let frame = dec.next_frame().unwrap().expect("allowed empty frame");
            assert!(frame.payload.is_empty());
        }
        assert!(!dec.is_poisoned());

        // إطار غير فارغ واحد يعيد ضبط العدّاد إلى الصفر
        dec.push(&non_empty).unwrap();
        let frame = dec.next_frame().unwrap().expect("non-empty resets counter");
        assert_eq!(frame.payload, b"x");

        // بعد إعادة الضبط، يمكن قبول 8 إطارات فارغة جديدة ثم يتسمّم عند التاسع
        for _ in 0..DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES {
            dec.push(&empty).unwrap();
            let frame = dec.next_frame().unwrap().expect("allowed after reset");
            assert!(frame.payload.is_empty());
        }
        dec.push(&empty).unwrap();
        assert_eq!(dec.next_frame(), Err(DecodeError::EmptyFrameFlood));
        assert!(dec.is_poisoned());
        assert!(!dec.is_idle());
        assert_eq!(dec.buffered_len(), 0);
        assert_eq!(dec.push(&non_empty), Err(DecodeError::Poisoned));
        assert_eq!(dec.next_frame(), Err(DecodeError::Poisoned));
        assert_eq!(dec.finish(), Err(DecodeError::Poisoned));

        // حد مخصّص (0 يرفض أول إطار فارغ مباشرة)
        let mut strict = FrameDecoder::new().with_max_consecutive_empty_frames(0);
        strict.push(&empty).unwrap();
        assert_eq!(strict.next_frame(), Err(DecodeError::EmptyFrameFlood));
        assert!(strict.is_poisoned());
    }

    #[test]
    fn read_bounded_frame_with_deadline_accepts_final_read_crossing_deadline() {
        // قارئ يُسلّم الترويسة فورًا ثم ينام قليلاً ليتجاوز deadline قبل إعادة آخر بايتات الحمولة كاملة
        struct BoundaryCompletionReader<'a> {
            data: &'a [u8],
            pos: usize,
            final_delay: Duration,
        }

        impl Read for BoundaryCompletionReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(self.data.len() - self.pos);
                let completes_stream = self.pos + n == self.data.len();
                if completes_stream {
                    thread::sleep(self.final_delay);
                }
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let wire = encode_frame(PROTOCOL_VERSION, 0x03, b"done").unwrap();
        let mut reader = BoundaryCompletionReader {
            data: &wire,
            pos: 0,
            final_delay: Duration::from_millis(25),
        };
        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(10);
        read_bounded_frame_with_deadline(&mut reader, &mut buf, deadline)
            .expect("completed final read must not be dropped when clock crosses deadline");
        let (frame, tail) = parse_frame(&buf).unwrap();
        assert!(tail.is_empty());
        assert_eq!(frame.flags, 0x03);
        assert_eq!(frame.payload, b"done");
    }

    #[test]
    fn frame_decoder_compacts_contiguous_buffer_without_growing_past_max_buf() {
        let mut dec = FrameDecoder::with_capacity(MAX_FRAME_LEN);
        let initial_cap = dec.buf.capacity();
        let payload = [0x5Au8; 256];
        let frame_wire = encode_frame(PROTOCOL_VERSION, 0x0A, &payload).unwrap();

        // تمرير إطارات متعددة تتجاوز سعة المخزن بمرات عديدة لإجبار الضغط المتكرر
        for _ in 0..32 {
            dec.push(&frame_wire[..7]).unwrap();
            assert_eq!(dec.next_frame().unwrap(), None);
            dec.push(&frame_wire[7..]).unwrap();
            let frame = dec.next_frame().unwrap().expect("decoded frame");
            assert_eq!(frame.flags, 0x0A);
            assert_eq!(frame.payload, &payload);
        }
        assert_eq!(dec.buf.capacity(), initial_cap);
        assert_eq!(dec.finish(), Ok(()));
    }

    #[test]
    fn frame_header_validates_and_roundtrips_wire_bytes() {
        let hdr = FrameHeader::new(PROTOCOL_VERSION, 0x0A, usize::from(MAX_PAYLOAD)).unwrap();
        assert_eq!(hdr.version(), PROTOCOL_VERSION);
        assert_eq!(hdr.flags(), 0x0A);
        assert_eq!(hdr.payload_len(), MAX_PAYLOAD);

        let wire = hdr.to_bytes();
        assert_eq!(wire, [PROTOCOL_VERSION, 0x0A, 0x04, 0x00]);
        assert_eq!(FrameHeader::parse(wire), Ok(hdr));

        assert_eq!(
            FrameHeader::parse([0x02, 0x00, 0x00, 0x00]),
            Err(ParseError::UnsupportedVersion(2))
        );
        assert_eq!(
            FrameHeader::parse([PROTOCOL_VERSION, 0x10, 0x00, 0x00]),
            Err(ParseError::InvalidFlags(0x10))
        );
        assert_eq!(
            FrameHeader::new(PROTOCOL_VERSION, 0x00, usize::from(MAX_PAYLOAD) + 1),
            Err(ParseError::PayloadTooLarge(usize::from(MAX_PAYLOAD) + 1))
        );
    }
}
