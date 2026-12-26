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

/// السقف الأعلى الصارم المسموح به لسعة مخزن [`FrameDecoder`] (64 KiB) لمنع تخصيصات OOM غير المحصورة.
pub const MAX_DECODER_MAX_BUF: usize = 64 * 1024;

/// أقصى قيمة صالحة في ترميز `QUIC Varint` ذي 62 بتًا وفق RFC 9000 القسم 16 (`2^62 - 1`).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

/// أخطاء ترميز وفك ترميز `QUIC Varint` (صيغة RFC 9000 §16) دون أي `panic!`.
///
/// ملاحظة معيارية: يسمح **RFC 9000 القسم 16** صراحةً بالترميزات غير الدنيا في العموم
/// (مثل ترميز القيمة `37` في بايتين كـ `0x4025` بدل `0x25`)؛ بينما يشترط استثناءً صريحًا
/// لـ **حقل نوع الإطار (`Frame Type`)** أن يكون بأقصر تمثيل ممكن، وهو ما يفرضه
/// [`decode_quic_frame_type`] بإرجاع [`QuicVarintError::NonCanonical`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuicVarintError {
    #[error("truncated QUIC varint")]
    Truncated,
    #[error(
        "non-minimal (non-canonical) QUIC varint encoding where RFC 9000 requires minimal form"
    )]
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

/// يفك ترميز `QUIC Varint` صفري النسخ وفق **RFC 9000 §16** (`Big-Endian`)، ويقبل الترميزات
/// غير الدنيا للأعداد العامة (مثل `[0x40, 0x25]` للقيمة `37`). لنوع الإطار استخدم [`decode_quic_frame_type`].
pub fn decode_quic_varint(input: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> {
    let &first = input.first().ok_or(QuicVarintError::Truncated)?;
    let width = 1usize << (first >> 6);
    let (raw, rest) = input
        .split_at_checked(width)
        .ok_or(QuicVarintError::Truncated)?;
    let mut value = u64::from(raw[0] & 0x3F);
    for &b in &raw[1..] {
        value = (value << 8) | u64::from(b);
    }
    Ok((value, rest))
}

/// يفك ترميز حقل نوع الإطار في QUIC (`RFC 9000 §12.4`) ويرفض الترميزات غير الدنيا بـ [`QuicVarintError::NonCanonical`].
pub fn decode_quic_frame_type(input: &[u8]) -> Result<(u64, &[u8]), QuicVarintError> {
    let &first = input.first().ok_or(QuicVarintError::Truncated)?;
    let min_for_width = [0u64, 0x40, 0x4000, 0x4000_0000][usize::from(first >> 6)];
    let (value, rest) = decode_quic_varint(input)?;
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
    #[error("requested decoder capacity {requested} exceeds MAX_DECODER_MAX_BUF ({max})")]
    CapacityLimitExceeded { requested: usize, max: usize },
    #[error("decoder buffer reservation failed due to memory exhaustion")]
    AllocationFailed,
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
        Self::try_with_capacity(DEFAULT_DECODER_MAX_BUF).unwrap_or_else(|_| Self {
            buf: Vec::new(),
            read_pos: 0,
            state: DecoderState::ReadingHeader,
            max_buf: DEFAULT_DECODER_MAX_BUF,
            consecutive_empty_frames: 0,
            max_consecutive_empty_frames: DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES,
        })
    }

    /// ينشئ محلّلًا تراكميًا بسقف تخزين مخصّص محصور ضمن `[MAX_FRAME_LEN, MAX_DECODER_MAX_BUF]`،
    /// مع حجز مسبق قابل للفشل (`Vec::try_reserve_exact`) يمنع إنهاء العملية عند نفاد الذاكرة
    /// أو تمرير سعات مفرطة.
    pub fn try_with_capacity(max_buf: usize) -> Result<Self, DecodeError> {
        if max_buf > MAX_DECODER_MAX_BUF {
            return Err(DecodeError::CapacityLimitExceeded {
                requested: max_buf,
                max: MAX_DECODER_MAX_BUF,
            });
        }
        let max_buf = max_buf.max(MAX_FRAME_LEN);
        let mut buf = Vec::new();
        buf.try_reserve_exact(max_buf)
            .map_err(|_| DecodeError::AllocationFailed)?;
        Ok(Self {
            buf,
            read_pos: 0,
            state: DecoderState::ReadingHeader,
            max_buf,
            consecutive_empty_frames: 0,
            max_consecutive_empty_frames: DEFAULT_MAX_CONSECUTIVE_EMPTY_FRAMES,
        })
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
#[path = "framing_tests.rs"]
mod tests;
