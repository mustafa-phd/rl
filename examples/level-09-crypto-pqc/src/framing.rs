//! الدرس 9.1: تحليل البروتوكولات الثنائية الصفري النسخ وتأطير تدفّق TCP بحدود صارمة.

use std::borrow::Borrow;
use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read};
use std::ops::Deref;
use std::time::Instant;

/// إصدار البروتوكول المدعوم في الترويسة.
pub const PROTOCOL_VERSION: u8 = 1;

/// طول الترويسة الثابت بالبايت: `[version: u8][flags: u8][len: u16 big-endian]`.
pub const HEADER_LEN: usize = 4;

/// السقف الأمني الأقصى لطول الحمولة لمنع استنزاف الذاكرة (OOM DoS).
pub const MAX_PAYLOAD: u16 = 1024;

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
    #[error("payload length {0} exceeds MAX_PAYLOAD ({MAX_PAYLOAD})")]
    PayloadTooLarge(usize),
}

/// يحلّل إطارًا ثنائيًا صفري النسخ من شريحة بايتات ويرجع `(Frame, remaining_bytes)`.
///
/// يعتمد على `split_at_checked` و `u16::from_be_bytes` بحيث لا يسبّب `panic!` أبدًا
/// مهما كانت المدخلات مشوّهة أو مقطوعة.
///
/// **ملاحظة أمنية (فيضان الإطارات الفارغة — Empty Frame Flood):**
/// الإطار ذو الطول `len == 0` (مثل إطارات `Ping`/`Keepalive`) يُعدّ صالحًا بنيويًا ضمن `len <= MAX_PAYLOAD`،
/// لكن إغراق الاتصال بملايين الإطارات الفارغة ذات 4 بايتات يستنزف المعالج وحلقة الأحداث.
/// يجب تخفيف هذا الخطر على طبقة الجلسة عبر سقف لمعدل الإطارات لكل اتصال (`MAX_FRAMES_PER_SEC`).
pub fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), ParseError> {
    let (hdr, rest) = input
        .split_at_checked(HEADER_LEN)
        .ok_or(ParseError::Truncated)?;
    let version = hdr[0];
    if version != PROTOCOL_VERSION {
        return Err(ParseError::UnsupportedVersion(version));
    }
    let flags = hdr[1];
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        return Err(ParseError::PayloadTooLarge(usize::from(len)));
    }
    let (payload, tail) = rest
        .split_at_checked(usize::from(len))
        .ok_or(ParseError::Truncated)?;

    Ok((
        Frame {
            version,
            flags,
            payload,
        },
        tail,
    ))
}

/// يرمّز إطارًا ثنائيًا صالحًا بترتيب Big-Endian بعد التحقق من الإصدار وسقف الحمولة.
pub fn encode_frame(version: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>, ParseError> {
    if version != PROTOCOL_VERSION {
        return Err(ParseError::UnsupportedVersion(version));
    }
    if payload.len() > usize::from(MAX_PAYLOAD) {
        return Err(ParseError::PayloadTooLarge(payload.len()));
    }
    let len_be = (payload.len() as u16).to_be_bytes();
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.push(version);
    out.push(flags);
    out.extend_from_slice(&len_be);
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
    buf.clear();

    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr)?;

    if hdr[0] != PROTOCOL_VERSION {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unsupported protocol version: {}", hdr[0]),
        ));
    }

    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "payload exceeds MAX_PAYLOAD",
        ));
    }

    buf.reserve(HEADER_LEN + usize::from(len));
    buf.extend_from_slice(&hdr);
    buf.resize(HEADER_LEN + usize::from(len), 0);
    if let Err(err) = reader.read_exact(&mut buf[HEADER_LEN..]) {
        buf.clear();
        return Err(err);
    }
    Ok(())
}

/// يقرأ كامل الشريحة `dst` من `reader` مع التحقق من عدم تجاوز المهلة الإجمالية `deadline`
/// عبر جميع استدعاءات `read()` المتتالية (مقاومة لهجمات التقطير البطيء Slowloris).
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
                if Instant::now() > deadline {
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
/// يتحقق من `version` و `len <= MAX_PAYLOAD` قبل أي تخصيص في `buf`، ويعيد
/// `ErrorKind::TimedOut` مع إفراغ `buf` إذا تجاوز زمن قراءة الترويسة + الحمولة `deadline`.
///
/// **ملاحظة على المقابس الحاجزة (Blocking `TcpStream`):**
/// يجب أيضًا ضبط `set_read_timeout` قصير على المقبس حتى لا يحجب استدعاء `read()` واحد
/// إلى ما لا نهاية قبل عودة التحكم لفحص `deadline`؛ وفي الأنظمة غير المتزامنة استخدم `tokio::time::timeout`.
pub fn read_bounded_frame_with_deadline<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> io::Result<()> {
    buf.clear();

    let mut hdr = [0u8; HEADER_LEN];
    read_exact_until_deadline(reader, &mut hdr, deadline)?;

    if hdr[0] != PROTOCOL_VERSION {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unsupported protocol version: {}", hdr[0]),
        ));
    }

    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "payload exceeds MAX_PAYLOAD",
        ));
    }

    buf.reserve(HEADER_LEN + usize::from(len));
    buf.extend_from_slice(&hdr);
    buf.resize(HEADER_LEN + usize::from(len), 0);
    if let Err(err) = read_exact_until_deadline(reader, &mut buf[HEADER_LEN..], deadline) {
        buf.clear();
        return Err(err);
    }
    Ok(())
}

/// إطار مملوك مستخرج من آلة الحالة التراكمية [`FrameDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedFrame {
    pub version: u8,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// أخطاء فك التجميع التراكمي للإطارات عبر التدفّقات المجزَّأة.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("incremental decoder buffer exceeded configured capacity limit")]
    BufferOverflow,
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("payload length {0} exceeds MAX_PAYLOAD ({MAX_PAYLOAD})")]
    PayloadTooLarge(usize),
    #[error("truncated frame at end of stream")]
    Truncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    ReadingHeader,
    ReadingPayload { version: u8, flags: u8, len: usize },
}

/// آلة حالة تراكمية محدودة السعة تفك تجميع الإطارات من دفعات مجزَّأة أو ملتصقة
/// (مثل قراءات TCP غير الحاجزة) مع احترام سقف `MAX_PAYLOAD` و `MAX_FRAME_LEN`.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: VecDeque<u8>,
    state: DecoderState,
    max_buf: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    /// ينشئ محلّلًا تراكميًا بسقف تخزين افتراضي يساوي [`DEFAULT_DECODER_MAX_BUF`] (`2 * MAX_FRAME_LEN`)
    /// ليستوعب إطارات TCP الملتصقة دون أخطاء فيضان كاذبة.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_DECODER_MAX_BUF)
    }

    /// ينشئ محلّلًا تراكميًا بسقف تخزين مخصّص لا يقل عن [`MAX_FRAME_LEN`]
    /// لضمان القدرة الدائمة على فك ترميز إطار صالح كامل واحد على الأقل.
    pub fn with_capacity(max_buf: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            state: DecoderState::ReadingHeader,
            max_buf: max_buf.max(MAX_FRAME_LEN),
        }
    }

    /// يعيد السقف الأقصى الفعلي لمخزن آلة الحالة بالبايتات.
    pub fn max_buf(&self) -> usize {
        self.max_buf
    }

    /// يعيد عدد البايتات المعلّقة حاليًا داخل مخزن آلة الحالة.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// يعيد `true` فقط عندما تكون آلة الحالة عند حدّ إطار نظيف (في انتظار ترويسة جديدة
    /// ومخزنها فارغ تمامًا دون أي بايتات أو ترويسة مسحوبة معلّقة).
    pub fn is_idle(&self) -> bool {
        self.state == DecoderState::ReadingHeader && self.buf.is_empty()
    }

    /// يغلق التدفّق عند نهاية الاتصال (`EOF`) وفق مبدأ الإغلاق الآمن (`Fail-Closed`):
    /// يعيد `Ok(())` فقط إذا كانت آلة الحالة خاملة (`is_idle()`), وإلا يفرّغ المخزن
    /// ويعيد ضبط الحالة إلى `ReadingHeader` ويرفض التدفّق بـ [`DecodeError::Truncated`].
    pub fn finish(&mut self) -> Result<(), DecodeError> {
        if self.is_idle() {
            return Ok(());
        }
        self.buf.clear();
        self.state = DecoderState::ReadingHeader;
        Err(DecodeError::Truncated)
    }

    /// يغذّي آلة الحالة بدفعة بايتات جديدة مع رفض تجاوز السقف قبل أي تخصيص.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), DecodeError> {
        if self.buf.len().saturating_add(chunk.len()) > self.max_buf {
            return Err(DecodeError::BufferOverflow);
        }
        self.buf.extend(chunk);
        Ok(())
    }

    /// يستخرج الإطار المكتمل التالي (`Ok(Some(OwnedFrame))`) أو يعيد `Ok(None)`
    /// عند الحاجة لمزيد من البايتات، مع فحص الإصدار وسقف `MAX_PAYLOAD` وتنظيف المخزن
    /// وإعادة ضبط الحالة فور أي خطأ قاتل في الترويسة.
    pub fn next_frame(&mut self) -> Result<Option<OwnedFrame>, DecodeError> {
        loop {
            match self.state {
                DecoderState::ReadingHeader => {
                    if self.buf.len() < HEADER_LEN {
                        return Ok(None);
                    }
                    let version = self.buf[0];
                    if version != PROTOCOL_VERSION {
                        self.buf.clear();
                        self.state = DecoderState::ReadingHeader;
                        return Err(DecodeError::UnsupportedVersion(version));
                    }
                    let flags = self.buf[1];
                    let len = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                    if len > MAX_PAYLOAD {
                        self.buf.clear();
                        self.state = DecoderState::ReadingHeader;
                        return Err(DecodeError::PayloadTooLarge(usize::from(len)));
                    }
                    self.buf.drain(..HEADER_LEN);
                    self.state = DecoderState::ReadingPayload {
                        version,
                        flags,
                        len: usize::from(len),
                    };
                }
                DecoderState::ReadingPayload {
                    version,
                    flags,
                    len,
                } => {
                    if self.buf.len() < len {
                        return Ok(None);
                    }
                    let payload: Vec<u8> = self.buf.drain(..len).collect();
                    self.state = DecoderState::ReadingHeader;
                    return Ok(Some(OwnedFrame {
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
                decoded.push(frame);
            }
        }
        assert!(decoded.is_empty());

        // تغذية الباقي دفعة واحدة (يكمل الإطار الأول ويحمل الإطار الثاني ملتصقًا)
        dec.push(&wire[5..]).unwrap();
        while let Some(frame) = dec.next_frame().unwrap() {
            decoded.push(frame);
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

        // رفض تجاوز سقف المخزن الافتراضي (2 * MAX_FRAME_LEN) قبل التخصيص
        let oversized_chunk = vec![0u8; DEFAULT_DECODER_MAX_BUF + 1];
        assert_eq!(dec.push(&oversized_chunk), Err(DecodeError::BufferOverflow));
        assert_eq!(dec.buffered_len(), 0);

        // رفض إصدار غير مدعوم وطول حمولة يتجاوز MAX_PAYLOAD مع تنظيف المخزن بالكامل
        let mut bad_ver = FrameDecoder::new();
        bad_ver.push(&[0x09, 0x00, 0x00, 0x00, 0xAA]).unwrap();
        assert_eq!(
            bad_ver.next_frame(),
            Err(DecodeError::UnsupportedVersion(9))
        );
        assert_eq!(bad_ver.buffered_len(), 0);

        let mut too_big = FrameDecoder::new();
        too_big.push(&[0x01, 0x00, 0x04, 0x01, 0xBB]).unwrap();
        assert_eq!(
            too_big.next_frame(),
            Err(DecodeError::PayloadTooLarge(1025))
        );
        assert_eq!(too_big.buffered_len(), 0);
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
        let first = dec.next_frame().unwrap().expect("first frame");
        let second = dec.next_frame().unwrap().expect("second frame");
        assert!(dec.next_frame().unwrap().is_none());
        assert_eq!(dec.buffered_len(), 0);
        assert_eq!(first.payload, p1);
        assert_eq!(second.payload, p2);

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
            let flags = (i & 0xFF) as u8;
            let payload = (i as u16).to_be_bytes();
            wire.extend_from_slice(&encode_frame(PROTOCOL_VERSION, flags, &payload).unwrap());
        }

        let mut dec = FrameDecoder::with_capacity(wire.len() + MAX_FRAME_LEN);
        dec.push(&wire).unwrap();
        assert_eq!(dec.buffered_len(), wire.len());

        for i in 0..FRAME_COUNT {
            let frame = dec.next_frame().unwrap().expect("coalesced frame");
            assert_eq!(frame.version, PROTOCOL_VERSION);
            assert_eq!(frame.flags, (i & 0xFF) as u8);
            assert_eq!(frame.payload, (i as u16).to_be_bytes());
        }
        assert!(dec.next_frame().unwrap().is_none());
        assert_eq!(dec.buffered_len(), 0);

        // التأكد من تنظيف المخزن بالكامل عند حدوث خطأ بعد إطارات صالحة ملتصقة
        let mut mixed = encode_frame(PROTOCOL_VERSION, 0x01, b"ok").unwrap();
        mixed.extend_from_slice(&[0xFF, 0x00, 0x00, 0x00, 0xAA, 0xBB]);
        dec.push(&mixed).unwrap();
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(OwnedFrame {
                version: PROTOCOL_VERSION,
                flags: 0x01,
                payload: b"ok".to_vec(),
            })
        );
        assert_eq!(dec.next_frame(), Err(DecodeError::UnsupportedVersion(0xFF)));
        assert_eq!(dec.buffered_len(), 0);

        let mut oversized_tail = encode_frame(PROTOCOL_VERSION, 0x02, b"ok").unwrap();
        oversized_tail.extend_from_slice(&[PROTOCOL_VERSION, 0x00, 0x04, 0x01, 0xCC]);
        dec.push(&oversized_tail).unwrap();
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(OwnedFrame {
                version: PROTOCOL_VERSION,
                flags: 0x02,
                payload: b"ok".to_vec(),
            })
        );
        assert_eq!(dec.next_frame(), Err(DecodeError::PayloadTooLarge(1025)));
        assert_eq!(dec.buffered_len(), 0);
    }

    #[test]
    fn frame_decoder_finish_accepts_clean_eof_and_rejects_truncation() {
        // 1) نهاية تدفّق نظيفة على محلّل خامل جديد
        let mut dec = FrameDecoder::new();
        assert!(dec.is_idle());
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
            Some(OwnedFrame {
                version: PROTOCOL_VERSION,
                flags: 0x01,
                payload: b"ok".to_vec(),
            })
        );
        assert!(dec.is_idle());
        assert_eq!(dec.finish(), Ok(()));

        dec.push(&empty).unwrap();
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(OwnedFrame {
                version: PROTOCOL_VERSION,
                flags: 0x02,
                payload: Vec::new(),
            })
        );
        assert!(dec.is_idle());
        assert_eq!(dec.finish(), Ok(()));

        // 3) نهاية تدفّق وسط الترويسة (بايتان فقط من أصل 4)
        dec.push(&[PROTOCOL_VERSION, 0x00]).unwrap();
        assert_eq!(dec.next_frame(), Ok(None));
        assert_eq!(dec.buffered_len(), 2);
        assert!(!dec.is_idle());
        assert_eq!(dec.finish(), Err(DecodeError::Truncated));
        assert!(dec.is_idle());
        assert_eq!(dec.buffered_len(), 0);

        // 4) نهاية تدفّق فور سحب الترويسة: buffered_len() == 0 لكن الآلة تنتظر 4 بايتات حمولة
        dec.push(&[PROTOCOL_VERSION, 0x05, 0x00, 0x04]).unwrap();
        assert_eq!(dec.next_frame(), Ok(None));
        assert_eq!(dec.buffered_len(), 0);
        assert!(!dec.is_idle());
        assert_eq!(dec.finish(), Err(DecodeError::Truncated));
        assert!(dec.is_idle());
        assert_eq!(dec.buffered_len(), 0);

        // 5) نهاية تدفّق وسط الحمولة (ترويسة تطلب 4 بايتات ووصل بايتان فقط)
        dec.push(&[PROTOCOL_VERSION, 0x05, 0x00, 0x04, b'a', b'b'])
            .unwrap();
        assert_eq!(dec.next_frame(), Ok(None));
        assert_eq!(dec.buffered_len(), 2);
        assert!(!dec.is_idle());
        assert_eq!(dec.finish(), Err(DecodeError::Truncated));
        assert!(dec.is_idle());
        assert_eq!(dec.buffered_len(), 0);

        // 6) التحقق من إعادة الاستخدام الآمن بعد خطأ البتر وتنسيق رسالة العرض Display
        assert_eq!(
            DecodeError::Truncated.to_string(),
            "truncated frame at end of stream"
        );
        let recovery = encode_frame(PROTOCOL_VERSION, 0x07, b"reuse").unwrap();
        dec.push(&recovery).unwrap();
        assert_eq!(
            dec.next_frame().unwrap(),
            Some(OwnedFrame {
                version: PROTOCOL_VERSION,
                flags: 0x07,
                payload: b"reuse".to_vec(),
            })
        );
        assert!(dec.is_idle());
        assert_eq!(dec.finish(), Ok(()));
    }
}
