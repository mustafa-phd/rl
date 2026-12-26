//! الدرس 5.1ب: ترميز وفك ترميز إطارات `gRPC-Web` السلكية (`0x00` للبيانات و`0x80` للتذييلات)
//! مع ترميز Base64 القياسي المبطَّن لـ `grpc-web-text` والتحقق الكامل من سياسة `CORS`.

pub use authority_primitives::CorsCredentialsMode;
use authority_primitives::{AuthorityError, CorsAllowOrigin, HttpOrigin, ValidatedAuthority};
use thiserror::Error;
use token_primitives::InlineLabel;
use token_primitives::{base64_decode_into, base64_encode};

/// علم إطار البيانات غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_DATA_FLAG: u8 = 0x00;

/// علم إطار التذييلات (`Trailers`) غير المضغوطة في بروتوكول `gRPC-Web`.
pub const GRPC_WEB_TRAILER_FLAG: u8 = 0x80;

/// حدود فك ترميز إطارات `gRPC-Web` لمنع استنزاف الذاكرة أو المعالج عبر إغراق الإطارات الصغيرة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcWebDecodeLimits {
    /// الحد الأقصى لطول حمولة إطار واحد بالبايت.
    pub max_frame_bytes: usize,
    /// الحد الأقصى لعدد الإطارات في تدفق واحد.
    pub max_frames: usize,
    /// الحد الأقصى لإجمالي البايتات السلكية المفكّكة في التدفق.
    pub max_total_bytes: usize,
}

impl GrpcWebDecodeLimits {
    /// يُنشئ حدودًا صريحة لفك ترميز إطارات `gRPC-Web`.
    pub const fn new(max_frame_bytes: usize, max_frames: usize, max_total_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            max_frames,
            max_total_bytes,
        }
    }
}

impl Default for GrpcWebDecodeLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 64 * 1024,
            max_frames: 64,
            max_total_bytes: 256 * 1024,
        }
    }
}

/// أخطاء تأطير وفك إطارات `gRPC-Web` والتحقق من سياسة `CORS` بصفر تخصيصات كومة (`Copy`).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum GrpcWebError {
    #[error("truncated gRPC-Web frame header (expected 5 bytes)")]
    TruncatedHeader,
    #[error("truncated gRPC-Web frame payload")]
    TruncatedPayload,
    #[error("invalid standard padded Base64 in gRPC-Web text payload")]
    InvalidBase64,
    #[error("unsupported gRPC-Web frame flag: 0x{0:02x}")]
    UnsupportedFlag(u8),
    #[error("gRPC-Web frame length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("gRPC-Web frame length {len} exceeds u32 wire limit")]
    FrameLengthOverflow { len: usize },
    #[error("gRPC-Web frame count exceeds maximum allowed {max}")]
    TooManyFrames { max: usize },
    #[error("gRPC-Web total bytes {total} exceeds maximum allowed {max}")]
    TotalBytesExceeded { total: usize, max: usize },
    #[error("unexpected frame after terminal gRPC-Web trailers frame")]
    FrameAfterTrailers,
    #[error("duplicate gRPC-Web trailers frame (at most one terminal trailers frame is allowed)")]
    DuplicateTrailers,
    #[error("invalid UTF-8 in gRPC-Web trailers frame")]
    InvalidTrailersUtf8,
    #[error("malformed trailer line: {0}")]
    MalformedTrailerLine(InlineLabel),
    #[error("invalid trailer key: {0}")]
    InvalidTrailerKey(InlineLabel),
    #[error("invalid trailer value for key '{0}'")]
    InvalidTrailerValue(InlineLabel),
    #[error("unsupported gRPC-Web Content-Type: {0}")]
    UnsupportedContentType(InlineLabel),
    #[error("missing required CORS allow method: {0}")]
    MissingAllowedMethod(&'static str),
    #[error("missing required CORS allow header: {0}")]
    MissingAllowedHeader(&'static str),
    #[error("missing required CORS expose header: {0}")]
    MissingExposedHeader(&'static str),
    #[error("wildcard CORS origin '*' is forbidden when credentials are enabled")]
    WildcardWithCredentials,
    #[error("invalid CORS allow origin: {0}")]
    InvalidAllowOrigin(InlineLabel),
    #[error("wildcard CORS allow header '*' is forbidden when credentials are enabled")]
    WildcardAllowHeaderWithCredentials,
    #[error("output buffer reservation failed due to memory exhaustion")]
    AllocationFailed,
}

/// نوع المحتوى السلكي المدعوم في `gRPC-Web`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcWebContentType {
    /// ثنائي خام فوق HTTP/1.1 أو HTTP/2 (`application/grpc-web+proto`).
    Proto,
    /// مرمّز نصيًا بـ Base64 القياسي المبطَّن (`application/grpc-web-text`).
    Text,
}

impl GrpcWebContentType {
    /// يحلّل ترويسة `Content-Type` للتمييز بين الوضع الثنائي والنصي.
    pub fn parse(header_value: &str) -> Result<Self, GrpcWebError> {
        let base = header_value.split(';').next().unwrap_or("").trim();
        if base.eq_ignore_ascii_case("application/grpc-web")
            || base.eq_ignore_ascii_case("application/grpc-web+proto")
        {
            Ok(Self::Proto)
        } else if base.eq_ignore_ascii_case("application/grpc-web-text")
            || base.eq_ignore_ascii_case("application/grpc-web-text+proto")
        {
            Ok(Self::Text)
        } else {
            Err(GrpcWebError::UnsupportedContentType(
                InlineLabel::from_str_trunc(header_value),
            ))
        }
    }
}

/// إطار `gRPC-Web` مفرد: إما حمولة Protobuf (`0x00`) أو تذييلات الحالة (`0x80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrpcWebFrame {
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
}

/// يتحقق من أن اسم التذييل يتكون من محارف رمز HTTP صالحة فقط (RFC 9110 `tchar`).
fn is_valid_trailer_key(key: &str) -> bool {
    !key.is_empty()
        && key.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// يتحقق من خلو قيمة التذييل من محارف الحقن `\r` و`\n` و`NUL` ومحارف التحكم غير المسموحة.
fn is_valid_trailer_value(value: &str) -> bool {
    !value
        .bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | 0x7f) || (b < 0x20 && b != b'\t'))
}

/// يرمّز سلسلة إطارات `gRPC-Web` بالصيغة السلكية: `[1-byte flag][4-byte big-endian length][payload]`.
///
/// يتّبع تصميمًا صارمًا من مرحلتين (التحقق قبل التخصيص):
/// 1. يتحقق أولًا من قاعدة التذييل الختامي وصلاحية كل مفتاح/قيمة تذييل وحدود `u32` وفيضان `usize`
///    عبر `checked_add` دون تخصيص أي بايت على الكومة عند الرفض.
/// 2. يحجز مخزن الإخراج دفعة واحدة بـ `Vec::try_reserve_exact` ثم يكتب الإطارات دون إعادة تخصيص.
pub fn encode_grpc_web_frames(frames: &[GrpcWebFrame]) -> Result<Vec<u8>, GrpcWebError> {
    let mut total_capacity = 0usize;
    let mut saw_trailers = false;

    for frame in frames {
        let payload_len = match frame {
            GrpcWebFrame::Data(payload) => {
                if saw_trailers {
                    return Err(GrpcWebError::FrameAfterTrailers);
                }
                let _ = u32::try_from(payload.len())
                    .map_err(|_| GrpcWebError::FrameLengthOverflow { len: payload.len() })?;
                payload.len()
            }
            GrpcWebFrame::Trailers(headers) => {
                if saw_trailers {
                    return Err(GrpcWebError::DuplicateTrailers);
                }
                saw_trailers = true;

                let mut trailers_len = 0usize;
                for (k, v) in headers {
                    if !is_valid_trailer_key(k) {
                        return Err(GrpcWebError::InvalidTrailerKey(
                            InlineLabel::from_str_trunc(k),
                        ));
                    }
                    if !is_valid_trailer_value(v) {
                        return Err(GrpcWebError::InvalidTrailerValue(
                            InlineLabel::from_ascii_lowercase_trunc(k),
                        ));
                    }
                    trailers_len = trailers_len
                        .checked_add(k.len())
                        .and_then(|n| n.checked_add(2))
                        .and_then(|n| n.checked_add(v.len()))
                        .and_then(|n| n.checked_add(2))
                        .ok_or(GrpcWebError::FrameLengthOverflow { len: usize::MAX })?;
                }
                let _ = u32::try_from(trailers_len)
                    .map_err(|_| GrpcWebError::FrameLengthOverflow { len: trailers_len })?;
                trailers_len
            }
        };

        total_capacity = total_capacity
            .checked_add(5)
            .and_then(|n| n.checked_add(payload_len))
            .ok_or(GrpcWebError::FrameLengthOverflow { len: usize::MAX })?;
    }

    let mut out = Vec::new();
    out.try_reserve_exact(total_capacity)
        .map_err(|_| GrpcWebError::AllocationFailed)?;

    for frame in frames {
        match frame {
            GrpcWebFrame::Data(payload) => {
                let len = payload.len() as u32;
                out.push(GRPC_WEB_DATA_FLAG);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(payload);
            }
            GrpcWebFrame::Trailers(headers) => {
                out.push(GRPC_WEB_TRAILER_FLAG);
                let len_offset = out.len();
                out.extend_from_slice(&[0u8; 4]);
                let payload_start = out.len();

                for (k, v) in headers {
                    out.extend(k.bytes().map(|b| b.to_ascii_lowercase()));
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(v.as_bytes());
                    out.extend_from_slice(b"\r\n");
                }

                let len = (out.len() - payload_start) as u32;
                out[len_offset..len_offset + 4].copy_from_slice(&len.to_be_bytes());
            }
        }
    }

    Ok(out)
}

/// عرض صفري النسخ لتذييلات `gRPC-Web` المتحقَّق من صحتها (UTF-8 وبنية سطور `key: value\r\n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrpcWebTrailersRef<'a> {
    raw: &'a str,
}

impl<'a> GrpcWebTrailersRef<'a> {
    fn parse(payload: &'a [u8]) -> Result<Self, GrpcWebError> {
        let text = std::str::from_utf8(payload).map_err(|_| GrpcWebError::InvalidTrailersUtf8)?;
        if !text.is_empty() {
            let body = text.strip_suffix("\r\n").unwrap_or(text);
            for line in body.split("\r\n") {
                if line.is_empty() || line.contains('\r') || line.contains('\n') {
                    return Err(GrpcWebError::MalformedTrailerLine(
                        InlineLabel::from_str_trunc(line),
                    ));
                }
                let Some((raw_k, raw_v)) = line.split_once(':') else {
                    return Err(GrpcWebError::MalformedTrailerLine(
                        InlineLabel::from_str_trunc(line),
                    ));
                };
                if !is_valid_trailer_key(raw_k) {
                    return Err(GrpcWebError::InvalidTrailerKey(
                        InlineLabel::from_str_trunc(raw_k),
                    ));
                }
                let trimmed_v = raw_v.trim_matches(|c| c == ' ' || c == '\t');
                if !is_valid_trailer_value(trimmed_v) {
                    return Err(GrpcWebError::InvalidTrailerValue(
                        InlineLabel::from_ascii_lowercase_trunc(raw_k),
                    ));
                }
            }
        }
        Ok(Self { raw: text })
    }

    /// يعيد النص الخام المتحقَّق منه لإطار التذييلات.
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }

    /// يعيد `true` إذا كان إطار التذييلات فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// يُكرّر فوق أزواج `(key, value)` المستعارة مباشرةً من مخزن الدخل دون أي تخصيص كومة.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> {
        let body =
            (!self.raw.is_empty()).then(|| self.raw.strip_suffix("\r\n").unwrap_or(self.raw));
        body.into_iter()
            .flat_map(|b| b.split("\r\n"))
            .filter_map(|line| {
                let (raw_k, raw_v) = line.split_once(':')?;
                Some((raw_k, raw_v.trim_matches([' ', '\t'])))
            })
    }

    /// يبحث عن قيمة أول تذييل يطابق `name` دون حساسية لحالة أحرف ASCII ودون أي تخصيص كومة.
    pub fn get(&self, name: &str) -> Option<&'a str> {
        self.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// يحوّل التذييلات المستعارة إلى متجه مملوك بمفاتيح مطبَّعة بأحرف صغيرة.
    pub fn to_owned_vec(&self) -> Vec<(String, String)> {
        self.iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
            .collect()
    }
}

/// إطار `gRPC-Web` مستعار صفري النسخ: إما شريحة حمولة بيانات (`0x00`) أو عرض تذييلات (`0x80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcWebFrameRef<'a> {
    Data(&'a [u8]),
    Trailers(GrpcWebTrailersRef<'a>),
}

impl GrpcWebFrameRef<'_> {
    /// يحوّل الإطار المستعار إلى إطار مملوك ([`GrpcWebFrame`]).
    pub fn to_owned_frame(&self) -> GrpcWebFrame {
        match self {
            Self::Data(payload) => GrpcWebFrame::Data(payload.to_vec()),
            Self::Trailers(trailers) => GrpcWebFrame::Trailers(trailers.to_owned_vec()),
        }
    }
}

/// مكرّر صفري النسخ فوق إطارات `gRPC-Web` السلكية مع فرض حدود الحجم والعدد والبايتات الكلية وقاعدة التذييل الختامي.
#[derive(Debug, Clone)]
pub struct GrpcWebFrameIter<'a> {
    remaining: &'a [u8],
    limits: GrpcWebDecodeLimits,
    frames_decoded: usize,
    saw_trailers: bool,
    done: bool,
}

impl<'a> GrpcWebFrameIter<'a> {
    /// يُنشئ مكرّرًا صفري النسخ بعد التحقق الفوري من حد `max_total_bytes`.
    pub fn new(input: &'a [u8], limits: GrpcWebDecodeLimits) -> Result<Self, GrpcWebError> {
        if input.len() > limits.max_total_bytes {
            return Err(GrpcWebError::TotalBytesExceeded {
                total: input.len(),
                max: limits.max_total_bytes,
            });
        }
        Ok(Self {
            remaining: input,
            limits,
            frames_decoded: 0,
            saw_trailers: false,
            done: false,
        })
    }
}

impl<'a> Iterator for GrpcWebFrameIter<'a> {
    type Item = Result<GrpcWebFrameRef<'a>, GrpcWebError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.remaining.is_empty() {
            return None;
        }
        if self.frames_decoded >= self.limits.max_frames {
            self.done = true;
            return Some(Err(GrpcWebError::TooManyFrames {
                max: self.limits.max_frames,
            }));
        }
        let Some((header, rest)) = self.remaining.split_at_checked(5) else {
            self.done = true;
            return Some(Err(GrpcWebError::TruncatedHeader));
        };
        let flag = header[0];
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len > self.limits.max_frame_bytes {
            self.done = true;
            return Some(Err(GrpcWebError::FrameTooLarge {
                len,
                max: self.limits.max_frame_bytes,
            }));
        }
        let Some((payload, tail)) = rest.split_at_checked(len) else {
            self.done = true;
            return Some(Err(GrpcWebError::TruncatedPayload));
        };
        self.remaining = tail;
        self.frames_decoded += 1;

        match flag {
            GRPC_WEB_DATA_FLAG => {
                if self.saw_trailers {
                    self.done = true;
                    return Some(Err(GrpcWebError::FrameAfterTrailers));
                }
                Some(Ok(GrpcWebFrameRef::Data(payload)))
            }
            GRPC_WEB_TRAILER_FLAG => {
                if self.saw_trailers {
                    self.done = true;
                    return Some(Err(GrpcWebError::DuplicateTrailers));
                }
                self.saw_trailers = true;
                match GrpcWebTrailersRef::parse(payload) {
                    Ok(trailers) => Some(Ok(GrpcWebFrameRef::Trailers(trailers))),
                    Err(err) => {
                        self.done = true;
                        Some(Err(err))
                    }
                }
            }
            other => {
                self.done = true;
                Some(Err(GrpcWebError::UnsupportedFlag(other)))
            }
        }
    }
}

/// يفك ترميز إطارات `gRPC-Web` السلكية مع فرض حدود الحجم والعدد والبايتات الكلية وقاعدة التذييل الختامي.
pub fn decode_grpc_web_frames(
    input: &[u8],
    limits: GrpcWebDecodeLimits,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    let mut frames = Vec::new();
    for frame in GrpcWebFrameIter::new(input, limits)? {
        frames.push(frame?.to_owned_frame());
    }
    Ok(frames)
}

/// يرمّز الإطارات لوضع `application/grpc-web-text` عبر Base64 القياسي المبطَّن (RFC 4648).
pub fn encode_grpc_web_text_demo(frames: &[GrpcWebFrame]) -> Result<String, GrpcWebError> {
    let raw = encode_grpc_web_frames(frames)?;
    Ok(base64_encode(&raw))
}

/// يحسب الطول الدقيق بالبايتات الناتج عن فك كتلة Base64 قياسية مبطَّنة في زمن `O(1)`
/// دون أي تخصيص، مع رفض أنماط الحشو غير الصالحة مثل `====` أو `AA=A`.
fn exact_base64_decoded_len(block: &[u8]) -> Result<usize, GrpcWebError> {
    if !block.len().is_multiple_of(4) {
        return Err(GrpcWebError::InvalidBase64);
    }
    if block.is_empty() {
        return Ok(0);
    }

    let last = &block[block.len() - 4..];
    let padding = match (
        last[0] == b'=',
        last[1] == b'=',
        last[2] == b'=',
        last[3] == b'=',
    ) {
        (false, false, false, false) => 0,
        (false, false, false, true) => 1,
        (false, false, true, true) => 2,
        _ => return Err(GrpcWebError::InvalidBase64),
    };

    Ok((block.len() / 4) * 3 - padding)
}

/// يحسب الطول الكلي المفكّك لجميع كتل Base64 المبطَّنة المتلاصقة ويتحقق من حد `max_total_bytes`
/// قبل أي تخصيص أو تغيير حجم للمخزن.
fn exact_grpc_web_text_decoded_len(
    bytes: &[u8],
    max_total_bytes: usize,
) -> Result<usize, GrpcWebError> {
    let mut total_decoded = 0usize;
    let mut block_start = 0usize;

    for i in (0..bytes.len()).step_by(4) {
        if bytes[i..i + 4].contains(&b'=') {
            let decoded_len = exact_base64_decoded_len(&bytes[block_start..i + 4])?;
            total_decoded = total_decoded.saturating_add(decoded_len);
            if total_decoded > max_total_bytes {
                return Err(GrpcWebError::TotalBytesExceeded {
                    total: total_decoded,
                    max: max_total_bytes,
                });
            }
            block_start = i + 4;
        }
    }

    if block_start < bytes.len() {
        let decoded_len = exact_base64_decoded_len(&bytes[block_start..])?;
        total_decoded = total_decoded.saturating_add(decoded_len);
        if total_decoded > max_total_bytes {
            return Err(GrpcWebError::TotalBytesExceeded {
                total: total_decoded,
                max: max_total_bytes,
            });
        }
    }

    Ok(total_decoded)
}

/// يفك ترميز وضع `application/grpc-web-text` (كتلة واحدة أو كتل Base64 قياسية مبطَّنة متلاصقة)
/// مباشرةً داخل مخزن المستدعي `buf` بعد حساب الطول الكلي مسبقًا (دون إعادة تخصيص لكل كتلة)،
/// ويعيد مكرّر [`GrpcWebFrameIter`] صفري النسخ فوق إطارات [`GrpcWebFrameRef`] المستعارة من `buf`.
pub fn decode_grpc_web_text_into<'a>(
    encoded: &str,
    limits: GrpcWebDecodeLimits,
    buf: &'a mut Vec<u8>,
) -> Result<GrpcWebFrameIter<'a>, GrpcWebError> {
    buf.clear();
    if !encoded.is_ascii() || !encoded.len().is_multiple_of(4) {
        return Err(GrpcWebError::InvalidBase64);
    }

    // كل مجموعة 4 محارف Base64 مبطَّنة تفك إلى بايت واحد على الأقل؛ رفض سريع O(1) للمدخلات العملاقة.
    let min_decoded_bytes = encoded.len() / 4;
    if min_decoded_bytes > limits.max_total_bytes {
        return Err(GrpcWebError::TotalBytesExceeded {
            total: min_decoded_bytes,
            max: limits.max_total_bytes,
        });
    }

    let bytes = encoded.as_bytes();
    let total_decoded = exact_grpc_web_text_decoded_len(bytes, limits.max_total_bytes)?;
    if total_decoded > 0 {
        buf.resize(total_decoded, 0);
    }

    let mut block_start = 0usize;
    let mut write_offset = 0usize;
    for i in (0..bytes.len()).step_by(4) {
        if bytes[i..i + 4].contains(&b'=') {
            let block = &bytes[block_start..i + 4];
            let decoded_len = exact_base64_decoded_len(block)?;
            let Ok(decoded) =
                base64_decode_into(block, &mut buf[write_offset..write_offset + decoded_len])
            else {
                buf.clear();
                return Err(GrpcWebError::InvalidBase64);
            };
            debug_assert_eq!(decoded.len(), decoded_len);
            write_offset += decoded_len;
            block_start = i + 4;
        }
    }

    if block_start < bytes.len() {
        let block = &bytes[block_start..];
        let decoded_len = exact_base64_decoded_len(block)?;
        let Ok(decoded) =
            base64_decode_into(block, &mut buf[write_offset..write_offset + decoded_len])
        else {
            buf.clear();
            return Err(GrpcWebError::InvalidBase64);
        };
        debug_assert_eq!(decoded.len(), decoded_len);
        write_offset += decoded_len;
    }

    debug_assert_eq!(write_offset, total_decoded);
    GrpcWebFrameIter::new(buf.as_slice(), limits)
}

/// يفك ترميز وضع `application/grpc-web-text` (كتلة واحدة أو كتل Base64 قياسية مبطَّنة متلاصقة)
/// مع تطبيق حدود فك الترميز الصريحة.
pub fn decode_grpc_web_text_demo(
    encoded: &str,
    limits: GrpcWebDecodeLimits,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    let mut raw = Vec::new();
    let mut frames = Vec::new();
    for frame in decode_grpc_web_text_into(encoded, limits, &mut raw)? {
        frames.push(frame?.to_owned_frame());
    }
    Ok(frames)
}

/// سياسة `CORS` الكاملة المطلوبة لعمل عملاء `gRPC-Web` في المتصفح (Preflight + Expose-Headers).
///
/// الحقول خاصة ويُخزَّن `allow_origin` بصيغته المحقَّقة ([`CorsAllowOrigin`]) مع وضع بيانات
/// الاعتماد الصريح ([`CorsCredentialsMode`]) لمنع تمرير أصول غير صالحة أو البدل `*` مع
/// `CorsCredentialsMode::AllowCredentials` ومنع إعادة التحليل في كل طلب:
///
/// ```compile_fail,E0451
/// use authority_primitives::{CorsAllowOrigin, CorsCredentialsMode};
/// use level_05_web_db::grpc_web::GrpcWebCorsPolicy;
///
/// // ❌ خطأ ترجمة E0451: حقول GrpcWebCorsPolicy خاصة ولا يمكن بناؤها مباشرة دون المرور عبر try_new
/// let _forged = GrpcWebCorsPolicy {
///     allow_origin: CorsAllowOrigin::Wildcard,
///     allow_credentials: CorsCredentialsMode::AllowCredentials,
///     allow_methods: vec![],
///     allow_headers: vec![],
///     expose_headers: vec![],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcWebCorsPolicy {
    allow_origin: CorsAllowOrigin,
    allow_credentials: CorsCredentialsMode,
    allow_methods: Vec<String>,
    allow_headers: Vec<String>,
    expose_headers: Vec<String>,
}

impl GrpcWebCorsPolicy {
    /// ينشئ سياسة `CORS` محقَّقة لـ `gRPC-Web` مرة واحدة عند البناء:
    /// - يحلّل `allow_origin` عبر [`CorsAllowOrigin::parse_with_credentials`] بوضع صريح
    ///   ([`CorsCredentialsMode`]) يرفض `*` مع `AllowCredentials`، والسلاسل الفارغة، و`"null"`،
    ///   و`javascript:`، وحقن CRLF، والمسارات، والقوائم متعددة الأصول.
    /// - يقبل شرائح مستعارة (`&[&str]`) للطرق والترويسات دون إجبار المستدعي على تخصيص `Vec<String>`.
    /// - يشترط وجود `POST` في `allow_methods`.
    /// - يمنع `*` في `allow_headers` عند `AllowCredentials` ويشترط `x-grpc-web` و`content-type`.
    /// - يشترط كشف `grpc-status` و`grpc-message` في `expose_headers`.
    pub fn try_new(
        allow_origin: &str,
        allow_credentials: CorsCredentialsMode,
        allow_methods: &[&str],
        allow_headers: &[&str],
        expose_headers: &[&str],
    ) -> Result<Self, GrpcWebError> {
        let parsed_origin = CorsAllowOrigin::parse_with_credentials(
            allow_origin,
            allow_credentials,
        )
        .map_err(|err| match err {
            AuthorityError::WildcardWithCredentials => GrpcWebError::WildcardWithCredentials,
            _ => GrpcWebError::InvalidAllowOrigin(InlineLabel::from_str_trunc(allow_origin)),
        })?;

        validate_cors_methods_and_headers(
            allow_credentials,
            allow_methods,
            allow_headers,
            expose_headers,
        )?;

        Ok(Self {
            allow_origin: parsed_origin,
            allow_credentials,
            allow_methods: allow_methods.iter().map(|&s| s.to_owned()).collect(),
            allow_headers: allow_headers.iter().map(|&s| s.to_owned()).collect(),
            expose_headers: expose_headers.iter().map(|&s| s.to_owned()).collect(),
        })
    }

    /// يعيد الأصل المسموح المحقَّق ([`CorsAllowOrigin`]) دون أي إعادة تحليل أو نسخ.
    pub const fn allow_origin(&self) -> &CorsAllowOrigin {
        &self.allow_origin
    }

    /// يعيد وضع بيانات الاعتماد (`Access-Control-Allow-Credentials`) الصريح.
    pub const fn allow_credentials(&self) -> CorsCredentialsMode {
        self.allow_credentials
    }

    /// يعيد قائمة طرق HTTP المسموحة.
    pub fn allow_methods(&self) -> &[String] {
        &self.allow_methods
    }

    /// يعيد قائمة ترويسات الطلب المسموحة.
    pub fn allow_headers(&self) -> &[String] {
        &self.allow_headers
    }

    /// يعيد قائمة ترويسات الاستجابة المكشوفة للمتصفح.
    pub fn expose_headers(&self) -> &[String] {
        &self.expose_headers
    }

    /// يعيد عرض [`ValidatedAuthority<HttpOrigin>`] للأصل المحدَّد أو `None` للبدل `*`
    /// بصفر تخصيص ودون إعادة تحليل لأن `allow_origin` محقَّق مسبقًا عند البناء.
    pub fn validate_allow_origin(
        &self,
    ) -> Result<Option<ValidatedAuthority<'_, HttpOrigin>>, GrpcWebError> {
        if self.allow_credentials == CorsCredentialsMode::AllowCredentials
            && self.allow_origin.is_wildcard()
        {
            return Err(GrpcWebError::WildcardWithCredentials);
        }
        Ok(self
            .allow_origin
            .as_exact()
            .map(|origin| origin.as_validated()))
    }
}

fn validate_cors_methods_and_headers<S: AsRef<str>>(
    allow_credentials: CorsCredentialsMode,
    allow_methods: &[S],
    allow_headers: &[S],
    expose_headers: &[S],
) -> Result<(), GrpcWebError> {
    if !allow_methods
        .iter()
        .any(|m| m.as_ref().trim().eq_ignore_ascii_case("POST"))
    {
        return Err(GrpcWebError::MissingAllowedMethod("POST"));
    }

    if allow_credentials == CorsCredentialsMode::AllowCredentials
        && allow_headers.iter().any(|h| h.as_ref().trim() == "*")
    {
        return Err(GrpcWebError::WildcardAllowHeaderWithCredentials);
    }
    for required in ["x-grpc-web", "content-type"] {
        if !allow_headers
            .iter()
            .any(|h| h.as_ref().trim().eq_ignore_ascii_case(required))
        {
            return Err(GrpcWebError::MissingAllowedHeader(required));
        }
    }

    for required in ["grpc-status", "grpc-message"] {
        if !expose_headers
            .iter()
            .any(|h| h.as_ref().trim().eq_ignore_ascii_case(required))
        {
            return Err(GrpcWebError::MissingExposedHeader(required));
        }
    }

    Ok(())
}

/// يتحقق من اكتمال سياسة `CORS` لـ `gRPC-Web` بصفر تخصيص ودون إعادة تحليل `allow_origin`
/// لأن [`GrpcWebCorsPolicy`] يخزّن [`CorsAllowOrigin`] المحقَّق مباشرة.
pub fn validate_grpc_web_cors(policy: &GrpcWebCorsPolicy) -> Result<(), GrpcWebError> {
    policy.validate_allow_origin()?;
    validate_cors_methods_and_headers(
        policy.allow_credentials,
        &policy.allow_methods,
        &policy.allow_headers,
        &policy.expose_headers,
    )
}

#[cfg(test)]
#[path = "grpc_web_tests.rs"]
mod tests;
