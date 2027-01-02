use token_primitives::InlineLabel;

use super::{GRPC_WEB_DATA_FLAG, GRPC_WEB_TRAILER_FLAG, GrpcWebDecodeLimits, GrpcWebError};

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
                if let Some(dst) = out.get_mut(len_offset..len_offset + 4) {
                    dst.copy_from_slice(&len.to_be_bytes());
                }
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
        let Some(([flag, b0, b1, b2, b3], rest)) = self.remaining.split_first_chunk::<5>() else {
            self.done = true;
            return Some(Err(GrpcWebError::TruncatedHeader));
        };
        let flag = *flag;
        let len = u32::from_be_bytes([*b0, *b1, *b2, *b3]) as usize;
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
