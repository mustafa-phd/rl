//! إنفاذ ثوابت RFC 9112/9113 ضد تهريب طلبات HTTP (`CL.TE`، `TE.CL`، `TE.TE`، و`H2.CL`/`H2.TE`).

use authority_primitives::{HostHeader, ValidatedAuthority};
use thiserror::Error;
use token_primitives::hex_digit_value;

/// أخطاء تأطير HTTP وتهريب الطلبات (`RFC 9112` / `RFC 9113`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SmugglingError {
    #[error("HTTP request smuggling or RFC 9112/9113 framing violation detected")]
    HttpSmugglingRejected,
    #[error("malformed HTTP chunked transfer body or trailing smuggled data")]
    MalformedChunkedBody,
    #[error("invalid HTTP chunked decode limits")]
    InvalidDecodeLimits,
}

/// نتيجة تحديد تأطير جسم طلب HTTP/1.1 وفق قواعد RFC 9112 الصارمة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http1Framing {
    NoBody,
    ContentLength(usize),
    Chunked,
}

pub(super) fn is_valid_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
    )
}

const fn is_disallowed_request_target_byte(b: u8) -> bool {
    b <= 0x20 || b >= 0x7f || b == b'#'
}

/// يستخرج السطر التالي المنتهي بـ `\r\n` من `raw_head` في مسحة بايتية واحدة، مع رفض فوري
/// لبايتات NUL (`\0`) و`\n` العاري و`\r` العاري وغياب `\r\n`.
fn next_crlf_line<'a>(raw_head: &'a str, pos: &mut usize) -> Result<&'a str, SmugglingError> {
    let bytes = raw_head.as_bytes();
    let start = *pos;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\0' | b'\n' => return Err(SmugglingError::HttpSmugglingRejected),
            b'\r' => {
                if bytes.get(i + 1) != Some(&b'\n') {
                    return Err(SmugglingError::HttpSmugglingRejected);
                }
                *pos = i + 2;
                return Ok(&raw_head[start..i]);
            }
            _ => i += 1,
        }
    }
    Err(SmugglingError::HttpSmugglingRejected)
}

/// يتحقق بصرامة RFC 9112 من كتلة ترويسات HTTP/1.1 الخام في مسحة واحدة لصدّ هجمات تهريب الطلبات:
/// - يرفض `CL.TE` / `TE.CL` (وجود `Content-Length` و `Transfer-Encoding` معًا).
/// - يرفض `TE.TE` (تكرار `Transfer-Encoding`، أو قيم مموّهة مثل `xchunked` أو `chunked, identity`،
///   أو مسافة قبل النقطتين `Transfer-Encoding : chunked`).
/// - يرفض تكرار `Content-Length` أو قيمها غير الرقمية (`+5`, `-1`, `5, 5`).
/// - يرفض أسطر الاستمرار المهملة (`obs-fold`) والـ LF/CR العاري وبايتات NUL و`\r\n\r\n` المدمج.
pub fn parse_http1_framing(raw_head: &str) -> Result<Http1Framing, SmugglingError> {
    if raw_head.len() < 4 {
        return Err(SmugglingError::HttpSmugglingRejected);
    }

    let mut pos = 0usize;
    let request_line = next_crlf_line(raw_head, &mut pos)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(is_valid_http_token_byte)
        || target.is_empty()
        || target.bytes().any(is_disallowed_request_target_byte)
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(SmugglingError::HttpSmugglingRejected);
    }

    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_seen = false;
    let mut host_count: usize = 0;

    loop {
        let line = next_crlf_line(raw_head, &mut pos)?;
        if line.is_empty() {
            // RFC 9112 §2.1: يجب أن ينهي فاصل `\r\n\r\n` كتلة الترويسات دون أي بايتات لاحقة مدمجة
            if pos != raw_head.len() {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            break;
        }
        // RFC 9112 §5.2: رفض obs-fold (سطر يبدأ بمسافة أو Tab)
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(SmugglingError::HttpSmugglingRejected);
        };
        // RFC 9112 §5.1: لا يُسمح بأي مسافة بين اسم الترويسة والنقطتين (`Header : val`)
        if name.is_empty() || !name.bytes().all(is_valid_http_token_byte) {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        if raw_val.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        let val = raw_val.trim_matches([' ', '\t']);

        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 || ValidatedAuthority::<HostHeader>::parse(val).is_err() {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            // رفض أي Content-Length مكرر (سواء متطابق أو متعارض) لإغلاق تباين الوكلاء
            if content_length.is_some()
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| SmugglingError::HttpSmugglingRejected)?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112 §6.3: Transfer-Encoding غير صالح في HTTP/1.0
            if version == "HTTP/1.0" {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            // رفض TE.TE: أي تكرار أو قيمة غير `chunked` الحرفية (مثل xchunked أو chunked, identity)
            if transfer_encoding_seen || !val.eq_ignore_ascii_case("chunked") {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            transfer_encoding_seen = true;
        }
    }

    // RFC 9112 §3.2: يتطلب HTTP/1.1 ترويسة Host واحدة بالضبط
    if version == "HTTP/1.1" && host_count != 1 {
        return Err(SmugglingError::HttpSmugglingRejected);
    }

    match (content_length, transfer_encoding_seen) {
        // RFC 9112 §6.3: وجود CL و TE معًا = هجوم CL.TE أو TE.CL -> رفض فوري!
        (Some(_), true) => Err(SmugglingError::HttpSmugglingRejected),
        (None, true) => Ok(Http1Framing::Chunked),
        (Some(len), false) => Ok(Http1Framing::ContentLength(len)),
        (None, false) => Ok(Http1Framing::NoBody),
    }
}

/// حدود فك ترميز جسم `Transfer-Encoding: chunked` لمنع استنزاف الذاكرة أو المعالج عبر إغراق القطع الصغيرة.
///
/// الحقول خاصة ويُفرض التحقق عبر [`ChunkedDecodeLimits::try_new`] لمنع الحدود الصفرية أو `usize::MAX`
/// أو تجاوز حد القطعة الواحدة للحد الإجمالي:
///
/// ```compile_fail,E0451
/// use level_06_web_security::protocol::ChunkedDecodeLimits;
///
/// // ❌ خطأ ترجمة E0451: حقول ChunkedDecodeLimits خاصة ولا يمكن تجاوز التحقق ببنائها مباشرة
/// let _forged = ChunkedDecodeLimits {
///     max_total_bytes: usize::MAX,
///     max_chunks: usize::MAX,
///     max_chunk_bytes: usize::MAX,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkedDecodeLimits {
    /// الحد الأقصى لإجمالي بايتات الحمولة المفكّكة في الجسم الواحد.
    max_total_bytes: usize,
    /// الحد الأقصى لعدد القطع غير الفارغة في الجسم الواحد.
    max_chunks: usize,
    /// الحد الأقصى لحجم قطعة واحدة بالبايت.
    max_chunk_bytes: usize,
}

impl ChunkedDecodeLimits {
    /// يُنشئ حدودًا صريحة ومحقَّقة لفك ترميز جسم `chunked` (يرفض القيم الصفرية و`usize::MAX` و`max_chunk_bytes > max_total_bytes`).
    pub const fn try_new(
        max_total_bytes: usize,
        max_chunks: usize,
        max_chunk_bytes: usize,
    ) -> Result<Self, SmugglingError> {
        if max_total_bytes == 0
            || max_chunks == 0
            || max_chunk_bytes == 0
            || max_total_bytes == usize::MAX
            || max_chunks == usize::MAX
            || max_chunk_bytes == usize::MAX
            || max_chunk_bytes > max_total_bytes
        {
            return Err(SmugglingError::InvalidDecodeLimits);
        }
        Ok(Self {
            max_total_bytes,
            max_chunks,
            max_chunk_bytes,
        })
    }

    /// يعيد الحد الأقصى لإجمالي بايتات الحمولة المفكّكة.
    pub const fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    /// يعيد الحد الأقصى لعدد القطع غير الفارغة.
    pub const fn max_chunks(&self) -> usize {
        self.max_chunks
    }

    /// يعيد الحد الأقصى لحجم قطعة واحدة بالبايت.
    pub const fn max_chunk_bytes(&self) -> usize {
        self.max_chunk_bytes
    }
}

impl Default for ChunkedDecodeLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: 256 * 1024,
            max_chunks: 1_024,
            max_chunk_bytes: 64 * 1024,
        }
    }
}

/// مكرّر صفري النسخ فوق قطع جسم `Transfer-Encoding: chunked` بصرامة `RFC 9112`:
/// - لا يُجري أي تخصيص على الكومة في الحالات الصالحة أو المشوّهة.
/// - يرفض امتدادات القطع (`;ext=val`)، والأحجام المشوّهة، والفواصل غير `\r\n`.
/// - يرفض أي بايتات مهرَّبة بعد القطعة الختامية `0\r\n\r\n`.
/// - يفرض حدود [`ChunkedDecodeLimits`] (`max_total_bytes`، `max_chunks`، `max_chunk_bytes`).
#[derive(Debug, Clone)]
pub struct ChunkedBodyIter<'a> {
    remaining: &'a [u8],
    limits: ChunkedDecodeLimits,
    chunks_decoded: usize,
    total_bytes: usize,
    done: bool,
}

impl<'a> ChunkedBodyIter<'a> {
    /// يُنشئ مكرّرًا صفري النسخ فوق جسم `chunked` بحدود فك ترميز صريحة.
    pub const fn new(raw_body: &'a [u8], limits: ChunkedDecodeLimits) -> Self {
        Self {
            remaining: raw_body,
            limits,
            chunks_decoded: 0,
            total_bytes: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for ChunkedBodyIter<'a> {
    type Item = Result<&'a [u8], SmugglingError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        const MAX_HEX_DIGITS: usize = (usize::BITS as usize) / 4;

        // فك ترويسة حجم القطعة في مسحة واحدة محدودة بسقف MAX_HEX_DIGITS + 2 بايت (18 بايت على 64-bit)
        // مع رفض فوري لامتدادات القطع `;` والبايتات غير الست عشرية والفيضان وغياب `\r\n` دون مسح بقية الجسم.
        let rem = self.remaining;
        let mut chunk_size: usize = 0;
        let mut digits: usize = 0;
        let mut idx: usize = 0;
        let mut saw_crlf = false;

        while idx < rem.len() && digits <= MAX_HEX_DIGITS {
            let b = rem[idx];
            if b == b'\r' {
                if digits == 0 || rem.get(idx + 1) != Some(&b'\n') {
                    self.done = true;
                    return Some(Err(SmugglingError::MalformedChunkedBody));
                }
                idx += 2;
                saw_crlf = true;
                break;
            }
            if digits == MAX_HEX_DIGITS {
                self.done = true;
                return Some(Err(SmugglingError::MalformedChunkedBody));
            }
            let Some(digit) = hex_digit_value(b) else {
                self.done = true;
                return Some(Err(SmugglingError::MalformedChunkedBody));
            };
            let Some(next_size) = chunk_size
                .checked_mul(16)
                .and_then(|v| v.checked_add(usize::from(digit)))
            else {
                self.done = true;
                return Some(Err(SmugglingError::MalformedChunkedBody));
            };
            chunk_size = next_size;
            digits += 1;
            idx += 1;
        }

        if !saw_crlf {
            self.done = true;
            return Some(Err(SmugglingError::MalformedChunkedBody));
        }

        let after_size = &rem[idx..];
        if chunk_size == 0 {
            self.done = true;
            // يجب أن ينتهي الجسم بـ `\r\n` ولا يتبقى أي بايت مهرَّب بعده
            if after_size != b"\r\n" {
                return Some(Err(SmugglingError::MalformedChunkedBody));
            }
            self.remaining = &[];
            return None;
        }

        if self.chunks_decoded >= self.limits.max_chunks || chunk_size > self.limits.max_chunk_bytes
        {
            self.done = true;
            return Some(Err(SmugglingError::MalformedChunkedBody));
        }
        let Some(new_total) = self.total_bytes.checked_add(chunk_size) else {
            self.done = true;
            return Some(Err(SmugglingError::MalformedChunkedBody));
        };
        if new_total > self.limits.max_total_bytes {
            self.done = true;
            return Some(Err(SmugglingError::MalformedChunkedBody));
        }

        let Some((chunk_data, after_data)) = after_size.split_at_checked(chunk_size) else {
            self.done = true;
            return Some(Err(SmugglingError::MalformedChunkedBody));
        };
        let Some(next_rem) = after_data.strip_prefix(b"\r\n") else {
            self.done = true;
            return Some(Err(SmugglingError::MalformedChunkedBody));
        };

        self.remaining = next_rem;
        self.chunks_decoded += 1;
        self.total_bytes = new_total;
        Some(Ok(chunk_data))
    }
}

impl std::iter::FusedIterator for ChunkedBodyIter<'_> {}

/// يحلّل جسم `Transfer-Encoding: chunked` بحدود صريحة ([`ChunkedDecodeLimits`]) عبر [`ChunkedBodyIter`]
/// في تمريرة تحقق صفرية التخصيص أولًا، ثم يخصّص متجهًا واحدًا بسعة إجمالية دقيقة للقطع الصالحة فقط.
pub fn validate_chunked_body_with_limits(
    raw_body: &[u8],
    limits: ChunkedDecodeLimits,
) -> Result<Vec<u8>, SmugglingError> {
    let mut total_len = 0usize;
    for chunk in ChunkedBodyIter::new(raw_body, limits) {
        total_len += chunk?.len();
    }

    if total_len == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(total_len);
    for chunk in ChunkedBodyIter::new(raw_body, limits) {
        out.extend_from_slice(chunk?);
    }
    Ok(out)
}

/// يحلّل جسم `Transfer-Encoding: chunked` بصرامة RFC 9112 بالحدود الافتراضية الآمنة ([`ChunkedDecodeLimits::default`]):
/// - يرفض امتدادات القطع (`;ext=val`) التي تستغل تباين المحلّلات.
/// - يرفض أحجام القطع المشوّهة أو الفواصل غير `\r\n`.
/// - يرفض أي بايتات لاحقة بعد `0\r\n\r\n` (منع تهريب طلب ثانٍ في ذيل الجسم).
pub fn validate_chunked_body(raw_body: &[u8]) -> Result<Vec<u8>, SmugglingError> {
    validate_chunked_body_with_limits(raw_body, ChunkedDecodeLimits::default())
}

#[derive(Default)]
struct H2DowngradeState<'a> {
    regular_header_seen: bool,
    method: Option<&'a str>,
    scheme: Option<&'a str>,
    path: Option<&'a str>,
    authority: Option<ValidatedAuthority<'a, HostHeader>>,
    host: Option<ValidatedAuthority<'a, HostHeader>>,
    declared_cl: Option<usize>,
}

fn validate_h2_header_value(val: &str) -> Result<(), SmugglingError> {
    // RFC 9113 §8.2.1: رفض أحرف التحكم وكذلك المسافات/الجدولة البادئة أو اللاحقة (OWS) في القيم
    if val.starts_with([' ', '\t'])
        || val.ends_with([' ', '\t'])
        || val.bytes().any(|b| {
            b == b'\r' || b == b'\n' || b == b'\0' || (b < 0x20 && b != b'\t') || b == 0x7f
        })
    {
        return Err(SmugglingError::HttpSmugglingRejected);
    }
    Ok(())
}

fn process_h2_pseudo_header<'a>(
    name: &str,
    val: &'a str,
    state: &mut H2DowngradeState<'a>,
) -> Result<(), SmugglingError> {
    // RFC 9113 §8.3: يجب أن تظهر جميع الترويسات الزائفة قبل أي ترويسة عادية
    if state.regular_header_seen {
        return Err(SmugglingError::HttpSmugglingRejected);
    }
    match name {
        ":method" => {
            if state.method.is_some()
                || val.is_empty()
                || !val.bytes().all(is_valid_http_token_byte)
            {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            state.method = Some(val);
        }
        ":scheme" => {
            // رفض فوري مغلق الفشل لأي مخطط غير `http` أو `https` عند التخفيض إلى HTTP/1.1
            if state.scheme.is_some() || !matches!(val, "http" | "https") {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            state.scheme = Some(val);
        }
        ":authority" => {
            if state.authority.is_some() {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            let parsed = ValidatedAuthority::<HostHeader>::parse(val)
                .map_err(|_| SmugglingError::HttpSmugglingRejected)?;
            state.authority = Some(parsed);
        }
        ":path" => {
            // RFC 9112/9113: رفض القيمة الفارغة وأحرف التحكم والمسافات و`#` والبايتات غير ASCII
            if state.path.is_some()
                || val.is_empty()
                || val.bytes().any(is_disallowed_request_target_byte)
            {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            state.path = Some(val);
        }
        _ => return Err(SmugglingError::HttpSmugglingRejected),
    }
    Ok(())
}

fn process_h2_regular_header<'a>(
    name: &str,
    val: &'a str,
    state: &mut H2DowngradeState<'a>,
) -> Result<(), SmugglingError> {
    state.regular_header_seen = true;
    if name.bytes().any(|b| b.is_ascii_uppercase()) || !name.bytes().all(is_valid_http_token_byte) {
        return Err(SmugglingError::HttpSmugglingRejected);
    }

    match name {
        "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection" | "upgrade" => {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        "te" if !val.eq_ignore_ascii_case("trailers") => {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        "host" => {
            if state.host.is_some() {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            let parsed = ValidatedAuthority::<HostHeader>::parse(val)
                .map_err(|_| SmugglingError::HttpSmugglingRejected)?;
            state.host = Some(parsed);
        }
        "content-length" => {
            if state.declared_cl.is_some()
                || val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(SmugglingError::HttpSmugglingRejected);
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| SmugglingError::HttpSmugglingRejected)?;
            state.declared_cl = Some(parsed);
        }
        _ => {}
    }
    Ok(())
}

fn validate_h2_downgrade_completeness(
    state: &H2DowngradeState<'_>,
    actual_body_len: usize,
) -> Result<(), SmugglingError> {
    let Some(method) = state.method else {
        return Err(SmugglingError::HttpSmugglingRejected);
    };

    if method == "CONNECT" {
        // RFC 9113 §8.5: طلب CONNECT يتطلب :authority ويحظر :scheme و :path وأي content-length أو جسم
        if state.authority.is_none()
            || state.scheme.is_some()
            || state.path.is_some()
            || state.declared_cl.is_some()
            || actual_body_len > 0
        {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
    } else {
        // RFC 9113 §8.3.1: جميع الطلبات غير CONNECT تتطلب :method و :scheme (`http`/`https`) و :path
        let (Some(scheme), Some(path)) = (state.scheme, state.path) else {
            return Err(SmugglingError::HttpSmugglingRejected);
        };
        if !matches!(scheme, "http" | "https") {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        let valid_path = path.starts_with('/') || (method == "OPTIONS" && path == "*");
        if !valid_path {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
    }

    // RFC 9113 §8.3.1: يجب حضور :authority أو host على الأقل، وتطابقهما القياسي عند اجتماعهما
    match (&state.authority, &state.host) {
        (None, None) => return Err(SmugglingError::HttpSmugglingRejected),
        (Some(auth), Some(h)) if auth != h => {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        _ => {}
    }

    match state.declared_cl {
        Some(cl) if cl != actual_body_len => Err(SmugglingError::HttpSmugglingRejected),
        None if actual_body_len > 0 => Err(SmugglingError::HttpSmugglingRejected),
        _ => Ok(()),
    }
}

/// يتحقق من ترويسات `HTTP/2` قبل أي خفض (`Downgrade`) إلى `HTTP/1.1` لمنع `H2.CL` و `H2.TE`:
/// - يفرض مرحلة الترويسات الزائفة (`:method`، `:scheme`، `:authority`، `:path`) قبل أي ترويسة
///   عادية وفق `RFC 9113 §8.3`، ويرفض تكرارها أو أي ترويسة زائفة مجهولة/استجابية مثل `:status`.
/// - يفرض قواعد `RFC 9113 §8.5` لطلبات `CONNECT` (إلزام `:authority` وحظر `:scheme` و`:path`
///   وأي `content-length` أو جسم غير فارغ)، وقواعد `RFC 9113 §8.3.1` لبقية الطلبات (إلزام `:method`
///   و`:scheme` الحصري على `http`/`https` و`:path` خالٍ من `#` والبايتات غير ASCII ويبدأ بـ `/`
///   أو يساوي `*` حصريًا مع `OPTIONS`).
/// - يرفض أحرف `\r` أو `\n` أو `\0` داخل الأسماء أو القيم (حقن CRLF عبر HTTP/2).
/// - يرفض الأسماء المحتوية على أحرف كبيرة (RFC 9113 §8.2.1).
/// - يفرض تطابق `content-length` المصرَّح به مع الطول الفعلي للجسم `actual_body_len`.
pub fn validate_h2_downgrade_headers(
    headers: &[(&str, &str)],
    actual_body_len: usize,
) -> Result<(), SmugglingError> {
    let mut state = H2DowngradeState::default();

    for &(name, val) in headers {
        if name.is_empty() {
            return Err(SmugglingError::HttpSmugglingRejected);
        }
        validate_h2_header_value(val)?;
        if name.starts_with(':') {
            process_h2_pseudo_header(name, val, &mut state)?;
        } else {
            process_h2_regular_header(name, val, &mut state)?;
        }
    }

    validate_h2_downgrade_completeness(&state, actual_body_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_body_iter_rejects_oversized_crlf_less_and_edge_headers() {
        let limits = ChunkedDecodeLimits::default();

        // 4 MiB CRLF-less bodies (all-hex and non-hex) reject immediately on first next().
        let hex_flood = vec![b'a'; 4 * 1024 * 1024];
        let mut iter_hex = ChunkedBodyIter::new(&hex_flood, limits);
        assert_eq!(
            iter_hex.next(),
            Some(Err(SmugglingError::MalformedChunkedBody))
        );
        assert_eq!(iter_hex.next(), None);

        let non_hex_flood = vec![b'x'; 4 * 1024 * 1024];
        let mut iter_non_hex = ChunkedBodyIter::new(&non_hex_flood, limits);
        assert_eq!(
            iter_non_hex.next(),
            Some(Err(SmugglingError::MalformedChunkedBody))
        );
        assert_eq!(iter_non_hex.next(), None);

        // usize::MAX hex, 17-digit hex overflow, extensions, bare LF/CR, empty/truncated headers.
        let max_hex = format!("{:x}\r\n", usize::MAX);
        let overflow_hex = format!("1{:0width$}\r\n", 0, width = (usize::BITS as usize) / 4);
        for bad in [
            max_hex.as_bytes(),
            overflow_hex.as_bytes(),
            b"5;ext=1\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"5\nhello\r\n0\r\n\r\n".as_slice(),
            b"5\rhello\r\n0\r\n\r\n".as_slice(),
            b"\r\n0\r\n\r\n".as_slice(),
            b"5".as_slice(),
            b"5\r".as_slice(),
            b"".as_slice(),
        ] {
            let mut iter = ChunkedBodyIter::new(bad, limits);
            assert_eq!(
                iter.next(),
                Some(Err(SmugglingError::MalformedChunkedBody)),
                "expected MalformedChunkedBody for {bad:?}"
            );
            assert_eq!(iter.next(), None);
        }
    }

    #[test]
    fn parse_http1_framing_single_pass_rejects_smuggling_edge_cases() {
        assert_eq!(
            parse_http1_framing(
                "POST /api HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\n"
            ),
            Ok(Http1Framing::ContentLength(5))
        );
        assert_eq!(
            parse_http1_framing("GET /legacy HTTP/1.0\r\n\r\n"),
            Ok(Http1Framing::NoBody)
        );

        for bad in [
            "",
            "\r\n\r\n",
            "GET / HTTP/1.1\nHost: example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\n\r\n",
            "GET / HTTP/1.1\rHost: example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\r\n",
            "GET /\0 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\0\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET /admin HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\nHost: example.com\r\n\r\n",
        ] {
            assert_eq!(
                parse_http1_framing(bad),
                Err(SmugglingError::HttpSmugglingRejected),
                "expected HttpSmugglingRejected for {bad:?}"
            );
        }
    }

    #[test]
    fn parse_http1_framing_rejects_non_ascii_and_fragment_targets() {
        for bad in [
            "GET /admin/\u{00e9} HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET /admin#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
        ] {
            assert_eq!(
                parse_http1_framing(bad),
                Err(SmugglingError::HttpSmugglingRejected),
                "expected HttpSmugglingRejected for {bad:?}"
            );
        }
    }
}
