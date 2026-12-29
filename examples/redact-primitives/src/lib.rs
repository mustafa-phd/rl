//! بدائيات حجب الأسرار وتحليل السجلات الصفرية النسخ (`Cow<'a, str>`) — **مختبر مرجعي عابر للمستويات (المستويات 2–3+)** بصفر تبعيات خارجية (لأمثلة المستوى 1 الخالصة راجع `examples/level-01-basics/`).
//!
//! - **المسار السريع (`Cow::Borrowed`):** يمسح المدخل في مكانه دون أي تخصيص على الكومة عند غياب الأسرار.
//! - **حفظ صلاحية JSON والحاويات المتوازنة:** يستهلك القيم الحساسة بالكامل — السلاسل مع الهروب (`\"` و `\\`)،
//!   الأرقام، القيم المنطقية، `null`، المصفوفات `[...]`، والكائنات المتداخلة `{...}` بعمق محصور تكراريًا
//!   دون استدعاء ذاتي (`scan_json_value_end`) — ويستبدلها بـ `"[REDACTED]"` مع الفشل المغلق على الحاويات التالفة.
//! - **مسافات JSON متعددة الأسطر (RFC 8259):** يتخطّى `' '` و `'\t'` و `'\n'` و `'\r'` بين المفاتيح
//!   المقتبسة والنقطتين والقيم، بينما يحافظ على حدود السطر في سجلات `key=value` غير المقتبسة (`token=\nnext=ok`).
//! - **مخططات المصادقة المقتبسة وغير المقتبسة:** يدعم `Bearer` و `Basic` و `Token` و `Digest` في الترويسات
//!   والمواضع المستقلة مع القيم غير المقتبسة والمقتبسة مفردًا أو مزدوجًا، وتوحيد الحفاظ على المسافات بعد `:`.

#![forbid(unsafe_code)]

mod html;
mod key_classify;

use std::borrow::Cow;

pub use html::escape_html;
use key_classify::is_key_byte;
pub use key_classify::{LogLevel, is_sensitive_key, safe_utf8_prefix};

/// الحد الأقصى لعمق تداخل حاويات JSON (`{...}` / `[...]`) في الماسح التكراري قبل الفشل المغلق.
pub const MAX_JSON_NESTING_DEPTH: usize = 64;

/// الحد الأقصى لطول مفتاح مقتبس مرشّح للحجب (بالبايت) لضمان زمن خطي صارم `O(n)`.
const MAX_QUOTED_KEY_BYTES: usize = 256;

/// يتخطّى المسافات الأفقية (بما فيها مسافات Unicode دون عبور `\n` أو `\r`) لسجلات KV.
fn skip_horizontal_ws(input: &str, mut idx: usize) -> usize {
    while let Some(ch) = input[idx..].chars().next() {
        if ch.is_whitespace() && ch != '\n' && ch != '\r' {
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    idx
}

/// يتخطّى المسافات البيضاء المسموحة في RFC 8259 لـ JSON (`' '`, `'\t'`, `'\n'`, `'\r'`).
fn skip_json_ws(input: &str, mut idx: usize) -> usize {
    let bytes = input.as_bytes();
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\n' | b'\r') {
        idx += 1;
    }
    idx
}

/// يمسح سلسلة مقتبسة تبدأ عند `start` (`"` أو `'`) مع احترام أحرف الهروب (`\"` و `\\`)،
/// ويعيد `(end, closed)` حيث `end` الإزاحة التي تلي الاقتباس الختامي (أو نهاية النص إن لم تُغلق).
fn scan_quoted_end_checked(input: &str, start: usize, quote: u8) -> (usize, bool) {
    let bytes = input.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            // نتقدّم بحرف UTF-8 كامل بعد `\` حتى يبقى المؤشر دائمًا على حدّ حرف صالح.
            let next_len = input[i + 1..].chars().next().map_or(1, char::len_utf8);
            i += 1 + next_len;
            continue;
        }
        if bytes[i] == quote {
            return (i + 1, true);
        }
        i += 1;
    }
    (bytes.len(), false)
}

#[inline]
fn scan_quoted_end(input: &str, start: usize, quote: u8) -> usize {
    scan_quoted_end_checked(input, start, quote).0
}

/// يمسح قيمة JSON كاملة تبدأ عند `val_start` تكراريًا بعمق محصور (`MAX_JSON_NESTING_DEPTH`):
/// - السلاسل `"..."` مع احترام `\"` و `\\`.
/// - الحاويات المتوازنة `{...}` و `[...]` مع التحقق من تطابق الفواصل.
/// - القيم الأولية (أرقام، `true`/`false`، `null`).
///
/// يفشل بأمان (Fail-Closed) بإرجاع `input.len()` عند الحاويات غير المغلقة أو المتعارضة أو العميقة جدًا.
fn scan_json_value_end(input: &str, val_start: usize) -> usize {
    let bytes = input.as_bytes();
    if val_start >= bytes.len() {
        return bytes.len();
    }

    match bytes[val_start] {
        b'"' => scan_quoted_end(input, val_start, b'"'),
        b'{' | b'[' => {
            let mut expected_close = [0u8; MAX_JSON_NESTING_DEPTH];
            let mut depth = 0usize;
            let mut i = val_start;

            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        i = scan_quoted_end(input, i, b'"');
                    }
                    b'{' | b'[' => {
                        if depth == MAX_JSON_NESTING_DEPTH {
                            return bytes.len();
                        }
                        expected_close[depth] = if bytes[i] == b'{' { b'}' } else { b']' };
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        if depth == 0 || expected_close[depth - 1] != bytes[i] {
                            return bytes.len();
                        }
                        depth -= 1;
                        i += 1;
                        if depth == 0 {
                            return i;
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }

            // حاوية غير مغلقة: فشل مغلق حتى نهاية المدخل دون أي panic أو تسريب.
            bytes.len()
        }
        _ => scan_unquoted_value_end(input, val_start, true),
    }
}

/// تصنيف مخطط المصادقة لتمييز `Digest` (RFC 7616) ذي المعاملات المفصولة بفاصلة عن المخططات أحادية الرمز.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthScheme {
    SingleToken,
    Digest,
}

/// يتحقق هل يبدأ الموضع `pos` بمخطط مصادقة HTTP (`Bearer`, `Basic`, `Token`, `Digest`)
/// متبوعًا بمسافة أفقية وقيمة فعلية (مقتبسة أو غير مقتبسة)، ويعيد نوع المخطط وإزاحة بداية الاعتماد.
fn match_auth_scheme(input: &str, pos: usize) -> Option<(AuthScheme, usize)> {
    const SCHEMES: &[(&str, AuthScheme)] = &[
        ("Bearer", AuthScheme::SingleToken),
        ("Basic", AuthScheme::SingleToken),
        ("Token", AuthScheme::SingleToken),
        ("Digest", AuthScheme::Digest),
    ];
    let rest = &input[pos..];
    for &(scheme, kind) in SCHEMES {
        if rest.len() > scheme.len()
            && rest.as_bytes()[..scheme.len()].eq_ignore_ascii_case(scheme.as_bytes())
        {
            let after_scheme = pos + scheme.len();
            let after_ws = skip_horizontal_ws(input, after_scheme);
            if after_ws > after_scheme && after_ws < input.len() {
                let next_ch = input[after_ws..].chars().next()?;
                if !matches!(
                    next_ch,
                    '\n' | '\r' | '=' | ':' | ';' | '&' | ')' | ']' | '}' | ','
                ) {
                    return Some((kind, after_ws));
                }
            }
        }
    }
    None
}

/// يمسح معامل RFC 7616 `Digest` واحدًا بصيغة `token=value` أو `token="quoted"` دون أي تخصيص.
///
/// يعيد `Some((end, unclosed_quote))` عند مطابقة معامل صالح، و `None` إذا لم يبدأ الموضع بـ `token=`.
fn scan_digest_param(input: &str, start: usize) -> Option<(usize, bool)> {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() && is_key_byte(bytes[i]) {
        i += 1;
    }
    if i == start {
        return None;
    }

    let eq_pos = skip_horizontal_ws(input, i);
    if eq_pos >= bytes.len() || bytes[eq_pos] != b'=' {
        return None;
    }

    let val_start = skip_horizontal_ws(input, eq_pos + 1);
    if val_start >= bytes.len()
        || matches!(
            bytes[val_start],
            b'\n' | b'\r' | b';' | b'&' | b')' | b']' | b'}' | b','
        )
    {
        return Some((val_start, false));
    }

    if matches!(bytes[val_start], b'"' | b'\'') {
        let (end, closed) = scan_quoted_end_checked(input, val_start, bytes[val_start]);
        return Some((end, !closed));
    }

    // قيمة غير مقتبسة داخل معامل Digest (مثل `algorithm=SHA-256` أو `nc=00000001` أو `qop=auth`).
    let mut cur = val_start;
    for (rel, ch) in input[val_start..].char_indices() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | '&' | ')' | ']' | '}' | '"' | '\'') {
            return Some((val_start + rel, false));
        }
        cur = val_start + rel + ch.len_utf8();
    }
    Some((cur, false))
}

/// يمسح قائمة معاملات RFC 7616 `Digest` المفصولة بفاصلة (`token=value` و `token="quoted"`)
/// تكراريًا دون تخصيص، ويفشل بأمان (Fail-Closed) عند الاقتباسات غير المغلقة، ويتوقف قبل
/// الأسطر الجديدة غير المهربة وفواصل الحاويات والحقول اللاحقة المفصولة بمسافة مثل `status=200`.
fn scan_digest_params_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let (mut end, unclosed) = scan_digest_param(input, start)?;
    if unclosed {
        return Some(bytes.len());
    }

    loop {
        let after_ws = skip_horizontal_ws(input, end);
        if after_ws >= bytes.len() || bytes[after_ws] != b',' {
            break;
        }
        let next_start = skip_horizontal_ws(input, after_ws + 1);
        match scan_digest_param(input, next_start) {
            Some((next_end, next_unclosed)) => {
                end = next_end;
                if next_unclosed {
                    return Some(bytes.len());
                }
            }
            None => break,
        }
    }

    Some(end)
}

/// يمسح قيمة اعتماد بعد مخطط مصادقة سواء كانت مقتبسة (`"..."` / `'...'`) أو معاملات `Digest`
/// (RFC 7616) أو رمزًا مفردًا غير مقتبس.
fn scan_auth_credential(
    input: &str,
    scheme: AuthScheme,
    cred_start: usize,
) -> (usize, &'static str) {
    let bytes = input.as_bytes();
    if cred_start < bytes.len() && matches!(bytes[cred_start], b'"' | b'\'') {
        let vq = bytes[cred_start];
        let end = scan_quoted_end(input, cred_start, vq);
        let rep = if vq == b'"' {
            "\"[REDACTED]\""
        } else {
            "'[REDACTED]'"
        };
        (end, rep)
    } else if scheme == AuthScheme::Digest {
        let end = scan_digest_params_end(input, cred_start)
            .unwrap_or_else(|| scan_unquoted_value_end(input, cred_start, false));
        (end, "[REDACTED]")
    } else {
        (
            scan_unquoted_value_end(input, cred_start, false),
            "[REDACTED]",
        )
    }
}

/// يمسح نهاية قيمة غير مقتبسة.
///
/// - في سياق JSON (`is_json_context == true`) تُعدّ الفاصلة `,` فاصل حقول بنيويًا.
/// - في سياق KV العادي (`secret=ab,cd`) تُعامل الفاصلة الملتصقة كجزء من السر لمنع تسريب `cd`،
///   ولا تُوقف القيمة إلا عند الفاصلة المتبوعة بمسافة بيضاء (مثل `token: val, region=eu`) أو عند
///   المسافات البيضاء أو فواصل الحاويات (`;`, `&`, `)`, `]`, `}`, `"`, `'`).
fn scan_unquoted_value_end(input: &str, val_start: usize, is_json_context: bool) -> usize {
    for (rel, ch) in input[val_start..].char_indices() {
        let abs = val_start + rel;
        if ch.is_whitespace() || matches!(ch, ';' | '&' | ')' | ']' | '}' | '"' | '\'') {
            return abs;
        }
        if ch == ',' {
            if is_json_context {
                return abs;
            }
            let after_comma = abs + 1;
            if input[after_comma..]
                .chars()
                .next()
                .is_some_and(char::is_whitespace)
            {
                return abs;
            }
        }
    }
    input.len()
}

enum RedactionTarget<'out> {
    Heap(Option<String>),
    Stack(&'out mut [u8], usize, bool),
}

struct RedactionWriter<'a, 'out> {
    input: &'a str,
    target: RedactionTarget<'out>,
    last_copied: usize,
}

impl<'a, 'out> RedactionWriter<'a, 'out> {
    #[inline]
    fn push_str(&mut self, s: &str) {
        match &mut self.target {
            RedactionTarget::Heap(out) => out
                .get_or_insert_with(|| String::with_capacity(self.input.len()))
                .push_str(s),
            RedactionTarget::Stack(out, len, truncated) => {
                if *truncated || s.is_empty() {
                    return;
                }
                let rem = out.len() - *len;
                let fit = if s.len() <= rem {
                    s.len()
                } else {
                    *truncated = true;
                    s.floor_char_boundary(rem)
                };
                out[*len..*len + fit].copy_from_slice(&s.as_bytes()[..fit]);
                *len += fit;
            }
        }
    }

    #[inline]
    fn emit(&mut self, copy_until: usize, val_end: usize, replacement: &str) {
        self.push_str(&self.input[self.last_copied..copy_until]);
        self.push_str(replacement);
        self.last_copied = val_end;
    }

    #[inline]
    fn emit_compact_sep(&mut self, key_end: usize, sep: u8, val_end: usize, replacement: &str) {
        self.push_str(&self.input[self.last_copied..key_end]);
        let mut sep_buf = [0u8; 4];
        self.push_str((sep as char).encode_utf8(&mut sep_buf));
        self.push_str(replacement);
        self.last_copied = val_end;
    }

    #[inline]
    fn finish_cow(self) -> Cow<'a, str> {
        match self.target {
            RedactionTarget::Heap(Some(mut buf)) => {
                buf.push_str(&self.input[self.last_copied..]);
                Cow::Owned(buf)
            }
            _ => Cow::Borrowed(self.input),
        }
    }

    #[inline]
    fn finish_stack(mut self) -> &'out str {
        self.push_str(&self.input[self.last_copied..]);
        match self.target {
            RedactionTarget::Stack(out, len, _) => core::str::from_utf8(&out[..len]).unwrap_or(""),
            RedactionTarget::Heap(_) => "",
        }
    }
}

/// ماسح اقتباسات خطي الزمن `O(n)` بحالة ثابتة يحدّ طول المفاتيح المقتبسة ويتتبّع
/// حدود الاقتباسات المغلقة وغير المغلقة لمنع إعادة المسح التربيعي `O(n^2)`.
#[derive(Default)]
struct LinearQuoteScanner {
    double_quote: Option<(usize, Option<usize>)>,
    single_quote: Option<(usize, Option<usize>)>,
}

impl LinearQuoteScanner {
    fn scan_quoted_key_end(&mut self, input: &str, start: usize, quote: u8) -> Option<usize> {
        let slot = if quote == b'"' {
            &mut self.double_quote
        } else {
            &mut self.single_quote
        };
        let close_idx = match *slot {
            Some((cached_start, None)) if start >= cached_start => return None,
            Some((cached_start, Some(c))) if start >= cached_start && start < c => Some(c),
            _ => {
                let (end, closed) = scan_quoted_end_checked(input, start, quote);
                let found = closed.then_some(end - 1);
                *slot = Some((start, found));
                found
            }
        }?;
        (close_idx.saturating_sub(start + 1) <= MAX_QUOTED_KEY_BYTES).then_some(close_idx + 1)
    }
}

#[inline]
fn scan_quoted_or_unquoted_value(input: &str, val_start: usize) -> (usize, &'static str) {
    let bytes = input.as_bytes();
    if val_start < bytes.len() && matches!(bytes[val_start], b'"' | b'\'') {
        let vq = bytes[val_start];
        let end = scan_quoted_end(input, val_start, vq);
        let rep = if vq == b'"' {
            "\"[REDACTED]\""
        } else {
            "'[REDACTED]'"
        };
        (end, rep)
    } else {
        (
            scan_unquoted_value_end(input, val_start, false),
            "[REDACTED]",
        )
    }
}

/// المرحلة 1: حجب مفاتيح JSON أو القواميس المقتبسة (`"secret": "abc"`, `'secret': 'abc'`).
#[inline]
fn try_redact_quoted_key(
    input: &str,
    idx: usize,
    quote_scanner: &mut LinearQuoteScanner,
    writer: &mut RedactionWriter<'_, '_>,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let quote = bytes[idx];
    let key_token_end = quote_scanner.scan_quoted_key_end(input, idx, quote)?;
    let inner_key = &input[idx + 1..key_token_end - 1];
    let sep_pos = if quote == b'"' {
        let json_sep = skip_json_ws(input, key_token_end);
        if json_sep < bytes.len() && bytes[json_sep] == b':' {
            json_sep
        } else {
            skip_horizontal_ws(input, key_token_end)
        }
    } else {
        skip_horizontal_ws(input, key_token_end)
    };

    if sep_pos >= bytes.len()
        || !matches!(bytes[sep_pos], b':' | b'=')
        || !is_sensitive_key(inner_key)
    {
        return None;
    }

    let is_json = quote == b'"' && bytes[sep_pos] == b':';
    let val_start = if is_json {
        skip_json_ws(input, sep_pos + 1)
    } else {
        skip_horizontal_ws(input, sep_pos + 1)
    };
    let (val_end, replacement) = if is_json {
        (scan_json_value_end(input, val_start), "\"[REDACTED]\"")
    } else {
        scan_quoted_or_unquoted_value(input, val_start)
    };
    writer.emit(val_start, val_end, replacement);
    Some(val_end)
}

/// المرحلة 2أ: حجب مخطط مصادقة مستقل (`Bearer <token>`, `Basic "<b64>"`, `Digest username=...`).
#[inline]
fn try_redact_standalone_auth(
    input: &str,
    key: &str,
    key_start: usize,
    writer: &mut RedactionWriter<'_, '_>,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let (scheme, cred_start) = match_auth_scheme(input, key_start)?;
    let is_quoted_cred = cred_start < bytes.len() && matches!(bytes[cred_start], b'"' | b'\'');
    let is_digest_params =
        scheme == AuthScheme::Digest && scan_digest_param(input, cred_start).is_some();
    if !(key.eq_ignore_ascii_case("bearer") || is_quoted_cred || is_digest_params) {
        return None;
    }
    let (cred_end, replacement) = scan_auth_credential(input, scheme, cred_start);
    writer.emit(cred_start, cred_end, replacement);
    Some(cred_end)
}

/// المرحلة 2ب: حجب أزواج مفتاح-قيمة غير مقتبسة (`AWS_SECRET_ACCESS_KEY=abc`, `Authorization: Bearer ...`).
#[inline]
fn try_redact_unquoted_key(
    input: &str,
    key_end: usize,
    writer: &mut RedactionWriter<'_, '_>,
) -> Option<usize> {
    let bytes = input.as_bytes();
    let sep_pos = skip_horizontal_ws(input, key_end);
    if sep_pos >= bytes.len() || !matches!(bytes[sep_pos], b'=' | b':') {
        return None;
    }
    let val_start = skip_horizontal_ws(input, sep_pos + 1);
    if let Some((scheme, cred_start)) = match_auth_scheme(input, val_start) {
        let (cred_end, replacement) = scan_auth_credential(input, scheme, cred_start);
        writer.emit(cred_start, cred_end, replacement);
        return Some(cred_end);
    }

    let copy_until = if bytes[sep_pos] == b':' && val_start > sep_pos + 1 {
        val_start
    } else {
        sep_pos + 1
    };
    let (val_end, replacement) = scan_quoted_or_unquoted_value(input, val_start);
    if copy_until == sep_pos + 1 && sep_pos > key_end {
        writer.emit_compact_sep(key_end, bytes[sep_pos], val_end, replacement);
    } else {
        writer.emit(copy_until, val_end, replacement);
    }
    Some(val_end)
}

fn scan_and_redact(input: &str, writer: &mut RedactionWriter<'_, '_>) {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    let mut quote_scanner = LinearQuoteScanner::default();

    while idx < bytes.len() {
        let b = bytes[idx];

        if b == b'"' || b == b'\'' {
            if let Some(next_idx) = try_redact_quoted_key(input, idx, &mut quote_scanner, writer) {
                idx = next_idx;
            } else {
                // ليس مفتاحًا حساسًا: نتقدّم بايتًا واحدًا لمسح المفاتيح الداخلية.
                idx += 1;
            }
            continue;
        }

        if is_key_byte(b) {
            let key_start = idx;
            while idx < bytes.len() && is_key_byte(bytes[idx]) {
                idx += 1;
            }
            let key_end = idx;
            let key = &input[key_start..key_end];

            if let Some(next_idx) = try_redact_standalone_auth(input, key, key_start, writer) {
                idx = next_idx;
            } else if is_sensitive_key(key)
                && let Some(next_idx) = try_redact_unquoted_key(input, key_end, writer)
            {
                idx = next_idx;
            }
            continue;
        }

        // تخطّي آمن لحرف UTF-8 كامل
        let ch_len = input[idx..].chars().next().map_or(1, char::len_utf8);
        idx += ch_len;
    }
}

/// يحجب جميع الأسرار في `input` عبر ماسح معجمي صفري النسخ (`Cow<'a, str>`).
///
/// يعيد `Cow::Borrowed(input)` دون أي تخصيص على الكومة إذا لم يُكتشف أي سر.
pub fn redact_secrets<'a>(input: &'a str) -> Cow<'a, str> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }

    let mut writer = RedactionWriter {
        input,
        target: RedactionTarget::Heap(None),
        last_copied: 0,
    };
    scan_and_redact(input, &mut writer);
    writer.finish_cow()
}

/// يحجب جميع الأسرار في `input` ويكتب الناتج مباشرةً داخل مخزن مكدّس ثابت `out`
/// بصفر تخصيصات كومة وبقصّ آمن على حدود `UTF-8` عند امتلاء المخزن.
pub fn redact_secrets_into<'out>(input: &str, out: &'out mut [u8]) -> &'out str {
    if input.is_empty() || out.is_empty() {
        return "";
    }

    let mut writer = RedactionWriter {
        input,
        target: RedactionTarget::Stack(out, 0, false),
        last_copied: 0,
    };
    scan_and_redact(input, &mut writer);
    writer.finish_stack()
}

#[cfg(test)]
mod lib_tests;
