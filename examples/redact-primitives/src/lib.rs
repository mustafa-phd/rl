//! بدائيات حجب الأسرار وتحليل السجلات الصفرية النسخ (`Cow<'a, str>`) للمستوى 1 بصفر تبعيات خارجية.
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

use std::borrow::Cow;

/// الحد الأقصى لعمق تداخل حاويات JSON (`{...}` / `[...]`) في الماسح التكراري قبل الفشل المغلق.
pub const MAX_JSON_NESTING_DEPTH: usize = 64;

/// مستوى السجل القياسي المدعوم عبر مشاريع المستوى 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Audit,
}

impl LogLevel {
    /// يحلّل نص المستوى دون تخصيص على الكومة عند النجاح.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "INFO" => Some(Self::Info),
            "WARN" => Some(Self::Warn),
            "ERROR" => Some(Self::Error),
            "AUDIT" => Some(Self::Audit),
            _ => None,
        }
    }

    /// التسمية المعيارية الثابتة للمستوى.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Audit => "AUDIT",
        }
    }
}

/// يقتطع أطول بادئة `UTF-8` صالحة لا يتجاوز طولها بالبايتات `max_bytes` دون أي `panic!`.
pub fn safe_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    if max_bytes >= text.len() {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// يتحقق إن كان البايت ASCII صالحًا كجزء من اسم مفتاح غير مقتبس.
#[inline]
const fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// يتحقق إن كان اسم المفتاح يحوي مقطعًا حساسًا (غير حسّاس لحالة الأحرف) مع تفكيك الفواصل
/// (`_`, `-`, `.`) وحدود `camelCase` دون إيجابيات كاذبة على كلمات ملتصقة مثل `notasecret` أو `notatoken`.
pub fn is_sensitive_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return false;
    }

    let mut has_key_word = false;
    let mut has_key_qualifier = false;

    let mut seg_start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let is_sep = !at_end && !bytes[i].is_ascii_alphanumeric();
        let is_camel_split = !at_end
            && i > seg_start
            && bytes[i].is_ascii_uppercase()
            && (bytes[i - 1].is_ascii_lowercase()
                || (bytes[i - 1].is_ascii_uppercase()
                    && i + 1 < bytes.len()
                    && bytes[i + 1].is_ascii_lowercase()));

        if at_end || is_sep || is_camel_split {
            if i > seg_start {
                let seg = &key[seg_start..i];
                if is_direct_sensitive_segment(seg) {
                    return true;
                }
                if seg.eq_ignore_ascii_case("key") || seg.eq_ignore_ascii_case("keys") {
                    has_key_word = true;
                } else if is_key_qualifier_segment(seg) {
                    has_key_qualifier = true;
                }
            }
            seg_start = if is_sep { i + 1 } else { i };
        }
        i += 1;
    }

    has_key_word && has_key_qualifier
}

#[inline]
fn is_direct_sensitive_segment(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("secret")
        || seg.eq_ignore_ascii_case("secrets")
        || seg.eq_ignore_ascii_case("token")
        || seg.eq_ignore_ascii_case("tokens")
        || seg.eq_ignore_ascii_case("password")
        || seg.eq_ignore_ascii_case("passwords")
        || seg.eq_ignore_ascii_case("passwd")
        || seg.eq_ignore_ascii_case("pwd")
        || seg.eq_ignore_ascii_case("apikey")
        || seg.eq_ignore_ascii_case("authorization")
        || seg.eq_ignore_ascii_case("credential")
        || seg.eq_ignore_ascii_case("credentials")
        || seg.eq_ignore_ascii_case("bearer")
        || seg.eq_ignore_ascii_case("cookie")
}

#[inline]
fn is_key_qualifier_segment(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("api")
        || seg.eq_ignore_ascii_case("access")
        || seg.eq_ignore_ascii_case("private")
        || seg.eq_ignore_ascii_case("signing")
        || seg.eq_ignore_ascii_case("encryption")
        || seg.eq_ignore_ascii_case("master")
        || seg.eq_ignore_ascii_case("session")
        || seg.eq_ignore_ascii_case("auth")
}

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
/// ويعيد الإزاحة التي تلي علامة الاقتباس الختامية (أو نهاية النص إن لم تُغلق).
fn scan_quoted_end(input: &str, start: usize, quote: u8) -> usize {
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
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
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
                    b'{' => {
                        if depth == MAX_JSON_NESTING_DEPTH {
                            return bytes.len();
                        }
                        expected_close[depth] = b'}';
                        depth += 1;
                        i += 1;
                    }
                    b'[' => {
                        if depth == MAX_JSON_NESTING_DEPTH {
                            return bytes.len();
                        }
                        expected_close[depth] = b']';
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
        let vq = bytes[val_start];
        let mut cur = val_start + 1;
        while cur < bytes.len() {
            if bytes[cur] == b'\\' && cur + 1 < bytes.len() {
                let next_len = input[cur + 1..].chars().next().map_or(1, char::len_utf8);
                cur += 1 + next_len;
                continue;
            }
            if bytes[cur] == vq {
                return Some((cur + 1, false));
            }
            cur += 1;
        }
        // اقتباس غير مغلق: فشل مغلق حتى نهاية المدخل لمنع أي تسريب.
        return Some((bytes.len(), true));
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

/// يحجب جميع الأسرار في `input` عبر ماسح معجمي صفري النسخ (`Cow<'a, str>`).
///
/// يعيد `Cow::Borrowed(input)` دون أي تخصيص على الكومة إذا لم يُكتشف أي سر.
pub fn redact_secrets<'a>(input: &'a str) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];

        // 1) مفتاح مقتبس (JSON أو قاموس باقتباس مفرد): `"secret": "abc"`, `"secrets": ["s1", "s2"]`,
        //    `"secret":\n  "top_secret"`, أو `'secret': 'abc'`.
        if b == b'"' || b == b'\'' {
            let quote = b;
            let key_token_end = scan_quoted_end(input, idx, quote);
            if key_token_end >= idx + 2 && bytes[key_token_end - 1] == quote {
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

                if sep_pos < bytes.len()
                    && matches!(bytes[sep_pos], b':' | b'=')
                    && is_sensitive_key(inner_key)
                {
                    let is_json = quote == b'"' && bytes[sep_pos] == b':';
                    let val_start = if is_json {
                        skip_json_ws(input, sep_pos + 1)
                    } else {
                        skip_horizontal_ws(input, sep_pos + 1)
                    };

                    let (val_end, replacement) = if is_json {
                        (scan_json_value_end(input, val_start), "\"[REDACTED]\"")
                    } else if val_start < bytes.len() && matches!(bytes[val_start], b'"' | b'\'') {
                        let vq = bytes[val_start];
                        let end = scan_quoted_end(input, val_start, vq);
                        let rep = if vq == b'"' {
                            "\"[REDACTED]\""
                        } else {
                            "'[REDACTED]'"
                        };
                        (end, rep)
                    } else {
                        let end = scan_unquoted_value_end(input, val_start, false);
                        (end, "[REDACTED]")
                    };

                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    buf.push_str(&input[last_copied..val_start]);
                    buf.push_str(replacement);
                    last_copied = val_end;
                    idx = val_end;
                    continue;
                }
            }
            // ليس مفتاحًا حساسًا: نتقدّم بايتًا واحدًا لمسح المفاتيح الداخلية داخل كائنات/سلاسل غير حساسة.
            idx += 1;
            continue;
        }

        // 2) مفتاح غير مقتبس أو مخطط مصادقة مستقل (`Bearer <token>`, `Basic "<b64>"`, ...)
        if is_key_byte(b) {
            let key_start = idx;
            while idx < bytes.len() && is_key_byte(bytes[idx]) {
                idx += 1;
            }
            let key_end = idx;
            let key = &input[key_start..key_end];

            // أ) مخطط مصادقة مستقل: `Bearer` يطابق القيم المقتبسة وغير المقتبسة،
            //    و `Digest` يطابق القيم المقتبسة أو معاملات RFC 7616 (`username=...`),
            //    بينما `Basic`/`Token` المستقلة تطابق القيم المقتبسة لحماية النصوص العادية مثل
            //    "token refreshed successfully" و "Digest check failed" من الإيجابيات الكاذبة.
            if let Some((scheme, cred_start)) = match_auth_scheme(input, key_start) {
                let is_quoted_cred =
                    cred_start < bytes.len() && matches!(bytes[cred_start], b'"' | b'\'');
                let is_digest_params =
                    scheme == AuthScheme::Digest && scan_digest_param(input, cred_start).is_some();
                if key.eq_ignore_ascii_case("bearer") || is_quoted_cred || is_digest_params {
                    let (cred_end, replacement) = scan_auth_credential(input, scheme, cred_start);
                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    buf.push_str(&input[last_copied..cred_start]);
                    buf.push_str(replacement);
                    last_copied = cred_end;
                    idx = cred_end;
                    continue;
                }
            }

            // ب) مفتاح-قيمة غير مقتبس: `AWS_SECRET_ACCESS_KEY=abc123`, `secret=ab,cd`, `Authorization: Bearer ...`
            if is_sensitive_key(key) {
                let sep_pos = skip_horizontal_ws(input, key_end);
                if sep_pos < bytes.len() && matches!(bytes[sep_pos], b'=' | b':') {
                    let val_start = skip_horizontal_ws(input, sep_pos + 1);
                    let copy_until = if bytes[sep_pos] == b':' && val_start > sep_pos + 1 {
                        val_start
                    } else {
                        sep_pos + 1
                    };

                    // إذا بدأت القيمة بمخطط مصادقة (`Bearer`/`Basic`/`Token`/`Digest`) نحجب الاعتماد بعده.
                    if let Some((scheme, cred_start)) = match_auth_scheme(input, val_start) {
                        let (cred_end, replacement) =
                            scan_auth_credential(input, scheme, cred_start);
                        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                        buf.push_str(&input[last_copied..cred_start]);
                        buf.push_str(replacement);
                        last_copied = cred_end;
                        idx = cred_end;
                        continue;
                    }

                    let (val_end, replacement) =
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
                            let end = scan_unquoted_value_end(input, val_start, false);
                            (end, "[REDACTED]")
                        };

                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    if copy_until == sep_pos + 1 && sep_pos > key_end {
                        buf.push_str(&input[last_copied..key_end]);
                        buf.push(bytes[sep_pos] as char);
                    } else {
                        buf.push_str(&input[last_copied..copy_until]);
                    }
                    buf.push_str(replacement);
                    last_copied = val_end;
                    idx = val_end;
                    continue;
                }
            }
            continue;
        }

        // تخطّي آمن لحرف UTF-8 كامل
        let ch_len = input[idx..].chars().next().map_or(1, char::len_utf8);
        idx += ch_len;
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[last_copied..]);
            Cow::Owned(buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_level_parse_and_as_str_roundtrip() {
        for (raw, expected) in [
            ("INFO", LogLevel::Info),
            (" WARN ", LogLevel::Warn),
            ("ERROR", LogLevel::Error),
            ("\tAUDIT\n", LogLevel::Audit),
        ] {
            let parsed = LogLevel::parse(raw).expect("valid level");
            assert_eq!(parsed, expected);
            assert_eq!(LogLevel::parse(parsed.as_str()), Some(expected));
        }
        assert_eq!(LogLevel::parse("BOGUS"), None);
        assert_eq!(LogLevel::parse(""), None);
    }

    #[test]
    fn safe_utf8_prefix_never_splits_multibyte_chars() {
        let mixed = "ع🦀!";
        assert_eq!(safe_utf8_prefix(mixed, 0), "");
        assert_eq!(safe_utf8_prefix(mixed, 1), "");
        assert_eq!(safe_utf8_prefix(mixed, 2), "ع");
        assert_eq!(safe_utf8_prefix(mixed, 5), "ع");
        assert_eq!(safe_utf8_prefix(mixed, 6), "ع🦀");
        assert_eq!(safe_utf8_prefix(mixed, 7), "ع🦀!");
        assert_eq!(safe_utf8_prefix(mixed, usize::MAX), "ع🦀!");
    }

    #[test]
    fn json_array_and_nested_sensitive_object_redaction() {
        let arr = redact_secrets(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#);
        assert_eq!(arr, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

        let num_arr = redact_secrets(r#"{"api_key": [1, 2, 3], "ok": true}"#);
        assert_eq!(num_arr, r#"{"api_key": "[REDACTED]", "ok": true}"#);

        let nested_obj =
            redact_secrets(r#"{"secret": {"value": "top_secret", "tags": ["a", "b"]}, "ok": 1}"#);
        assert!(!nested_obj.contains("top_secret"));
        assert_eq!(nested_obj, r#"{"secret": "[REDACTED]", "ok": 1}"#);

        // كائن خارجي غير حساس يواصل النزول لحجب المفاتيح الحساسة الداخلية فقط.
        let non_sensitive_outer =
            redact_secrets(r#"{"outer": {"api_key": "k_99", "user": "alice"}}"#);
        assert_eq!(
            non_sensitive_outer,
            r#"{"outer": {"api_key": "[REDACTED]", "user": "alice"}}"#
        );
    }

    #[test]
    fn json_escaped_delimiters_and_multiline_whitespace() {
        let escaped = redact_secrets(
            r#"{"secrets": ["a]b", "{\"inner\": \"x\\\"y\\\\\"}", [1, {"k": "]"}]], "public": "ok"}"#,
        );
        assert!(!escaped.contains("a]b"));
        assert!(!escaped.contains("inner"));
        assert_eq!(escaped, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

        let multiline = redact_secrets("{\"secret\":\n  \"top_secret\",\n  \"ok\": true}");
        assert!(!multiline.contains("top_secret"));
        assert_eq!(
            multiline,
            "{\"secret\":\n  \"[REDACTED]\",\n  \"ok\": true}"
        );

        let multiline_before_colon = redact_secrets("{\"secret\"\n:\r\n  [\"s1\", \"s2\"]}");
        assert!(!multiline_before_colon.contains("s1"));
        assert_eq!(
            multiline_before_colon,
            "{\"secret\"\n:\r\n  \"[REDACTED]\"}"
        );

        // KV العادي يتوقف عند السطر الجديد ولا يبتلع السطر التالي.
        assert_eq!(
            redact_secrets("token=\nnext=ok"),
            "token=[REDACTED]\nnext=ok"
        );
        assert_eq!(
            redact_secrets("token=\r\nnext=ok"),
            "token=[REDACTED]\r\nnext=ok"
        );
    }

    #[test]
    fn malformed_and_deeply_nested_json_containers_fail_closed() {
        let unclosed_arr = redact_secrets(r#"{"secrets": ["s1", "s2""#);
        assert!(!unclosed_arr.contains("s1"));
        assert!(!unclosed_arr.contains("s2"));
        assert_eq!(unclosed_arr, r#"{"secrets": "[REDACTED]""#);

        let mismatched = redact_secrets(r#"{"secrets": ["s1", "s2"}"#);
        assert!(!mismatched.contains("s1"));
        assert!(!mismatched.contains("s2"));
        assert_eq!(mismatched, r#"{"secrets": "[REDACTED]""#);

        let deep_open = "[".repeat(MAX_JSON_NESTING_DEPTH + 10);
        let deep_close = "]".repeat(MAX_JSON_NESTING_DEPTH + 10);
        let adversarial = format!(r#"{{"secrets": {deep_open}"leaked"{deep_close}}}"#);
        let redacted = redact_secrets(&adversarial);
        assert!(!redacted.contains("leaked"));
        assert_eq!(redacted, r#"{"secrets": "[REDACTED]""#);
    }

    #[test]
    fn quoted_and_unquoted_auth_schemes_in_headers_and_standalone() {
        assert_eq!(
            redact_secrets(r#"Authorization: Bearer "my_secret_token" status=200"#),
            r#"Authorization: Bearer "[REDACTED]" status=200"#
        );
        assert_eq!(
            redact_secrets(r#"Authorization: Bearer "a\"b\\c" status=200"#),
            r#"Authorization: Bearer "[REDACTED]" status=200"#
        );
        assert_eq!(
            redact_secrets("Authorization: Basic 'dXNlcjpwYXNz' ok=1"),
            "Authorization: Basic '[REDACTED]' ok=1"
        );
        assert_eq!(
            redact_secrets(r#"Authorization: Token "tok_123" ok=1"#),
            r#"Authorization: Token "[REDACTED]" ok=1"#
        );
        assert_eq!(
            redact_secrets(r#"Authorization: Digest "realm=\"api\", response=\"abc\"" ok=1"#),
            r#"Authorization: Digest "[REDACTED]" ok=1"#
        );

        // مخططات مستقلة مقتبسة وغير مقتبسة
        assert_eq!(
            redact_secrets(r#"Bearer "my_secret_token" retry=1"#),
            r#"Bearer "[REDACTED]" retry=1"#
        );
        assert_eq!(
            redact_secrets(r#"Basic "dXNlcjpwYXNz" retry=1"#),
            r#"Basic "[REDACTED]" retry=1"#
        );
        assert_eq!(
            redact_secrets(r#"Token "tok_standalone" retry=1"#),
            r#"Token "[REDACTED]" retry=1"#
        );
        assert_eq!(
            redact_secrets("Digest 'dig_standalone' retry=1"),
            "Digest '[REDACTED]' retry=1"
        );
        assert_eq!(
            redact_secrets("req failed Bearer tok_9988 retry=1"),
            "req failed Bearer [REDACTED] retry=1"
        );

        // الحفاظ على النصوص النظيفة دون إيجابيات كاذبة
        let clean = "token refreshed successfully";
        let res = redact_secrets(clean);
        assert!(matches!(res, Cow::Borrowed(_)));
        assert!(std::ptr::eq(res.as_ptr(), clean.as_ptr()));
    }

    #[test]
    fn unified_colon_spacing_preserves_header_spaces() {
        assert_eq!(
            redact_secrets("header token: bearer_secret_42, region=eu"),
            "header token: [REDACTED], region=eu"
        );
        assert_eq!(
            redact_secrets("header token\u{2009}:\u{00A0}sec456, region=eu"),
            "header token\u{2009}:\u{00A0}[REDACTED], region=eu"
        );
        assert_eq!(redact_secrets("token= abc123"), "token=[REDACTED]");
    }

    #[test]
    fn acronym_to_titlecase_sensitive_keys_redact_in_kv_and_json_without_false_positives() {
        let sensitive_keys = [
            "JWTSecret",
            "CSRFToken",
            "DBPassword",
            "HTTPAuthorization",
            "TLSPrivateKey",
            "OAuthToken",
            "SSHPrivateKey",
        ];

        for key in sensitive_keys {
            assert!(
                is_sensitive_key(key),
                "expected `{key}` to be recognized as sensitive"
            );

            let kv = format!("{key}=super_secret_val status=200");
            let kv_redacted = redact_secrets(&kv);
            assert!(!kv_redacted.contains("super_secret_val"));
            assert_eq!(kv_redacted, format!("{key}=[REDACTED] status=200"));

            let json = format!(r#"{{"{key}": "super_secret_val", "ok": true}}"#);
            let json_redacted = redact_secrets(&json);
            assert!(!json_redacted.contains("super_secret_val"));
            assert_eq!(
                json_redacted,
                format!(r#"{{"{key}": "[REDACTED]", "ok": true}}"#)
            );
        }

        // عدم إثارة إيجابيات كاذبة على الكلمات الملتصقة غير الحساسة.
        for clean_key in ["notasecret", "notatoken", "HTMLParser", "HTTPStatus"] {
            assert!(
                !is_sensitive_key(clean_key),
                "expected `{clean_key}` not to be sensitive"
            );
            let kv = format!("{clean_key}=public_val");
            let res = redact_secrets(&kv);
            assert!(matches!(res, Cow::Borrowed(_)));
            assert!(std::ptr::eq(res.as_ptr(), kv.as_ptr()));
        }
    }

    #[test]
    fn rfc7616_digest_auth_params_redact_completely_and_preserve_trailing_fields() {
        let header = concat!(
            r#"Authorization: Digest username="Mufasa", realm="http-auth@example.org", "#,
            r#"uri="/dir/index.html", algorithm=SHA-256, "#,
            r#"nonce="7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", "#,
            r#"nc=00000001, cnonce="f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", "#,
            r#"qop=auth, response="753927fa0e85d155564e2e272a28d180", "#,
            r#"opaque="FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS" status=200"#
        );
        let redacted = redact_secrets(header);
        for leaked in [
            "Mufasa",
            "http-auth@example.org",
            "7ypf/xlj9XXwfDPEoM4URrv",
            "f2/wE4q74E6zIJEtWaHKaf5wv",
            "753927fa0e85d155564e2e272a28d180",
            "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS",
        ] {
            assert!(
                !redacted.contains(leaked),
                "leaked `{leaked}` in `{redacted}`"
            );
        }
        assert_eq!(redacted, "Authorization: Digest [REDACTED] status=200");

        // الاقتباسات المهربة والفواصل داخل القيم المقتبسة
        let escaped = r#"Authorization: Digest username="a\"b, c", response="deadbeef" status=200"#;
        assert_eq!(
            redact_secrets(escaped),
            "Authorization: Digest [REDACTED] status=200"
        );

        // التوقف قبل السطر الجديد وفواصل الحاويات
        assert_eq!(
            redact_secrets("Authorization: Digest username=\"alice\", response=\"r1\"\nnext=ok"),
            "Authorization: Digest [REDACTED]\nnext=ok"
        );
        assert_eq!(
            redact_secrets("Authorization: Digest username=\"alice\",\nnext=ok"),
            "Authorization: Digest [REDACTED],\nnext=ok"
        );
        assert_eq!(
            redact_secrets("[Authorization: Digest username=alice, response=r1]"),
            "[Authorization: Digest [REDACTED]]"
        );
        assert_eq!(
            redact_secrets("Authorization: Digest username=alice, response=r1; next=ok"),
            "Authorization: Digest [REDACTED]; next=ok"
        );

        // الفشل المغلق عند اقتباس غير مغلق
        let unclosed =
            r#"Authorization: Digest username="alice", response="unclosed_secret status=200"#;
        let unclosed_redacted = redact_secrets(unclosed);
        assert!(!unclosed_redacted.contains("alice"));
        assert!(!unclosed_redacted.contains("unclosed_secret"));
        assert_eq!(unclosed_redacted, "Authorization: Digest [REDACTED]");

        // Digest مستقل مع معاملات مقابل نص عادي نظيف
        assert_eq!(
            redact_secrets(r#"Digest username="alice", nonce="n1", response="r1" status=200"#),
            "Digest [REDACTED] status=200"
        );
        let clean_prose = "Digest check failed for payload";
        let prose_res = redact_secrets(clean_prose);
        assert!(matches!(prose_res, Cow::Borrowed(_)));
        assert!(std::ptr::eq(prose_res.as_ptr(), clean_prose.as_ptr()));
    }
}
