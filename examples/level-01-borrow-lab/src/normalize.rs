//! وحدة التطبيع وحجب الأسرار بالنسخ عند الكتابة (`Cow<'a, str>`).

use std::borrow::Cow;

use crate::parser::{EventView, Level};

/// حدث مُطبَّع يجمع شرائح مستعارة صفرية النسخ مع رسالة `Cow<'a, str>` لا تُخصَّص إلا عند الحجب.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEvent<'a> {
    pub line_no: usize,
    pub timestamp: &'a str,
    pub level: Level,
    pub service: &'a str,
    pub message: Cow<'a, str>,
}

impl<'a> NormalizedEvent<'a> {
    /// يحوّل `EventView<'a>` إلى `NormalizedEvent<'a>` مع حجب أي أسرار عبر الماسح المعجمي.
    pub fn from_view(view: EventView<'a>) -> Self {
        Self {
            line_no: view.line_no,
            timestamp: view.timestamp,
            level: view.level,
            service: view.service,
            message: redact_token(view.message),
        }
    }

    /// يعيد `true` إذا بقيت الرسالة مستعارة صفرية النسخ دون تخصيص على الكومة.
    pub fn is_zero_copy(&self) -> bool {
        matches!(self.message, Cow::Borrowed(_))
    }
}

#[inline]
const fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// يتحقق إن كان اسم المفتاح يحمل مقطعًا حساسًا (مثل `token`, `secret`, `secrets`, `secret_key`,
/// `aws_secret_access_key`, `password`, `api_key`, `authorization`) دون إيجابيات كاذبة على
/// كلمات ملتصقة مثل `notatoken` أو `notasecret`.
fn is_sensitive_key(key: &str) -> bool {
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
            && bytes[i - 1].is_ascii_lowercase();

        if at_end || is_sep || is_camel_split {
            if i > seg_start {
                let seg = &key[seg_start..i];
                if seg.eq_ignore_ascii_case("secret")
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
                {
                    return true;
                }
                if seg.eq_ignore_ascii_case("key") || seg.eq_ignore_ascii_case("keys") {
                    has_key_word = true;
                } else if seg.eq_ignore_ascii_case("api")
                    || seg.eq_ignore_ascii_case("access")
                    || seg.eq_ignore_ascii_case("private")
                    || seg.eq_ignore_ascii_case("signing")
                    || seg.eq_ignore_ascii_case("encryption")
                    || seg.eq_ignore_ascii_case("master")
                    || seg.eq_ignore_ascii_case("session")
                    || seg.eq_ignore_ascii_case("auth")
                {
                    has_key_qualifier = true;
                }
            }
            seg_start = if is_sep { i + 1 } else { i };
        }
        i += 1;
    }

    has_key_word && has_key_qualifier
}

/// يتخطّى المسافات الأفقية (بما فيها مسافات Unicode دون عبور `\n` أو `\r`) بدءًا من `idx`.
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

/// يمسح سلسلة مقتبسة مع احترام أحرف الهروب (`\"` و `\\`) ويعيد الموضع بعد الاقتباس الختامي.
fn scan_quoted_end(input: &str, start: usize, quote: u8) -> usize {
    let bytes = input.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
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

fn match_auth_scheme(input: &str, pos: usize) -> Option<usize> {
    const SCHEMES: &[&str] = &["Bearer", "Basic", "Token", "Digest"];
    let rest = &input[pos..];
    for &scheme in SCHEMES {
        if rest.len() > scheme.len()
            && rest.as_bytes()[..scheme.len()].eq_ignore_ascii_case(scheme.as_bytes())
        {
            let after_scheme = pos + scheme.len();
            let after_ws = skip_horizontal_ws(input, after_scheme);
            if after_ws > after_scheme && after_ws < input.len() {
                let next_ch = input[after_ws..].chars().next()?;
                if !matches!(
                    next_ch,
                    '\n' | '\r' | '"' | '\'' | ';' | '&' | ')' | ']' | '}' | ','
                ) {
                    return Some(after_ws);
                }
            }
        }
    }
    None
}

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
            if input[abs + 1..]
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

/// يحجب قيم الأسرار والرموز (`token`, `secret`, `secrets`, `secret_key`, `aws_secret_access_key`,
/// `password`, `api_key`, `Authorization: Bearer ...`) عبر ماسح معجمي صفري النسخ (`Cow<'a, str>`).
///
/// - يحافظ على `Cow::Borrowed(input)` دون أي تخصيص عند غياب الأسرار.
/// - يحافظ على صلاحية JSON بإبقاء علامات الاقتباس (`{"token": "[REDACTED]"}`) واحترام الهروب.
/// - يمنع تسريب القيم التي تحتوي فواصل مثل `token=ab,cd`.
pub fn redact_token<'a>(input: &'a str) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];

        if b == b'"' || b == b'\'' {
            let quote = b;
            let key_token_end = scan_quoted_end(input, idx, quote);
            if key_token_end >= idx + 2 && bytes[key_token_end - 1] == quote {
                let inner_key = &input[idx + 1..key_token_end - 1];
                let sep_pos = skip_horizontal_ws(input, key_token_end);
                if sep_pos < bytes.len()
                    && matches!(bytes[sep_pos], b':' | b'=')
                    && is_sensitive_key(inner_key)
                {
                    let val_start = skip_horizontal_ws(input, sep_pos + 1);
                    let is_json = quote == b'"' && bytes[sep_pos] == b':';

                    if is_json && val_start < bytes.len() && bytes[val_start] == b'{' {
                        idx = val_start + 1;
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
                            let end = scan_unquoted_value_end(input, val_start, is_json);
                            let rep = if is_json {
                                "\"[REDACTED]\""
                            } else {
                                "[REDACTED]"
                            };
                            (end, rep)
                        };

                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    buf.push_str(&input[last_copied..val_start]);
                    buf.push_str(replacement);
                    last_copied = val_end;
                    idx = val_end;
                    continue;
                }
            }
            idx += 1;
            continue;
        }

        if is_key_byte(b) {
            let key_start = idx;
            while idx < bytes.len() && is_key_byte(bytes[idx]) {
                idx += 1;
            }
            let key_end = idx;
            let key = &input[key_start..key_end];

            if key.eq_ignore_ascii_case("bearer")
                && let Some(cred_start) = match_auth_scheme(input, key_start)
            {
                let cred_end = scan_unquoted_value_end(input, cred_start, false);
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..cred_start]);
                buf.push_str("[REDACTED]");
                last_copied = cred_end;
                idx = cred_end;
                continue;
            }

            if is_sensitive_key(key) {
                let sep_pos = skip_horizontal_ws(input, key_end);
                if sep_pos < bytes.len() && matches!(bytes[sep_pos], b'=' | b':') {
                    let val_start = skip_horizontal_ws(input, sep_pos + 1);

                    if let Some(cred_start) = match_auth_scheme(input, val_start) {
                        let cred_end = scan_unquoted_value_end(input, cred_start, false);
                        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                        buf.push_str(&input[last_copied..cred_start]);
                        buf.push_str("[REDACTED]");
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
                    buf.push_str(&input[last_copied..key_end]);
                    buf.push(bytes[sep_pos] as char);
                    buf.push_str(replacement);
                    last_copied = val_end;
                    idx = val_end;
                    continue;
                }
            }
            continue;
        }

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
