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
    /// يحوّل `EventView<'a>` إلى `NormalizedEvent<'a>` مع حجب أي قيمة `token=...` عند الحاجة فقط.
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

/// يفحص إن كان الحرف السابق للموضع `pos` يمثّل حدًّا صالحًا لمفتاح (بداية النص أو غير أبجدي رقمي،
/// مما يسمح بـ `token` وكذلك اللواحق مثل `api_token` و `access_token` و `auth-token`،
/// ويرفض الالتصاق العشوائي مثل `notatoken`).
fn is_key_boundary_before(input: &str, pos: usize) -> bool {
    match input[..pos].chars().next_back() {
        None => true,
        Some(ch) => !ch.is_alphanumeric(),
    }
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

/// يحدّد نهاية قيمة السر بدءًا من `val_start` سواء كانت محاطة بعلامتي اقتباس (`"..."` أو `'...'`)
/// أو غير مقتبسة تنتهي عند مسافة بيضاء أو أحد الفواصل (`;`, `,`, `&`, `)`, `]`, `}`).
fn scan_secret_value_end(input: &str, val_start: usize) -> usize {
    let bytes = input.as_bytes();
    if val_start >= bytes.len() {
        return bytes.len();
    }

    let first = bytes[val_start];
    if first == b'"' || first == b'\'' {
        let quote = first;
        let mut idx = val_start + 1;
        while idx < bytes.len() {
            if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
                idx += 2;
                continue;
            }
            if bytes[idx] == quote {
                return idx + 1;
            }
            idx += 1;
        }
        return bytes.len();
    }

    match input[val_start..]
        .find(|ch: char| ch.is_whitespace() || matches!(ch, ';' | ',' | '&' | ')' | ']' | '}'))
    {
        Some(rel_end) => val_start + rel_end,
        None => input.len(),
    }
}

/// يتحقّق إن كان المفتاح الذي يبدأ عند `key_start` مسبوقًا بعلامة اقتباس فاتحة مطابقة لـ `quote`
/// عبر أحرف اسم مفتاح صالحة (مثل `"token"` أو `"access_token"` أو `'auth-token'`).
fn has_matching_opening_quote(input: &str, key_start: usize, quote: u8) -> bool {
    let quote_char = quote as char;
    for ch in input[..key_start].chars().rev() {
        if ch == quote_char {
            return true;
        }
        if !(ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.')) {
            return false;
        }
    }
    false
}

/// يحجب قيم مفاتيح `token` (غير حسّاسة لحالة الأحرف، مثل `token=` و `TOKEN=` و `api_token=`
/// و `token:` والمفاتيح المقتبسة مثل JSON `{"token": "..."}` و `{'token': '...'}`)
/// بالنسخ عند الكتابة (`Cow<'a, str>`).
///
/// - **المسار السريع (Fast Path):** يمسح النص مباشرةً دون أي تخصيص (`to_ascii_lowercase()` ممنوع هنا)
///   ويُعيد `Cow::Borrowed(input)` إن لم يُعثر على أي نمط مفتاح-قيمة صالح لـ `token`.
/// - **المسار المحجوب:** يسمح بعلامة اقتباس ختامية اختيارية (`"` أو `'`) بعد المفتاح عند وجود
///   علامة اقتباس فاتحة مطابقة قبله، ويتخطّى المسافات الأفقية قبل/بعد الفاصل (`=` أو `:`)،
///   ويستهلك القيم المقتبسة (`"..."` أو `'...'`) أو غير المقتبسة حتى المسافة أو فواصل الاستعلام/الحاويات
///   (`;`, `,`, `&`, `)`, `]`, `}`)، مع الحفاظ على حالة أحرف المفتاح وعلامة الاقتباس الختامية والفاصل
///   دون تسريب أي جزء من السر.
pub fn redact_token<'a>(input: &'a str) -> Cow<'a, str> {
    const KEY: &[u8] = b"token";
    let bytes = input.as_bytes();

    if bytes.len() < KEY.len() + 1 {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut last_copied = 0;
    let mut idx = 0;

    while idx + KEY.len() < bytes.len() {
        if bytes[idx..idx + KEY.len()].eq_ignore_ascii_case(KEY)
            && is_key_boundary_before(input, idx)
        {
            let after_key = idx + KEY.len();
            let key_end = if matches!(bytes[after_key], b'"' | b'\'')
                && has_matching_opening_quote(input, idx, bytes[after_key])
            {
                after_key + 1
            } else {
                after_key
            };
            let sep_pos = skip_horizontal_ws(input, key_end);
            if sep_pos < bytes.len() && matches!(bytes[sep_pos], b'=' | b':') {
                let sep = bytes[sep_pos] as char;
                let val_start = skip_horizontal_ws(input, sep_pos + 1);
                let val_end = scan_secret_value_end(input, val_start);

                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..idx]);
                buf.push_str(&input[idx..key_end]);
                buf.push(sep);
                buf.push_str("[REDACTED]");

                last_copied = val_end;
                idx = val_end;
                continue;
            }
        }
        idx += 1;
    }

    match out {
        None => Cow::Borrowed(input),
        Some(mut buf) => {
            buf.push_str(&input[last_copied..]);
            Cow::Owned(buf)
        }
    }
}
