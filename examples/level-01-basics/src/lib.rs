//! أمثلة المستوى 1 الخالصة (`level-01-basics`) — مكتبة ودوال مقتضبة بصياغة المستوى 1 فقط.
//!
//! لا تستخدم هذه الحزمة أي مفاهيم من المستويين 2 أو 3 (لا `struct`، لا `enum` مخصّص،
//! لا `impl`، لا `trait`، لا `Cell`، لا `impl Iterator`، ولا محلّلات CLI معقّدة).
//!
//! للمقارنة المتقدّمة بعد إتمام المستويات 1–3، راجع الحزم المرجعية العابرة للمستويات:
//! `level-01-log-scanner` و`level-01-borrow-lab` و`redact-primitives` و`bounded-io-primitives`.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};

/// يعيد الشريحة الأطول بالبايتات بين `a` و`b` دون أي نسخ أو تخصيص.
/// عند تساوي الطول يعيد `a`.
pub fn longest_slice<'a>(a: &'a str, b: &'a str) -> &'a str {
    if b.len() > a.len() { b } else { a }
}

/// يعيد أطول بادئة `UTF-8` صالحة من `text` لا تتجاوز `max_bytes` بايتًا دون `panic!`.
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

/// يقسّم سطرًا بصيغة `"key=value"` إلى زوج `(&str, &str)` صفري النسخ عند أول `'='`.
pub fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let (raw_key, raw_val) = line.split_once('=')?;
    let key = raw_key.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, raw_val.trim()))
}

/// يستخرج الحقل التالي حتى الفاصل `sep` ويقدّم `cursor` لما بعده، محافظًا على العمر `'a`.
pub fn take_field<'a>(cursor: &mut &'a str, sep: char) -> &'a str {
    if let Some((head, tail)) = cursor.split_once(sep) {
        *cursor = tail;
        head
    } else {
        let rest = *cursor;
        *cursor = "";
        rest
    }
}

/// يضمّ مقطعًا مفردًا آمنًا إلى `base` باستخدام `Path::components()` لمنع اجتياز المسار (`..`).
pub fn safe_join_segment(base: &Path, segment: &str) -> Option<PathBuf> {
    if segment.is_empty() || segment.contains(['/', '\\']) {
        return None;
    }
    let mut parts = Path::new(segment).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(name)), None) => Some(base.join(name)),
        _ => None,
    }
}

/// مثال مبسّط لـ `Cow<'a, str>`: يستعير السطر النظيف دون تخصيص، ولا يخصّص `String`
/// إلا عند وجود `token=` أو `secret=` في السطر.
pub fn simple_redact_kv<'a>(line: &'a str) -> Cow<'a, str> {
    let Some((key, _val)) = split_key_value(line) else {
        return Cow::Borrowed(line);
    };
    if key.eq_ignore_ascii_case("token") || key.eq_ignore_ascii_case("secret") {
        let mut out = String::from(key);
        out.push_str("=[REDACTED]");
        Cow::Owned(out)
    } else {
        Cow::Borrowed(line)
    }
}
