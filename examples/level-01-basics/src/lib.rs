//! أمثلة المستوى 1 الخالصة (`level-01-basics`) — مكتبة ودوال مقتضبة بصياغة المستوى 1 فقط.
//!
//! لا تستخدم هذه الحزمة أي مفاهيم من المستويين 2 أو 3 (لا `struct`، لا `enum` مخصّص،
//! لا `impl`، لا `trait`، لا `Option`، لا `Result`، لا `?`، لا `Cow`، لا `HashMap`).
//!
//! للمقارنة المتقدّمة بعد إتمام المستويات 1–3، راجع الحزم المرجعية العابرة للمستويات:
//! `level-01-log-scanner` و`level-01-borrow-lab` و`redact-primitives` و`bounded-io-primitives`.

#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};

/// يعيد الشريحة الأطول بالبايتات بين `a` و`b` دون أي نسخ أو تخصيص.
/// عند تساوي الطول يعيد `a`.
pub fn longest_slice<'a>(a: &'a str, b: &'a str) -> &'a str {
    if b.len() > a.len() { b } else { a }
}

/// يعيد أطول بادئة `UTF-8` صالحة من `text` لا تتجاوز `max_bytes` بايتًا دون `panic!`.
pub use redact_primitives::safe_utf8_prefix;

/// يقسّم سطرًا بصيغة `"key=value"` إلى صف `(ok, key, value)` صفري النسخ عند أول `'='`.
///
/// يعيد `(false, "", "")` عند غياب `'='` أو فراغ المفتاح بعد إزالة المسافات.
pub fn split_key_value(line: &str) -> (bool, &str, &str) {
    let bytes = line.as_bytes();
    let mut eq_idx = bytes.len();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            eq_idx = i;
            break;
        }
        i += 1;
    }
    if eq_idx == bytes.len() {
        return (false, "", "");
    }
    let key = line[..eq_idx].trim();
    if key.is_empty() {
        return (false, "", "");
    }
    let value = line[eq_idx + 1..].trim();
    (true, key, value)
}

/// يستخرج الحقل التالي حتى الفاصل `sep` ويقدّم `cursor` لما بعده، محافظًا على العمر `'a`.
pub fn take_field<'a>(cursor: &mut &'a str, sep: char) -> &'a str {
    let current = *cursor;
    for (idx, ch) in current.char_indices() {
        if ch == sep {
            let head = &current[..idx];
            *cursor = &current[idx + ch.len_utf8()..];
            return head;
        }
    }
    *cursor = "";
    current
}

/// يضمّ مقطعًا مفردًا آمنًا إلى `base` باستخدام `Path::components()` لمنع اجتياز المسار (`..`)،
/// ويعيد `(true, full_path)` عند النجاح أو `(false, PathBuf::new())` عند الرفض.
pub fn safe_join_segment(base: &Path, segment: &str) -> (bool, PathBuf) {
    if segment.is_empty() || segment.contains(['/', '\\']) {
        return (false, PathBuf::new());
    }
    let mut full = PathBuf::from(base);
    let mut normal_count = 0usize;
    for comp in Path::new(segment).components() {
        match comp {
            Component::Normal(name) => {
                normal_count += 1;
                if normal_count > 1 {
                    return (false, PathBuf::new());
                }
                full.push(name);
            }
            _ => return (false, PathBuf::new()),
        }
    }
    if normal_count == 1 {
        (true, full)
    } else {
        (false, PathBuf::new())
    }
}

/// يحجب الأسرار في السطر داخل المخزن `out` عبر [`redact_primitives::redact_secrets`]،
/// ويعيد `true` إذا حدث حجب فعلي و`false` إذا كان السطر نظيفًا دون تخصيص إضافي عند وجود سعة كافية.
pub fn simple_redact_kv(line: &str, out: &mut String) -> bool {
    let masked = redact_primitives::redact_secrets(line);
    let changed = masked.as_ref() != line;
    out.push_str(masked.as_ref());
    changed
}
