//! تدريب 03 — أخطاء مدد الصلاحية والاستعارة في محلّل ترويسات `HTTP` صفري النسخ (`E0515` / `E0106`).
//!
//! المهمة: أصلح الدالتين `extract_header_value` و `select_stricter_policy` بحيث تعيدان شرائح `&str`
//! مستعارة مباشرةً من المدخلات دون تخصيص متغير محلي يُسقط عند الخروج (`dangling reference`)،
//! ومع ربط مدد الصلاحية بدقة.
#![crate_type = "lib"]

/// يستخرج قيمة الترويسة المطلوبة (دون حساسية لحالة أحرف الاسم) من كتلة ترويسات خام بصفر نسخ.
pub fn extract_header_value<'a>(raw_headers: &'a str, target_name: &str) -> Option<&'a str> {
    let normalized = raw_headers.to_string();
    for line in normalized.lines() {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(target_name) {
            return Some(val.trim());
        }
    }
    None
}

/// يتحقق وفق `RFC 9111 §5.2` من وجود توجيه `Cache-Control` غير مقتبس باسم مطابق (دون حساسية لحالة الأحرف)،
/// مع تجاهل النصوص داخل القيم المقتبسة (`quoted-string`) لصدّ تهريب التوجيهات مثل `no-cache="X-Foo, no-store"`.
fn has_cache_directive(header_value: &str, directive_name: &str) -> bool {
    let bytes = header_value.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let name_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b',' | b' ' | b'\t') {
            i += 1;
        }
        let name = &header_value[name_start..i];

        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        let mut has_value = false;
        if i < bytes.len() && bytes[i] == b'=' {
            has_value = true;
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i = (i + 2).min(bytes.len()),
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            } else {
                while i < bytes.len() && bytes[i] != b',' {
                    i += 1;
                }
            }
        }

        if !has_value && name.eq_ignore_ascii_case(directive_name) {
            return true;
        }

        while i < bytes.len() && bytes[i] != b',' {
            i += 1;
        }
    }

    false
}

/// يختار سياسة `Cache-Control` الأكثر تشددًا بين سياستين مستعارتين (`no-store` لها الأولوية).
pub fn select_stricter_policy(primary: &str, fallback: &str) -> &str {
    if has_cache_directive(primary, "no-store") {
        primary
    } else if has_cache_directive(fallback, "no-store") {
        fallback
    } else {
        primary
    }
}
