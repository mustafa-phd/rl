//! تدريب 03 — أخطاء مدد الصلاحية والاستعارة في محلّل ترويسات `HTTP` صفري النسخ (`E0515` / `E0106`).
//!
//! المهمة: أصلح الدالتين `extract_header_value` و `select_stricter_policy` بحيث تعيدان شرائح `&str`
//! مستعارة مباشرةً من المدخلات دون تخصيص متغير محلي يُسقط عند الخروج (`dangling reference`)،
//! ومع ربط مدد الصلاحية بدقة.

/// يستخرج قيمة الترويسة المطلوبة (دون حساسية لحالة أحرف الاسم) من كتلة ترويسات خام بصفر نسخ.
pub fn extract_header_value<'a>(raw_headers: &'a str, target_name: &str) -> Option<&'a str> {
    let normalized = raw_headers.to_string();
    for line in normalized.lines() {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(target_name) {
            // خطأ مقصود (E0515): إرجاع شريحة مستعارة من `normalized` المحلي الذي يُدمَّر بنهاية الدالة.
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
// خطأ مقصود (E0106): غياب معامل مدة الصلاحية لربط المرجع المُعاد بكلا المدخلين.
pub fn select_stricter_policy(primary: &str, fallback: &str) -> &str {
    if has_cache_directive(primary, "no-store") {
        primary
    } else if has_cache_directive(fallback, "no-store") {
        fallback
    } else {
        primary
    }
}

#[cfg(not(test))]
fn main() {
    let headers = "Host: app.example.com\r\nCache-Control: no-store, private\r\nVary: Accept-Encoding";
    let cc = extract_header_value(headers, "cache-control").expect("header present");
    assert_eq!(cc, "no-store, private");

    let chosen = select_stricter_policy("public, max-age=60", cc);
    assert_eq!(chosen, "no-store, private");

    // صدّ تهريب التوجيهات داخل السلاسل المقتبسة وفق RFC 9111 (يجب عدم اعتبار `no-store` داخل علامتي اقتباس توجيهًا حقيقيًا)
    let smuggled = r#"no-cache="X-Foo, no-store, private""#;
    let hardened = select_stricter_policy(smuggled, cc);
    assert_eq!(hardened, "no-store, private");

    // إثبات صفرية النسخ بأمان (دون `unsafe`): الشريحتان تشيران إلى نطاق الذاكرة داخل `headers` مباشرةً
    let base_start = headers.as_ptr() as usize;
    let base_end = base_start + headers.len();
    let cc_start = cc.as_ptr() as usize;
    let cc_end = cc_start + cc.len();
    assert!(cc_start >= base_start && cc_end <= base_end);

    let chosen_start = chosen.as_ptr() as usize;
    let chosen_end = chosen_start + chosen.len();
    assert!(chosen_start >= base_start && chosen_end <= base_end);
}
