//! تدريب 03 — أخطاء مدد الصلاحية والاستعارة في محلّل ترويسات `HTTP` صفري النسخ (`E0515` / `E0106`).
//!
//! المهمة: أصلح الدالتين `extract_header_value` و `select_stricter_policy` بحيث تعيدان شرائح `&str`
//! مستعارة مباشرةً من المدخلات دون تخصيص متغير محلي يُسقط عند الخروج (`dangling reference`)،
//! ومع ربط مدد الصلاحية بدقة.

/// يستخرج قيمة الترويسة المطلوبة (دون حساسية لحالة أحرف الاسم) من كتلة ترويسات خام بصفر نسخ.
fn extract_header_value<'a>(raw_headers: &'a str, target_name: &str) -> Option<&'a str> {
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

/// يختار سياسة `Cache-Control` الأكثر تشددًا بين سياستين مستعارتين (`no-store` لها الأولوية).
// خطأ مقصود (E0106): غياب معامل مدة الصلاحية لربط المرجع المُعاد بكلا المدخلين.
fn select_stricter_policy(primary: &str, fallback: &str) -> &str {
    if primary.contains("no-store") {
        primary
    } else if fallback.contains("no-store") {
        fallback
    } else {
        primary
    }
}

fn main() {
    let headers = "Host: app.example.com\r\nCache-Control: no-store, private\r\nVary: Accept-Encoding";
    let cc = extract_header_value(headers, "cache-control").expect("header present");
    assert_eq!(cc, "no-store, private");

    let chosen = select_stricter_policy("public, max-age=60", cc);
    assert_eq!(chosen, "no-store, private");
}
