//! تدريب 03 — كتابة مدد الصلاحية من الصفر (إصلاح خطأ المترجم `E0106`: معاملات عمر مفقودة).
//!
//! المهمة: أضف معاملات مدة الصلاحية الصريحة إلى الدالتين الحرّتين `pick_longer` و`take_prefix`
//! (بفصل عمر المخرج عن عمر الاستعارة المتغيرة `&mut` في `take_prefix`) حتى يترجم الملف كمكتبة
//! بنظافة دون أي تخصيص (`String`) ودون `'static`.
#![crate_type = "lib"]

pub fn pick_longer(a: &str, b: &str) -> &str {
    if b.len() > a.len() { b } else { a }
}

pub fn take_prefix(input: &mut &str, sep: char) -> &str {
    let source = *input;
    for (idx, ch) in source.char_indices() {
        if ch == sep {
            let (head, rest) = source.split_at(idx);
            *input = &rest[ch.len_utf8()..];
            return head;
        }
    }
    *input = "";
    source
}
