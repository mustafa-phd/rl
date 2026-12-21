//! # مختبر المستوى 1: الملكية، الاستعارة، مدد الصلاحية، والقصّ الصفري النسخ
//!
//! الهدف: إكمال الدوال الست أدناه دون تخصيصات زائدة ودون `panic!` على نصوص `UTF-8`
//! (بما في ذلك العربية والإيموجي) ومسارات نظام التشغيل.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-01-ownership
//! ```

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// أعد الشريحة الأطول بالبايتات (`len()`) دون أي نسخ (`Zero-Copy`).
///
/// إذا تساوى الطول، أعد الشريحة الأولى `a`.
///
/// تلميح: مدة الصلاحية `'a` تربط الشريحة المُعادة بكلتا الشريحتين المدخلتين.
#[allow(unused_variables)]
pub fn longest_slice<'a>(a: &'a str, b: &'a str) -> &'a str {
    todo!("أعد الشريحة الأطول بين a و b (أو a عند التساوي)")
}

/// أعد أطول بادئة `UTF-8` صالحة من `text` لا يتجاوز طولها بالبايتات `max_bytes`.
///
/// ممنوع حدوث `panic!` عند قصّ حرف عربي أو إيموجي متعدد البايتات في منتصفه.
///
/// تلميح: استخدم `text.is_char_boundary(end)` مع إنقاص `end` من `max_bytes.min(text.len())`
/// أو استعمل `char_indices()`.
pub fn safe_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    // ثابت مكسور عمدًا: يُعيد نصًا فارغًا دائمًا. أصلحه ليعيد البادئة الآمنة.
    let _ = (text, max_bytes);
    ""
}

/// قسّم سطرًا بصيغة `"key=value"` إلى زوج `(&str, &str)` صفري النسخ عند أول علامة `'='`.
///
/// - أزل المسافات الطرفية (`trim()`) من المفتاح والقيمة.
/// - أعد `None` إذا لم توجد `'='` أو إذا كان المفتاح فارغًا بعد `trim()`.
///
/// تلميح: جرّب `line.split_once('=')`.
#[allow(unused_variables)]
pub fn split_key_value(line: &str) -> Option<(&str, &str)> {
    todo!("قسّم السطر صفري النسخ إلى (key, value) مع إزالة المسافات ورفض المفتاح الفارغ")
}

/// ألحِق `src` بنهاية `dst` عبر استعارة قابلة للتعديل دون نسخ وسيط، ثم أعد الطول الجديد بالبايتات.
#[allow(unused_variables, clippy::ptr_arg)]
pub fn append_without_cloning(dst: &mut String, src: &str) -> usize {
    todo!("استخدم push_str على dst وأعد dst.len()")
}

/// ادفع مرجعًا نصيًا `item` بعمر `'a` داخل `buf` المستعار تعديليًا بعمر منفصل `'b`.
///
/// فصل `'b` عن `'a` يمنع تجميد `buf` طوال عمر العناصر المخزّنة فيه (درس 1.8).
///
/// تلميح: استدعِ `buf.push(item)`.
#[allow(clippy::needless_lifetimes)]
pub fn push_ref<'a, 'b>(_buf: &'b mut Vec<&'a str>, _item: &'a str) {
    todo!("أضف _item إلى _buf دون تقييد عمر الاستعارة المتغيرة بعمر العناصر")
}

/// اضمُم المقطع `_segment` إلى المسار الأساسي `_base` دون أي افتراض بكون المسار `UTF-8` صالحًا.
///
/// تلميح: استخدم `Path::join` مباشرةً بدل تحويل المسار إلى `&str`.
pub fn safe_join(_base: &Path, _segment: &OsStr) -> PathBuf {
    todo!("استخدم _base.join(_segment) للحفاظ على ترميز نظام التشغيل الخام")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_slice_returns_longer_or_first_on_tie() {
        assert_eq!(longest_slice("rust", "systems"), "systems");
        assert_eq!(longest_slice("alpha", "gamma"), "alpha");
        assert_eq!(longest_slice("مرحبا", "hi"), "مرحبا");
        // "أب" = 4 بايتات UTF-8 (حرفان) مقابل "abc" = 3 بايتات ASCII (3 أحرف).
        assert_eq!(longest_slice("أب", "abc"), "أب");
    }

    #[test]
    fn safe_utf8_prefix_never_panics_on_arabic_or_emoji() {
        let text = "مرحبا🦀";
        // كل حرف عربي = 2 بايت ("مرحبا" = 10 بايت)، والإيموجي "🦀" = 4 بايت.
        assert_eq!(safe_utf8_prefix(text, 0), "");
        assert_eq!(safe_utf8_prefix(text, 1), "");
        assert_eq!(safe_utf8_prefix(text, 2), "م");
        assert_eq!(safe_utf8_prefix(text, 5), "مر");
        assert_eq!(safe_utf8_prefix(text, 10), "مرحبا");
        assert_eq!(safe_utf8_prefix(text, 12), "مرحبا");
        assert_eq!(safe_utf8_prefix(text, 14), "مرحبا🦀");
        assert_eq!(safe_utf8_prefix(text, 100), "مرحبا🦀");
    }

    #[test]
    fn split_key_value_is_zero_copy_and_validates_key() {
        let line = String::from("  role = engineer=principal  ");
        let (k, v) = split_key_value(&line).expect("يجب أن ينجح التحليل");
        assert_eq!(k, "role");
        assert_eq!(v, "engineer=principal");

        // التحقق من أن الشرائح تشير مباشرة إلى ذاكرة السطر الأصلي (صفر نسخ).
        let base = line.as_ptr() as usize;
        let end = base + line.len();
        assert!((base..=end).contains(&(k.as_ptr() as usize)));
        assert!((base..=end).contains(&(v.as_ptr() as usize)));

        assert_eq!(split_key_value("key="), Some(("key", "")));
        assert_eq!(split_key_value("key=   "), Some(("key", "")));
        assert_eq!(split_key_value(""), None);
        assert_eq!(split_key_value("no_equals_here"), None);
        assert_eq!(split_key_value("   =value"), None);
    }

    #[test]
    fn append_without_cloning_mutates_in_place() {
        let mut buf = String::with_capacity(16);
        buf.push_str("Rust");
        let ptr_before = buf.as_ptr();
        let new_len = append_without_cloning(&mut buf, " 2024");
        assert_eq!(buf, "Rust 2024");
        assert_eq!(new_len, 9);
        // التحقق من عدم إعادة التخصيص أو استبدال المخزن في الذاكرة.
        assert_eq!(buf.as_ptr(), ptr_before);
    }

    #[test]
    fn push_ref_keeps_borrow_lifetime_separate_from_items() {
        let first = String::from("rust");
        let second = String::from("systems");
        let mut refs: Vec<&str> = Vec::new();

        push_ref(&mut refs, &first);
        push_ref(&mut refs, &second);

        assert_eq!(refs, vec!["rust", "systems"]);
    }

    #[test]
    fn safe_join_preserves_os_path_without_utf8_assumptions() {
        let joined = safe_join(Path::new("var"), OsStr::new("تقرير.log"));
        assert_eq!(joined, Path::new("var").join("تقرير.log"));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"raw-\xff-segment");
            let joined_raw = safe_join(Path::new("/tmp"), raw);
            assert_eq!(joined_raw, Path::new("/tmp").join(raw));
        }
    }
}
