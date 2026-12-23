//! # مختبر المستوى 1: الملكية، الاستعارة، مدد الصلاحية، والقصّ الصفري النسخ
//!
//! يضم هذا المختبر ثلاثة مسارات متكاملة بصفر `unsafe` وبصفر تبعيات خارجية:
//! 1. **14 تمرينًا أساسيًا** في `src/lib.rs` تغطي الملكية، مدد الصلاحية، القصّ الصفري النسخ،
//!    التحقق من المسارات، حجب الأسرار المحصّن بـ `Cow<'a, str>`، وأنماط مدقق الاستعارة.
//! 2. **5 تدريبات إصلاح أخطاء المترجم** في مجلد `drills/` بأسلوب Rustlings (يفحصها اختبار
//!    `drills_compile_and_pass`).
//! 3. **تحدي الإنجاز (`milestone`)** في `src/milestone.rs` لبناء ماسح ملفات سجلات حقيقي وآمن.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-01-ownership
//! ```

#![forbid(unsafe_code)]

pub mod milestone;

use std::borrow::Cow;
use std::cell::RefCell;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// أعد الشريحة الأطول بالبايتات بين `a` و `b` دون أي نسخ أو تخصيص.
///
/// - عند تساوي الطول بالبايتات، أعد الشريحة الأولى `a`.
/// - يجب أن ترتبط مدة صلاحية الشريحة المُعادة بكلتا الشريحتين المدخلتين.
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn longest_slice<'a>(a: &'a str, b: &'a str) -> &'a str {
    todo!("أكمل longest_slice وفق المواصفة")
}

/// أعد أطول بادئة `UTF-8` صالحة من `text` لا يتجاوز طولها بالبايتات `max_bytes`.
///
/// - يُمنع حدوث `panic!` عند وقوع `max_bytes` وسط حرف عربي (2 بايت) أو إيموجي (4 بايتات).
/// - عند `max_bytes >= text.len()` أعد `text` كاملةً دون نسخ.
pub fn safe_utf8_prefix(text: &str, max_bytes: usize) -> &str {
    // ثابت مكسور عمدًا: يُعيد نصًا فارغًا دائمًا حتى تُصلحه.
    let _ = (text, max_bytes);
    ""
}

/// قسّم سطرًا بصيغة `"key=value"` إلى زوج `(&str, &str)` صفري النسخ عند أول علامة `'='`.
///
/// - أزل المسافات الطرفية من المفتاح والقيمة.
/// - يُسمح بوجود `'='` إضافية داخل القيمة نفسها.
/// - أعد `None` إذا غابت `'='` أو أصبح المفتاح فارغًا بعد إزالة المسافات.
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn split_key_value(line: &str) -> Option<(&str, &str)> {
    todo!("أكمل split_key_value وفق المواصفة")
}

/// ألحِق `src` بنهاية `dst` في مكانه عبر استعارة قابلة للتعديل دون إعادة تخصيص غير ضرورية،
/// ثم أعد الطول الجديد بالبايتات.
#[expect(
    unused_variables,
    clippy::ptr_arg,
    reason = "تمرين بداية غير محلول يختبر التعديل الموضعي على &mut String"
)]
pub fn append_without_cloning(dst: &mut String, src: &str) -> usize {
    todo!("أكمل append_without_cloning وفق المواصفة")
}

/// أضف المرجع النصي `item` ذي العمر `'a` إلى `buf` المستعار تعديليًا بعمر مستقل `'b`.
///
/// فصل `'b` عن `'a` يمنع تجميد `buf` طوال عمر العناصر المخزّنة فيه.
#[expect(
    unused_variables,
    clippy::needless_lifetimes,
    clippy::ptr_arg,
    reason = "تمرين بداية غير محلول يوضح فصل عمر الاستعارة المتغيرة عن عمر العناصر"
)]
pub fn push_ref<'a, 'b>(buf: &'b mut Vec<&'a str>, item: &'a str) {
    todo!("أكمل push_ref وفق المواصفة")
}

/// اضمُم المقطع `segment` إلى المسار الأساسي `base` بأمان دون افتراض صلاحية `UTF-8` في أسماء الملفات.
///
/// المتطلبات والقيود الأمنية:
/// - ارفض المقاطع الفارغة (`""`).
/// - ارفض أي مقطع يحتوي فاصل المسار العكسي `'\\'` (لمنع التهريب عبر أنماط Windows على Unix).
/// - اقبل المقاطع الطبيعية (`Normal`) وتجاهل المجلد الحالي (`.`)، وارفض فورًا أي مسار مطلق
///   أو بادئة قرص أو صعود للمجلد الأب (`..`) بإرجاع `None`.
/// - حافظ على البايتات الخام غير الصالحة كـ `UTF-8` في `OsStr` على Unix دون فقدان.
/// - يجب أن يبقى التحقق نقيًا وحتميًا دون استعلام نظام الملفات (`canonicalize` ممنوع هنا).
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn safe_join(base: &Path, segment: &OsStr) -> Option<PathBuf> {
    todo!("أكمل safe_join وفق القيود الأمنية المحددة")
}

/// استخرج الحقل التالي من مؤشر شريحة متغير `cursor: &mut &'a str` حتى أول ظهور للفاصل `sep`
/// وأعده بمدة صلاحية `'a` الأصلية (مفصولة عن عمر `&mut`)، مع تقديم `cursor` لما بعد الفاصل.
///
/// - إذا لم يوجد `sep` في المتبقي، أعد المتبقي كاملًا واجعل `*cursor` فارغًا (`""`).
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn take_field<'a>(cursor: &mut &'a str, sep: char) -> &'a str {
    todo!("أكمل take_field وفق المواصفة")
}

/// احجب قيم مفاتيح `secret` بالنسخ عند الكتابة (`Cow<'a, str>`) بمقاومة كاملة لحالات التسريب الشائعة.
///
/// المتطلبات:
/// - **المسار السريع الصفري النسخ:** إذا لم يوجد نمط مفتاح-قيمة صالح لـ `secret`، أعد `Cow::Borrowed(line)`
///   دون أي تخصيص على الكومة.
/// - **عدم الحساسية لحالة الأحرف وحدود المفتاح:** طابق `secret` بأي حالة أحرف (`secret`, `SECRET`, `Secret`)
///   عند حدّ كلمة أو لاحقة مفتاح مثل `api_secret` (وارفض الالتصاق الأبجدي مثل `notasecret=1`).
/// - **المسافات والفواصل:** ادعم الفاصلين `=` و `:` مع مسافات أفقية اختيارية (`' '` أو `'\t'`) قبلهما أو بعدهما
///   حتى لا تتسرّب قيمة مثل `"secret= top123"` أو `"secret=\t  xyz"`.
/// - **القيم المقتبسة والمحدَّدة بفواصل:** احجب كامل القيمة داخل `"..."` أو `'...'` (بما فيها المسافات)،
///   أو استهلك القيمة غير المقتبسة حتى مسافة بيضاء أو أحد الفواصل `;`, `,`, `&`, `)`, `]`, `}`.
/// - حافظ على حالة أحرف المفتاح والفاصل في الناتج واستبدل القيمة بـ `"[REDACTED]"`.
/// - تعامل بأمان مع القيم الفارغة مثل `"secret="` و `"secret= "` دون `panic!`.
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn redact_secret_cow<'a>(line: &'a str) -> Cow<'a, str> {
    todo!("أكمل redact_secret_cow وفق المتطلبات الأمنية")
}

/// عدّاد استعلامات يستخدم التعديل الداخلي (`RefCell<usize>`) لتحديث الحالة عبر `&self`.
#[derive(Debug, Default)]
pub struct QueryCounter {
    hits: RefCell<usize>,
}

impl QueryCounter {
    /// ينشئ عدّادًا صفريًا جديدًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يزيد العدّاد بمقدار 1 عبر مرجع مشترك `&self` مع إبقاء الاستعارة المتغيرة الداخلية
    /// أقصر ما يمكن، ويعيد القيمة الجديدة.
    pub fn record_hit(&self) -> usize {
        let _ = &self.hits;
        todo!("أكمل record_hit عبر التعديل الداخلي الآمن")
    }

    /// يعيد عدد الاستعلامات الحالي.
    pub fn hits(&self) -> usize {
        *self.hits.borrow()
    }
}

/// حلّل دفعة أسطر `key=value` صفريًا مع **تعافٍ مهيكَل من الأخطاء** (بلا `panic!`).
///
/// - يُعيد `(valid_pairs, rejected_line_numbers)` حيث تحتوي `valid_pairs` على الأزواج الصالحة
///   المستعارة مباشرةً من `input`، وتحتوي `rejected_line_numbers` على أرقام الأسطر المرفوضة (بدءًا من `1`).
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn parse_kv_records(input: &str) -> (Vec<(&str, &str)>, Vec<usize>) {
    todo!("أكمل parse_kv_records وفق المواصفة")
}

/// قسّم الشريحة المتغيرة `nums` عند الموضع `mid` إلى نصفين منفصلين متغيرين دون `unsafe`،
/// ثم أضف `left_delta` إلى كل عنصر في النصف الأيسر و `right_delta` إلى كل عنصر في النصف الأيمن.
///
/// - عند `mid > nums.len()` أعد `None` بأمان دون `panic!`.
/// - عند النجاح أعد `Some((left, right))` بحيث يظل المرجعان المتغيران حيَّين معًا في نطاق المستدعي.
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn split_borrow_add(
    nums: &mut [i32],
    mid: usize,
    left_delta: i32,
    right_delta: i32,
) -> Option<(&mut [i32], &mut [i32])> {
    todo!("أكمل split_borrow_add دون unsafe")
}

/// إيصال إثبات لا يُنشأ إلا من داخل [`apply_generic`]؛ حقله الخاص يمنع تجاوز
/// استدعاء `apply_generic` على مستوى نظام الأنواع.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReborrowReceipt(usize);

/// دالة مساعدة عامة تقبل أي `T` بالقيمة وتُعيد نتيجة الإغلاق مقترنة بإيصال [`ReborrowReceipt`].
///
/// تمرير `r: &mut String` مباشرةً إلى معامل عام `T` ينقله (`Move`) بدل إعادة استعارته تلقائيًا،
/// ما لم يُجرِ المستدعي إعادة استعارة صريحة.
pub fn apply_generic<T, R, F: FnOnce(T) -> R>(val: T, f: F) -> (R, ReborrowReceipt) {
    let result = f(val);
    (result, ReborrowReceipt(std::mem::size_of::<T>()))
}

/// ألحِق `first` بـ `buf` عبر تمرير `buf` إلى [`apply_generic`] دون استهلاكه،
/// ثم ألحِق `second` بـ `buf` نفسه وأعد `(الطول النهائي بالبايتات، الإيصال المُعاد من apply_generic)`.
///
/// المتطلب المعماري: يجب أن يمرّ تعديل `first` فعليًا عبر `apply_generic` مع إبقاء `buf`
/// صالحًا للاستخدام بعدها.
#[expect(
    unused_variables,
    clippy::ptr_arg,
    reason = "تمرين بداية غير محلول يختبر إعادة الاستعارة الصريحة مع apply_generic"
)]
pub fn reborrow_through_generic(
    buf: &mut String,
    first: &str,
    second: &str,
) -> (usize, ReborrowReceipt) {
    let _ = apply_generic::<&mut String, (), fn(&mut String)>;
    todo!("أكمل reborrow_through_generic مع تمرير buf إلى apply_generic وإرجاع الإيصال")
}

/// كوّن سلسلة محلية مملوكة بصيغة `"{prefix}:{body}"`، مرّر شريحتها `&str` إلى `transform`
/// عبر قيد عالي الرتبة (`for<'a>`)، وأعد طول الشريحة الناتجة بالبايتات.
#[expect(unused_variables, reason = "تمرين بداية غير محلول")]
pub fn measure_transformed_local<F>(prefix: &str, body: &str, transform: F) -> usize
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    todo!("أكمل measure_transformed_local وفق المواصفة")
}

/// عقدة داخل ساحة فهرسية (`IndexArena`) تربط العقدة التالية بفهرس `Option<usize>` بدل مرجع ذاتي.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArenaNode {
    pub label: String,
    pub next: Option<usize>,
}

/// ساحة فهرسية لبناء سلاسل مرتبطة بأمان تام وصفر `unsafe` وبلا مراجع ذاتية.
#[derive(Debug, Default)]
pub struct IndexArena {
    nodes: Vec<ArenaNode>,
}

impl IndexArena {
    /// ينشئ ساحة فهرسية فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    /// يدرج عقدة جديدة بالوسم `label` والرابط `next` ويعيد فهرسها داخل الساحة.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول")]
    pub fn push(&mut self, label: impl Into<String>, next: Option<usize>) -> usize {
        let _ = &self.nodes;
        todo!("أكمل IndexArena::push وفق المواصفة")
    }

    /// يتتبّع السلسلة بدءًا من `start` ويعيد وسوم العقد بالترتيب كشرائح `&str` دون نسخ.
    ///
    /// يجب التوقف بأمان عند `None` أو فهرس خارج الحدود أو عند اكتشاف دورة دون حلقة لا نهائية.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول")]
    pub fn collect_chain(&self, start: usize) -> Vec<&str> {
        let _ = &self.nodes;
        todo!("أكمل IndexArena::collect_chain مع الحماية من الدورات والفهارس خارج الحدود")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    #[test]
    fn longest_slice_and_safe_utf8_prefix_handle_multibyte_boundaries() {
        assert_eq!(longest_slice("rust", "systems"), "systems");
        assert_eq!(longest_slice("alpha", "gamma"), "alpha");
        assert_eq!(longest_slice("مرحبا", "hi"), "مرحبا");
        // "أب" = 4 بايتات UTF-8 (حرفان) مقابل "abc" = 3 بايتات ASCII (3 أحرف).
        assert_eq!(longest_slice("أب", "abc"), "أب");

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
    fn split_key_value_and_parse_kv_records_are_zero_copy_with_recovery() {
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

        let batch = "host=127.0.0.1\nbad_line\nport=8443\n=missing_key\nenv=prod";
        let (valid, rejected) = parse_kv_records(batch);
        assert_eq!(
            valid,
            vec![("host", "127.0.0.1"), ("port", "8443"), ("env", "prod")]
        );
        assert_eq!(rejected, vec![2, 4]);
    }

    #[test]
    fn append_without_cloning_and_push_ref_preserve_ownership_invariants() {
        let mut buf = String::with_capacity(16);
        buf.push_str("Rust");
        let ptr_before = buf.as_ptr();
        let new_len = append_without_cloning(&mut buf, " 2024");
        assert_eq!(buf, "Rust 2024");
        assert_eq!(new_len, 9);
        // التحقق من عدم إعادة التخصيص أو استبدال المخزن في الذاكرة.
        assert_eq!(buf.as_ptr(), ptr_before);

        let first = String::from("rust");
        let second = String::from("systems");
        let mut refs: Vec<&str> = Vec::new();

        push_ref(&mut refs, &first);
        push_ref(&mut refs, &second);

        assert_eq!(refs, vec!["rust", "systems"]);
    }

    #[test]
    fn safe_join_validates_components_backslashes_empty_and_os_str() {
        let joined = safe_join(Path::new("var"), OsStr::new("تقرير.log"));
        assert_eq!(joined, Some(Path::new("var").join("تقرير.log")));

        let nested = safe_join(Path::new("/var/app"), OsStr::new("./logs/تقرير.log"));
        assert_eq!(nested, Some(PathBuf::from("/var/app/logs/تقرير.log")));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"raw-\xff-segment");
            let joined_raw = safe_join(Path::new("/tmp"), raw);
            assert_eq!(joined_raw, Some(Path::new("/tmp").join(raw)));
        }

        // رفض المقاطع الفارغة وفواصل المسار العكسية (`\`) والمسار المطلق ومحاولات الصعود (`..`).
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("")), None);
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new(r"..\secrets.env")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new(r"logs\app.log")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new("/etc/passwd")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new("../secrets.env")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new("a/../../b")),
            None
        );
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("a/../b")), None);
    }

    #[test]
    fn take_field_decouples_cursor_borrow_from_output_lifetime() {
        let owned = String::from("ts|AUDIT|auth|ok");
        let mut cursor = owned.as_str();
        let f1 = take_field(&mut cursor, '|');
        let f2 = take_field(&mut cursor, '|');
        let f3 = take_field(&mut cursor, '|');
        let f4 = take_field(&mut cursor, '|');
        assert_eq!((f1, f2, f3, f4), ("ts", "AUDIT", "auth", "ok"));
        assert_eq!(cursor, "");
    }

    #[test]
    fn redact_secret_cow_hardened_and_zero_copy_when_clean() {
        let clean = redact_secret_cow("user=alice action=login");
        assert!(matches!(clean, Cow::Borrowed("user=alice action=login")));

        let mention_only = redact_secret_cow("secret rotation completed");
        assert!(matches!(mention_only, Cow::Borrowed(_)));

        let unrelated = redact_secret_cow("notasecret=public");
        assert!(matches!(unrelated, Cow::Borrowed(_)));

        let dirty = redact_secret_cow("user=alice secret=s3cr3t! role=admin");
        assert!(matches!(dirty, Cow::Owned(_)));
        assert_eq!(dirty, "user=alice secret=[REDACTED] role=admin");

        // مسافة أو Tab بعد `=` لا يجوز أن تسرّب السر.
        let with_space = redact_secret_cow("secret= top123 next=ok");
        assert!(!with_space.contains("top123"));
        assert_eq!(with_space, "secret=[REDACTED] next=ok");

        let with_tab = redact_secret_cow("secret=\t  xyz_99; ok=1");
        assert!(!with_tab.contains("xyz_99"));
        assert_eq!(with_tab, "secret=[REDACTED]; ok=1");

        // عدم الحساسية لحالة الأحرف ولواحق المفاتيح والفاصل `:`.
        let upper = redact_secret_cow("SECRET=AbC api_secret=v2&user=bob Secret: col_val");
        for leaked in ["AbC", "v2", "col_val"] {
            assert!(!upper.contains(leaked));
        }
        assert_eq!(
            upper,
            "SECRET=[REDACTED] api_secret=[REDACTED]&user=bob Secret:[REDACTED]"
        );

        // القيم المقتبسة والقيم الفارغة.
        let quoted = redact_secret_cow("secret=\"my top secret\" next=ok");
        assert!(!quoted.contains("my top secret"));
        assert_eq!(quoted, "secret=[REDACTED] next=ok");

        assert_eq!(redact_secret_cow("secret="), "secret=[REDACTED]");
        assert_eq!(redact_secret_cow("secret= "), "secret=[REDACTED]");
    }

    #[test]
    fn query_counter_updates_through_shared_ref_with_refcell() {
        let counter = QueryCounter::new();
        assert_eq!(counter.hits(), 0);
        assert_eq!(counter.record_hit(), 1);
        assert_eq!(counter.record_hit(), 2);
        assert_eq!(counter.hits(), 2);
    }

    #[test]
    fn split_borrow_add_mutates_disjoint_halves_without_unsafe() {
        let mut data = [1, 2, 3, 4, 5];
        let (left, right) = split_borrow_add(&mut data, 2, 10, -1).expect("موضع تقسيم صالح");
        // كلا المرجعين المتغيرين منفصلان وحيّان معًا في نفس النطاق دون unsafe.
        left[0] += 100;
        right[0] += 200;
        assert_eq!(left, &mut [111, 12]);
        assert_eq!(right, &mut [202, 3, 4]);
        assert_eq!(data, [111, 12, 202, 3, 4]);

        assert_eq!(split_borrow_add(&mut data, 6, 1, 1), None);

        let mut at_zero = [10, 20, 30];
        let (left0, right0) = split_borrow_add(&mut at_zero, 0, 5, 1).expect("mid == 0 صالح");
        assert!(left0.is_empty());
        assert_eq!(right0, &mut [11, 21, 31]);
        assert_eq!(at_zero, [11, 21, 31]);

        let mut at_len = [10, 20, 30];
        let len = at_len.len();
        let (left_end, right_end) =
            split_borrow_add(&mut at_len, len, 2, 99).expect("mid == len صالح");
        assert_eq!(left_end, &mut [12, 22, 32]);
        assert!(right_end.is_empty());
        assert_eq!(at_len, [12, 22, 32]);
    }

    #[test]
    fn reborrow_through_generic_keeps_mut_ref_usable() {
        let mut log = String::from("auth");
        let r: &mut String = &mut log;
        let (len, receipt) = reborrow_through_generic(r, ":ok", ":done");
        // التحقق من أن `apply_generic` استُدعيت فعليًا بمرجع `&mut String` وليس بقيمة وهمية.
        assert_eq!(receipt, ReborrowReceipt(std::mem::size_of::<&mut String>()));
        // يظل r قابلًا للاستخدام بعد العودة أيضًا.
        r.push('!');
        assert_eq!(len, 12);
        assert_eq!(log, "auth:ok:done!");
    }

    #[test]
    fn measure_transformed_local_uses_hrtb_on_local_buffer() {
        let trimmed = measure_transformed_local("  hdr", "val  ", |s| s.trim());
        assert_eq!(trimmed, "hdr:val".len());

        let after_colon = measure_transformed_local("tag", "rust-hrtb", |s| {
            s.split_once(':').map_or(s, |(_, rhs)| rhs)
        });
        assert_eq!(after_colon, "rust-hrtb".len());
    }

    #[test]
    fn index_arena_links_nodes_with_usize_indices_without_self_borrows() {
        let mut arena = IndexArena::new();
        let tail = arena.push("commit", None);
        let mid = arena.push("validate", Some(tail));
        let head = arena.push("parse", Some(mid));

        assert_eq!(
            arena.collect_chain(head),
            vec!["parse", "validate", "commit"]
        );
        assert_eq!(arena.collect_chain(mid), vec!["validate", "commit"]);
        assert_eq!(arena.collect_chain(99), Vec::<&str>::new());

        let mut self_loop = IndexArena::new();
        let only = self_loop.push("self", Some(0));
        assert_eq!(only, 0);
        assert_eq!(self_loop.collect_chain(only), vec!["self"]);

        let mut cycle = IndexArena::new();
        let first = cycle.push("a", Some(1));
        let second = cycle.push("b", Some(0));
        assert_eq!((first, second), (0, 1));
        assert_eq!(cycle.collect_chain(first), vec!["a", "b"]);
        assert_eq!(cycle.collect_chain(second), vec!["b", "a"]);
    }

    #[test]
    fn drills_compile_and_pass() {
        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_move_and_borrow.rs",
            "02_split_borrow.rs",
            "03_write_lifetimes.rs",
            "04_reborrow_and_nll.rs",
            "05_variance_and_hrtb.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_01_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
