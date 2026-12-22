//! # مختبر المستوى 1: الملكية، الاستعارة، مدد الصلاحية، والقصّ الصفري النسخ
//!
//! الهدف: إكمال التمارين الأربعة عشر (14) أدناه دون تخصيصات زائدة ودون `panic!` على نصوص `UTF-8`
//! (بما في ذلك العربية والإيموجي) ومسارات نظام التشغيل المحمية عبر `Path::components()`، مع إتقان
//! أنماط مدقق الاستعارة الأساسية (تقسيم الاستعارات المتغيرة، إعادة الاستعارة الصريحة `&mut *r`،
//! القيود عالية الرتبة `for<'a>`، والساحة الفهرسية بـ `Vec` وفهارس `usize`) بصفر `unsafe`.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-01-ownership
//! ```

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cell::RefCell;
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

/// اضمُم المقطع `_segment` إلى المسار الأساسي `_base` بأمان عبر فحص `Path::new(_segment).components()`
/// دون أي افتراض بكون المسار `UTF-8` صالحًا.
///
/// - **القاعدة الأساسية:** لا تستدعِ `_base.join(_segment)` مباشرةً؛ لأن أي مسار مطلق يستبدل `_base` صامتًا،
///   وأي `..` يسمح بالخروج من المجلد الأساسي (`Path Traversal` — درس 1.6).
/// - اقبل `Component::Normal(seg)` (أضفه إلى `PathBuf` ناتج) وتجاهل `Component::CurDir` (`.`).
/// - ارفض فورًا بإرجاع `None` عند مصادفة `Component::RootDir` أو `Component::Prefix(_)` أو `Component::ParentDir`.
/// - **حدود التمرين:** لا تستخدم `std::fs::canonicalize` هنا حتى يبقى التحقق نقيًا وحتميًا دون الاعتماد على حالة القرص.
pub fn safe_join(_base: &Path, _segment: &OsStr) -> Option<PathBuf> {
    todo!(
        "مرّ على Path::new(_segment).components(): اقبل Normal/CurDir وارفض RootDir/Prefix/ParentDir بـ None"
    )
}

/// استخرج الحقل التالي من مؤشر شريحة متغير `_cursor: &mut &'a str` حتى أول فاصل `_sep`
/// وأعده بمدة صلاحية `'a` الأصلية (مفصولة عن عمر `&mut`)، مع تحديث `_cursor` للبقية.
///
/// - إذا وُجد `_sep`، حدّث `*_cursor` إلى الجزء بعد الفاصل وأعد الجزء قبله.
/// - إذا لم يوجد `_sep`، افرغ `*_cursor` (`""`) وأعد المتبقي كاملًا.
pub fn take_field<'a>(_cursor: &mut &'a str, _sep: char) -> &'a str {
    todo!("استخدم _cursor.split_once(_sep) لفصل الحقل وتحديث المؤشر دون ربط الناتج بعمر &mut")
}

/// احجب أي قيمة تبدأ بـ `"secret="` بالنسخ عند الكتابة (`Cow<'a, str>`).
///
/// - إذا لم يحتوِ `_line` على `"secret="` أعد `Cow::Borrowed(_line)` بصفر تخصيص.
/// - وإلا استبدل كل `"secret=<val>"` (حتى أول مسافة أو نهاية السطر) بـ `"secret=[REDACTED]"`
///   وأعد النتيجة داخل `Cow::Owned`.
pub fn redact_secret_cow<'a>(_line: &'a str) -> Cow<'a, str> {
    todo!("أعد Cow::Borrowed إذا لم يوجد secret=، وإلا احجب القيمة وأعد Cow::Owned")
}

/// عدّاد استعلامات يستخدم التعديل الداخلي (`RefCell<usize>`) للتحديث عبر `&self` دون `&mut self`.
#[derive(Debug, Default)]
pub struct QueryCounter {
    hits: RefCell<usize>,
}

impl QueryCounter {
    /// ينشئ عدّادًا صفريًا جديدًا.
    pub fn new() -> Self {
        Self::default()
    }

    /// يزيد العدّاد بمقدار 1 عبر `borrow_mut()` بنطاق قصير ويعيد القيمة الجديدة.
    pub fn record_hit(&self) -> usize {
        let _ = &self.hits;
        todo!("حدّث *self.hits.borrow_mut() += 1 وأعد القيمة الجديدة")
    }

    /// يعيد عدد الاستعلامات الحالي عبر `borrow()`.
    pub fn hits(&self) -> usize {
        *self.hits.borrow()
    }
}

/// حلّل دفعة أسطر `key=value` صفريًا مع **تعافٍ مهيكَل من الأخطاء** (بلا `panic!`).
///
/// - يعيد زوجًا `(valid_pairs, rejected_line_numbers)` حيث:
///   - `valid_pairs`: أزواج `(&'a str, &'a str)` المستخرجة عبر `split_key_value`.
///   - `rejected_line_numbers`: أرقام الأسطر الفاشلة (تبدأ من `1`).
pub fn parse_kv_records(_input: &str) -> (Vec<(&str, &str)>, Vec<usize>) {
    todo!("مرّ على _input.lines().enumerate() واجمع الأزواج الصالحة وأرقام الأسطر المرفوضة (1-based)")
}

/// قسّم الشريحة المتغيرة `_nums` عند الموضع `_mid` إلى نصفين منفصلين متغيرين دون `unsafe`،
/// ثم أضف `_left_delta` إلى كل عنصر في النصف الأيسر و`_right_delta` إلى كل عنصر في النصف الأيمن.
///
/// - إذا كان `_mid > _nums.len()` أعد `None` بأمان دون `panic!`.
/// - وإلا أعد `Some((left, right))` ليستطيع المستدعي الاحتفاظ بالمرجعين المتغيرين المنفصلين معًا.
///
/// لماذا يعمل هكذا؟ يرفض مدقق الاستعارة استعارتين `&mut` متداخلتين للشريحة نفسها،
/// لكن `split_at_mut_checked` (أو `split_at_mut` بعد فحص الحدود) يثبت انفصال النطاقين في الذاكرة.
pub fn split_borrow_add(
    _nums: &mut [i32],
    _mid: usize,
    _left_delta: i32,
    _right_delta: i32,
) -> Option<(&mut [i32], &mut [i32])> {
    todo!(
        "استخدم _nums.split_at_mut_checked(_mid) لتعديل النصفين باستعارتين متغيرتين منفصلتين دون unsafe"
    )
}

/// دالة مساعدة عامة تقبل أي `T` بالقيمة؛ تمرير `r: &mut String` مباشرةً إليها ينقله (`Move`)
/// بدل إعادة استعارته ما لم يكتب المستدعي `&mut *r` صراحةً (درس 1.8).
fn apply_generic<T, F: FnOnce(T)>(val: T, f: F) {
    f(val);
}

/// مرّر `_buf` إلى الدالة العامة `apply_generic` عبر **إعادة استعارة صريحة (`&mut *_buf`)**
/// لإلحاق `_first`، ثم واصل استخدام `_buf` نفسه بعدها لإلحاق `_second` وأعد الطول النهائي بالبايتات.
///
/// لماذا نحتاج `&mut *_buf`؟ لأن `&mut String` غير `Copy`، ومعامل `T` العام لا يُجري إعادة استعارة
/// تلقائية فينقل `_buf`؛ إعادة الاستعارة الصريحة تصنع استعارة فرعية مؤقتة وتبقي `_buf` حيًّا بعدها.
#[allow(clippy::ptr_arg)]
pub fn reborrow_through_generic(_buf: &mut String, _first: &str, _second: &str) -> usize {
    let _ = apply_generic::<&mut String, fn(&mut String)>;
    todo!(
        "استدعِ apply_generic(&mut *_buf, |s| s.push_str(_first)) ثم ألحِق _second بـ _buf وأعد _buf.len()"
    )
}

/// ابنِ نصًا محليًا مملوكًا (`format!("{_prefix}:{_body}")`)، ثم مرّر شريحته `&str` إلى `_transform`
/// عبر **قيد عالي الرتبة (`for<'a> Fn(&'a str) -> &'a str`)** وأعد طول الشريحة المُعادة بالبايتات.
///
/// لماذا `for<'a>`؟ لأن `String` يُنشأ ويُحرَّر داخل الدالة نفسها؛ وضع `<'a>` على الدالة الخارجية
/// يجعل المستدعي يختار `'a` فيرفض المترجم استعارة المتغير المحلي بخطأ `E0597` (درسا 1.5 و 1.8).
pub fn measure_transformed_local<F>(_prefix: &str, _body: &str, _transform: F) -> usize
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    todo!("أنشئ format!(\"{{_prefix}}:{{_body}}\") محليًا ومرّره لـ _transform ثم أعد الناتج.len()")
}

/// عقدة داخل ساحة فهرسية (`IndexArena`) تشير إلى التالية بفهرس `Option<usize>`
/// بدل مرجع ذاتي (`&'a ArenaNode`) يمنع نموّ الـ `Vec` وإعادة تخصيصه.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArenaNode {
    pub label: String,
    pub next: Option<usize>,
}

/// ساحة فهرسية (`Vec` + فهارس `usize`) لبناء سلاسل مرتبطة بأمان تام وصفر `unsafe` وبلا مراجع ذاتية.
#[derive(Debug, Default)]
pub struct IndexArena {
    nodes: Vec<ArenaNode>,
}

impl IndexArena {
    /// ينشئ ساحة فهرسية فارغة.
    pub fn new() -> Self {
        Self::default()
    }

    /// يدرج عقدة جديدة بالوسم `_label` والرابط `_next` ويعيد فهرسها `usize` داخل الساحة.
    pub fn push(&mut self, _label: impl Into<String>, _next: Option<usize>) -> usize {
        let _ = &self.nodes;
        todo!("أدرج ArenaNode في self.nodes وأعد فهرسها (self.nodes.len() قبل الدفع)")
    }

    /// يتتبّع السلسلة بدءًا من `_start` ويعيد وسوم العقد بالترتيب كشرائح `&str` دون نسخ.
    ///
    /// أوقف التتبع بأمان عند `None` أو فهرس خارج الحدود أو عند تجاوز `self.nodes.len()` خطوة (حماية من الدورات).
    pub fn collect_chain(&self, _start: usize) -> Vec<&str> {
        let _ = &self.nodes;
        todo!(
            "تتبّع السلسلة عبر self.nodes.get(idx) واجمع node.label.as_str() مع حدّ خطوات self.nodes.len()"
        )
    }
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
    fn safe_join_validates_components_and_preserves_os_str() {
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

        // رفض المسار المطلق ومحاولات الصعود (`..`) لمنع Path Traversal.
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
    fn redact_secret_cow_avoids_allocation_when_clean() {
        let clean = redact_secret_cow("user=alice action=login");
        assert!(matches!(clean, Cow::Borrowed("user=alice action=login")));

        let dirty = redact_secret_cow("user=alice secret=s3cr3t! role=admin");
        assert!(matches!(dirty, Cow::Owned(_)));
        assert_eq!(dirty, "user=alice secret=[REDACTED] role=admin");

        let multi = redact_secret_cow("a=1 secret=first mid=2 secret=second end=3");
        assert!(matches!(multi, Cow::Owned(_)));
        assert_eq!(multi, "a=1 secret=[REDACTED] mid=2 secret=[REDACTED] end=3");

        let at_end = redact_secret_cow("user=bob secret=tail_token");
        assert!(matches!(at_end, Cow::Owned(_)));
        assert_eq!(at_end, "user=bob secret=[REDACTED]");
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
    fn parse_kv_records_recovers_from_malformed_lines() {
        let batch = "host=127.0.0.1\nbad_line\nport=8443\n=missing_key\nenv=prod";
        let (valid, rejected) = parse_kv_records(batch);
        assert_eq!(
            valid,
            vec![("host", "127.0.0.1"), ("port", "8443"), ("env", "prod")]
        );
        assert_eq!(rejected, vec![2, 4]);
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
        let len = reborrow_through_generic(r, ":ok", ":done");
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
}
