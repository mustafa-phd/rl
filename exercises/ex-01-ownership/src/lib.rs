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
/// - **المسافات والفواصل والمفاتيح المقتبسة:** ادعم الفاصلين `=` و `:` مع مسافات أفقية اختيارية
///   (`' '` أو `'\t'`) قبلهما أو بعدهما حتى لا تتسرّب قيمة مثل `"secret= top123"` أو `"secret=\t  xyz"`،
///   وادعم المفاتيح المقتبسة مثل JSON (`{"secret": "..."}` و `{"api_secret": "..."}` و `{'secret': '...'}`)
///   عند وجود علامة اقتباس فاتحة مطابقة قبل المفتاح.
/// - **القيم المقتبسة والمحدَّدة بفواصل:** احجب كامل القيمة داخل `"..."` أو `'...'` (بما فيها المسافات)،
///   أو استهلك القيمة غير المقتبسة حتى مسافة بيضاء أو أحد الفواصل `;`, `,`, `&`, `)`, `]`, `}`.
/// - حافظ على حالة أحرف المفتاح وعلامة الاقتباس الختامية (إن وُجدت) والفاصل في الناتج واستبدل القيمة بـ `"[REDACTED]"`.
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

/// إيصال إثبات لا يُنشأ إلا من داخل [`apply_generic`]؛ يحمل عنوان المؤشر الهدف
/// وطول المخزن قبل تنفيذ الإغلاق وبعده لمنع تجاوز `apply_generic` أو تنفيذ التعديل خارج الإغلاق.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReborrowReceipt {
    target_addr: usize,
    len_before: usize,
    len_after: usize,
}

/// تمرير مرجع متغير (`&mut`) إلى معامل عام `T` ينقله بالقيمة (`Move`) بدل إعادة استعارته تلقائيًا.
///
/// - **لماذا يحدث النقل؟** المرجع المتغير `&mut` ليس `Copy`، والمترجم لا يُدرج إعادة استعارة ضمنية
///   إلا حين يكون نوع المعامل المتوقَّع مرجعًا متغيرًا صريحًا (`&mut _`)؛ أمّا المعامل العام `T`
///   فيقبل القيمة بالملكية مباشرةً.
/// - **سلوك الدالة:** تقبل أي `T: DerefMut` (بحيث `T::Target: AsRef<str>`) بالقيمة، وتُسجّل
///   عنوان المخزن الهدف (`std::ptr::from_mut`) وطوله قبل تنفيذ الإغلاق `f(&mut *val)` وبعده،
///   ثم تُعيد [`ReborrowReceipt`] يوثّق الهوية وانتقال الطول معًا.
///   لإبقاء المرجع الأصلي صالحًا بعدها، يحتاج المستدعي إلى إعادة استعارة صريحة قبل التمرير.
///
/// ```compile_fail,E0382
/// use ex_01_ownership::apply_generic;
///
/// let mut text = String::from("ok");
/// let r: &mut String = &mut text;
/// // ❌ خطأ ترجمة E0382: تمرير `r` مباشرةً إلى معامل عام `T` ينقله بدل إعادة استعارته تلقائيًا
/// let _receipt = apply_generic(r, |s| s.push('!'));
/// r.push('?');
/// ```
pub fn apply_generic<T, F>(mut val: T, f: F) -> ReborrowReceipt
where
    T: std::ops::DerefMut,
    T::Target: AsRef<str>,
    F: FnOnce(&mut T::Target),
{
    let target_addr = std::ptr::from_mut(&mut *val).cast::<()>().addr();
    let len_before = (*val).as_ref().len();
    f(&mut *val);
    let len_after = (*val).as_ref().len();
    ReborrowReceipt {
        target_addr,
        len_before,
        len_after,
    }
}

/// ألحِق `first` بـ `buf` عبر تمرير `buf` إلى [`apply_generic`] دون استهلاكه،
/// ثم ألحِق `second` بـ `buf` نفسه وأعد `(الطول النهائي بالبايتات، الإيصال المُعاد من apply_generic)`.
///
/// المتطلب المعماري: يجب أن يمرّ تعديل `first` فعليًا داخل إغلاق `apply_generic` مع إبقاء `buf`
/// صالحًا للاستخدام بعدها؛ إذ يتحقّق [`ReborrowReceipt`] من هوية المخزن الهدف ومن انتقال طوله
/// قبل الإغلاق وبعده.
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
    let _ = apply_generic::<&mut String, fn(&mut String)>;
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

    #[test]
    fn longest_slice_and_safe_utf8_prefix_handle_multibyte_boundaries() {
        assert_eq!(longest_slice("rust", "systems"), "systems");
        assert_eq!(longest_slice("alpha", "gamma"), "alpha");
        assert_eq!(longest_slice("مرحبا", "hi"), "مرحبا");
        // "أب" = 4 بايتات UTF-8 (حرفان) مقابل "abc" = 3 بايتات ASCII (3 أحرف).
        assert_eq!(longest_slice("أب", "abc"), "أب");

        // حالات الشرائح الفارغة.
        assert_eq!(longest_slice("", ""), "");
        assert_eq!(longest_slice("", "a"), "a");
        assert_eq!(longest_slice("a", ""), "a");

        // التحقق من كسر التعادل بهوية المؤشر (يجب إرجاع الشريحة الأولى `a` نفسها دون نسخ).
        let eq_a = String::from("same");
        let eq_b = String::from("same");
        let tie = longest_slice(&eq_a, &eq_b);
        assert_eq!(tie, "same");
        assert!(std::ptr::eq(tie.as_ptr(), eq_a.as_ptr()));

        // التحقق من قيد مدة الصلاحية عبر نطاق متداخل وشرائح فرعية (subslice).
        let outer = String::from("systems-rust");
        {
            let inner = String::from("inner-longer-slice");
            let chosen = longest_slice(&outer[..7], &inner);
            assert_eq!(chosen, "inner-longer-slice");
            assert!(std::ptr::eq(chosen.as_ptr(), inner.as_ptr()));

            let sub_win = longest_slice(&outer, &inner[..5]);
            assert_eq!(sub_win, "systems-rust");
            assert!(std::ptr::eq(sub_win.as_ptr(), outer.as_ptr()));
        }

        // حالات safe_utf8_prefix الفارغة والمتعددة البايتات (1 + 2 + 3 + 4 بايت).
        assert_eq!(safe_utf8_prefix("", 0), "");
        assert_eq!(safe_utf8_prefix("", 10), "");

        let mixed = "Aع€🦀"; // 1 + 2 + 3 + 4 = 10 بايتات
        assert_eq!(safe_utf8_prefix(mixed, 1), "A");
        assert_eq!(safe_utf8_prefix(mixed, 2), "A");
        assert_eq!(safe_utf8_prefix(mixed, 3), "Aع");
        assert_eq!(safe_utf8_prefix(mixed, 5), "Aع");
        assert_eq!(safe_utf8_prefix(mixed, 6), "Aع€");
        assert_eq!(safe_utf8_prefix(mixed, 9), "Aع€");
        let full_mixed = safe_utf8_prefix(mixed, 10);
        assert_eq!(full_mixed, "Aع€🦀");
        assert!(std::ptr::eq(full_mixed.as_ptr(), mixed.as_ptr()));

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
        assert_eq!(split_key_value("\tkey\t=\tval\t"), Some(("key", "val")));
        assert_eq!(
            split_key_value("  المفتاح = القيمة=الأولى  "),
            Some(("المفتاح", "القيمة=الأولى"))
        );
        assert_eq!(split_key_value(""), None);
        assert_eq!(split_key_value("   "), None);
        assert_eq!(split_key_value("no_equals_here"), None);
        assert_eq!(split_key_value("   =value"), None);

        let batch = "host=127.0.0.1\nbad_line\nport=8443\n=missing_key\nenv=prod";
        let (valid, rejected) = parse_kv_records(batch);
        assert_eq!(
            valid,
            vec![("host", "127.0.0.1"), ("port", "8443"), ("env", "prod")]
        );
        assert_eq!(rejected, vec![2, 4]);
        let batch_base = batch.as_ptr() as usize;
        let batch_end = batch_base + batch.len();
        for (vk, vv) in &valid {
            assert!((batch_base..=batch_end).contains(&(vk.as_ptr() as usize)));
            assert!((batch_base..=batch_end).contains(&(vv.as_ptr() as usize)));
        }

        // حالات الدفعة الفارغة والدفعة المرفوضة بالكامل.
        assert_eq!(parse_kv_records(""), (vec![], vec![]));
        assert_eq!(parse_kv_records("bad\n=only_val"), (vec![], vec![1, 2]));
    }

    #[test]
    fn append_without_cloning_and_push_ref_preserve_ownership_invariants() {
        // 1) إعادة استخدام السعة المحجوزة دون إعادة تخصيص أو تغيير العنوان أو السعة.
        let mut buf = String::with_capacity(16);
        buf.push_str("Rust");
        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();
        let new_len = append_without_cloning(&mut buf, " 2024");
        assert_eq!(buf, "Rust 2024");
        assert_eq!(new_len, 9);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        // إلحاق نص فارغ يحافظ على الطول والمؤشر والسعة، وعلى String::new() لا يخصّص Heap أصلًا.
        assert_eq!(append_without_cloning(&mut buf, ""), 9);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        let mut empty = String::new();
        assert_eq!(append_without_cloning(&mut empty, ""), 0);
        assert_eq!(empty.capacity(), 0);

        // حد السعة الدقيق (exact-fit) وإلحاق UTF-8 متعدد البايتات (4 بايتات).
        let exact_pad = "x".repeat(cap_before - buf.len());
        let exact_len = append_without_cloning(&mut buf, &exact_pad);
        assert_eq!(exact_len, cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        let grown_len = append_without_cloning(&mut buf, "🦀");
        assert_eq!(grown_len, cap_before + 4);
        assert!(buf.ends_with("🦀"));

        // 2) فصل عمر الاستعارة المتغيرة ('b) عن عمر العناصر ('a) في push_ref.
        let first = String::from("rust");
        let second = String::from("systems");
        let mut refs: Vec<&str> = Vec::new();

        push_ref(&mut refs, &first);
        // لو ارتبطت 'b بـ 'a لتجمّدت `refs` هنا ومُنع القراءة أو الاستدعاء الثاني!
        assert_eq!(refs.len(), 1);
        push_ref(&mut refs, &second);

        assert_eq!(refs, vec!["rust", "systems"]);
        assert!(std::ptr::eq(refs[0].as_ptr(), first.as_ptr()));
        assert!(std::ptr::eq(refs[1].as_ptr(), second.as_ptr()));
    }

    #[test]
    fn safe_join_validates_components_backslashes_empty_and_os_str() {
        let joined = safe_join(Path::new("var"), OsStr::new("تقرير.log"));
        assert_eq!(joined, Some(Path::new("var").join("تقرير.log")));

        let nested = safe_join(Path::new("/var/app"), OsStr::new("./logs/تقرير.log"));
        assert_eq!(nested, Some(PathBuf::from("/var/app/logs/تقرير.log")));

        let multi_cur = safe_join(Path::new("/var/app"), OsStr::new("./a/./b.log"));
        assert_eq!(multi_cur, Some(PathBuf::from("/var/app/a/b.log")));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"raw-\xff-segment");
            let joined_raw = safe_join(Path::new("/tmp"), raw);
            assert_eq!(joined_raw, Some(Path::new("/tmp").join(raw)));
        }

        // رفض المقاطع الفارغة وفواصل المسار العكسية (`\`) والمسار المطلق ومحاولات الصعود (`..`).
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("")), None);
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("/")), None);
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("..")), None);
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
        let f1;
        {
            let mut cursor = owned.as_str();
            f1 = take_field(&mut cursor, '|');
            let f2 = take_field(&mut cursor, '|');
            let f3 = take_field(&mut cursor, '|');
            let f4 = take_field(&mut cursor, '|');
            assert_eq!((f1, f2, f3, f4), ("ts", "AUDIT", "auth", "ok"));
            assert_eq!(cursor, "");
            // استدعاء متكرر على مؤشر فارغ يبقى آمنًا ويُعيد "".
            assert_eq!(take_field(&mut cursor, '|'), "");
            assert_eq!(cursor, "");
        }
        // `f1` ما زالت حيّة بعد سقوط `cursor` لأنها مرتبطة بـ `owned` ('a) لا بـ `&mut cursor`.
        assert_eq!(f1, "ts");

        // فواصل متتالية وفاصل ختامي.
        let mut sparse = "a||b|";
        assert_eq!(take_field(&mut sparse, '|'), "a");
        assert_eq!(take_field(&mut sparse, '|'), "");
        assert_eq!(take_field(&mut sparse, '|'), "b");
        assert_eq!(take_field(&mut sparse, '|'), "");
        assert_eq!(sparse, "");

        // فاصل UTF-8 متعدد البايتات ('،' = 2 بايت) يكشف خطأ `+ 1` بدل `+ sep.len_utf8()`.
        let mut arabic = "أول،ثان،ثالث";
        assert_eq!(take_field(&mut arabic, '،'), "أول");
        assert_eq!(take_field(&mut arabic, '،'), "ثان");
        assert_eq!(take_field(&mut arabic, '،'), "ثالث");
        assert_eq!(arabic, "");
    }

    #[test]
    fn redact_secret_cow_hardened_and_zero_copy_when_clean() {
        let empty = redact_secret_cow("");
        assert!(matches!(empty, Cow::Borrowed("")));

        let clean_input = "user=alice action=login";
        let clean = redact_secret_cow(clean_input);
        assert!(matches!(clean, Cow::Borrowed("user=alice action=login")));
        assert!(std::ptr::eq(clean.as_ptr(), clean_input.as_ptr()));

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

        // القيم المقتبسة (مزدوجة ومفردة) والقيم الفارغة.
        let quoted = redact_secret_cow("secret=\"my top secret\" next=ok");
        assert!(!quoted.contains("my top secret"));
        assert_eq!(quoted, "secret=[REDACTED] next=ok");

        let single_quoted = redact_secret_cow("secret='single secret val' next=ok");
        assert!(!single_quoted.contains("single secret val"));
        assert_eq!(single_quoted, "secret=[REDACTED] next=ok");

        assert_eq!(redact_secret_cow("secret="), "secret=[REDACTED]");
        assert_eq!(redact_secret_cow("secret= "), "secret=[REDACTED]");

        // المفاتيح المقتبسة في JSON أو بالاقتباس المفرد مع الحفاظ على Cow::Borrowed للنظيف.
        let json_secret = redact_secret_cow(r#"{"secret": "my_secret_123"}"#);
        assert!(matches!(json_secret, Cow::Owned(_)));
        assert!(!json_secret.contains("my_secret_123"));
        assert_eq!(json_secret, r#"{"secret":[REDACTED]}"#);

        let json_api_secret =
            redact_secret_cow(r#"{"api_secret": "eyJhbGciOiJIUzI1NiJ9", "user": "alice"}"#);
        assert!(matches!(json_api_secret, Cow::Owned(_)));
        assert!(!json_api_secret.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert_eq!(
            json_api_secret,
            r#"{"api_secret":[REDACTED], "user": "alice"}"#
        );

        let single_quoted_key = redact_secret_cow("{'secret': 'my_secret_123'}");
        assert!(matches!(single_quoted_key, Cow::Owned(_)));
        assert!(!single_quoted_key.contains("my_secret_123"));
        assert_eq!(single_quoted_key, "{'secret':[REDACTED]}");

        let clean_json = redact_secret_cow(r#"{"user": "alice", "notasecret": "public"}"#);
        assert!(matches!(clean_json, Cow::Borrowed(_)));

        let mismatched_quote = redact_secret_cow(r#"'secret": "mismatched""#);
        assert!(matches!(mismatched_quote, Cow::Borrowed(_)));
    }

    #[test]
    fn query_counter_updates_through_shared_ref_with_refcell() {
        fn bump(c: &QueryCounter) -> usize {
            c.record_hit()
        }

        let counter = QueryCounter::new();
        let (r1, r2) = (&counter, &counter);
        assert_eq!(r1.hits(), 0);
        assert_eq!(bump(r1), 1);
        // التداخل بين القراءة عبر r2 والكتابة عبر r1 يثبت قِصر عمر borrow_mut() وعدم حدوث BorrowError.
        assert_eq!(r2.hits(), 1);
        assert_eq!(r2.record_hit(), 2);
        assert_eq!(r1.hits(), 2);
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

        let mut empty: [i32; 0] = [];
        let (el, er) = split_borrow_add(&mut empty, 0, 1, 1).expect("شريحة فارغة عند mid == 0");
        assert!(el.is_empty() && er.is_empty());
        assert_eq!(split_borrow_add(&mut empty, 1, 1, 1), None);
    }

    #[test]
    fn reborrow_through_generic_keeps_mut_ref_usable() {
        let mut log = String::with_capacity(32);
        log.push_str("auth");
        let ptr_before = log.as_ptr();
        let r: &mut String = &mut log;
        let expected_receipt = ReborrowReceipt {
            target_addr: std::ptr::from_mut(r).addr(),
            len_before: "auth".len(),
            len_after: "auth:ok".len(),
        };
        let (len, receipt) = reborrow_through_generic(r, ":ok", ":done");
        // التحقق من أن `apply_generic` استُدعيت فعليًا على `log` نفسه وأن تعديل `first` وقع داخل الإغلاق.
        assert_eq!(receipt, expected_receipt);
        // يظل r قابلًا للاستخدام بعد العودة أيضًا دون إعادة تخصيص غير ضرورية.
        r.push('!');
        assert_eq!(len, 12);
        assert_eq!(log, "auth:ok:done!");
        assert_eq!(log.as_ptr(), ptr_before);
    }

    #[test]
    fn measure_transformed_local_uses_hrtb_on_local_buffer() {
        let trimmed = measure_transformed_local("  hdr", "val  ", |s| s.trim());
        assert_eq!(trimmed, "hdr:val".len());

        let after_colon = measure_transformed_local("tag", "rust-hrtb", |s| {
            s.split_once(':').map_or(s, |(_, rhs)| rhs)
        });
        assert_eq!(after_colon, "rust-hrtb".len());

        // إرجاع شريحة فارغة أو قياس طول بايتات UTF-8 العربية.
        assert_eq!(measure_transformed_local("a", "b", |_| ""), 0);
        assert_eq!(
            measure_transformed_local("خدمة", "أمان", |s| s),
            "خدمة:أمان".len()
        );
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

        // دورة لا تبدأ من عقدة البداية (0 -> 1 -> 2 -> 1) تكشف فحص `curr == start` الساذج.
        let mut rho = IndexArena::new();
        let n0 = rho.push("n0", Some(1));
        let _n1 = rho.push("n1", Some(2));
        let _n2 = rho.push("n2", Some(1));
        assert_eq!(rho.collect_chain(n0), vec!["n0", "n1", "n2"]);

        // سلسلة تنتهي بفهرس خارج الحدود تتوقف بأمان بعد العقد الصالحة.
        let mut dangling_next = IndexArena::new();
        let start = dangling_next.push("ok", Some(999));
        assert_eq!(dangling_next.collect_chain(start), vec!["ok"]);
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let parsed = ex_guard_kit::ParsedSource::parse(raw_src)?;

        match file_name {
            "01_move_and_borrow.rs" => {
                let Some(count_fn) = parsed.fn_body("count_bytes") else {
                    return Err(
                        "انتهاك بنية التدريب 01: يجب الإبقاء على الدالة `fn count_bytes`."
                            .to_string(),
                    );
                };
                if !count_fn.sig_compact().contains('&') {
                    return Err(
                        "انتهاك الاستعارة في التدريب 01: يجب أن تستقبل `count_bytes` مرجعًا (`&str` أو `&String`) بدل امتلاك القيمة."
                            .to_string(),
                    );
                }
                if parsed.contains_call("clone") || parsed.contains_call("to_owned") {
                    return Err(
                        "انتهاك ثابت التدريب 01: يُمنع استخدام `.clone()` أو `.to_owned()` للتحايل على خطأ النقل `E0382`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 01: يجب الإبقاء على `fn main`.".to_string());
                };
                if !main_body.contains_call("count_bytes")
                    || !main_body.contains_macro_call("assert_eq")
                    || !parsed.has_string_literal("AUDIT|auth|ok")
                    || !main_body.body_compact().contains("13")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 01: يجب استدعاء `count_bytes` والإبقاء على تأكيدات `assert_eq!` للنص \"AUDIT|auth|ok\" والطول `13`."
                            .to_string(),
                    );
                }
            }
            "02_split_borrow.rs" => {
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 02: يجب الإبقاء على `fn main`.".to_string());
                };
                if main_body.has_unsafe_block() {
                    return Err(
                        "انتهاك ثابت الأمان في التدريب 02: يُمنع استخدام `unsafe` لتقسيم الاستعارة المتغيرة."
                            .to_string(),
                    );
                }
                if !(main_body.contains_call("split_at_mut")
                    || main_body.contains_call("split_at_mut_checked")
                    || main_body.contains_call("chunks_mut")
                    || main_body.contains_call("chunks_exact_mut"))
                {
                    return Err(
                        "انتهاك ثابت التقسيم في التدريب 02: يجب تقسيم الشريحة بواجهة آمنة مثل `split_at_mut` للحصول على مرجعين `&mut` منفصلين معًا."
                            .to_string(),
                    );
                }
                if !main_body.contains_ident("scores")
                    || !main_body.contains_macro_call("assert_eq")
                    || !main_body.body_compact().contains("[15,25,28,38]")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 02: يجب الإبقاء على `scores` وتأكيد `assert_eq!(scores, [15, 25, 28, 38])`."
                            .to_string(),
                    );
                }
            }
            "03_write_lifetimes.rs" => {
                if !parsed.contains_ident("HeaderView") {
                    return Err(
                        "انتهاك بنية التدريب 03: يجب الإبقاء على البنية `HeaderView`.".to_string(),
                    );
                }
                let Some(pick_fn) = parsed.fn_body("pick_longer") else {
                    return Err(
                        "انتهاك بنية التدريب 03: يجب الإبقاء على الدالة `fn pick_longer`."
                            .to_string(),
                    );
                };
                let pick_sig = pick_fn.sig_compact();
                if !pick_sig.contains('\'')
                    || !pick_sig.contains("->&'")
                    || pick_fn.sig_contains_ident("String")
                {
                    return Err(
                        "انتهاك مدد الصلاحية في التدريب 03: يجب كتابة مدة صلاحية صريحة في `pick_longer` تُعيد مرجعًا (`&'a str`) دون تخصيص `String`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 03: يجب الإبقاء على `fn main`.".to_string());
                };
                if !main_body.contains_ident("HeaderView")
                    || !main_body.contains_call("pick_longer")
                    || !main_body.contains_macro_call("assert_eq")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 03: يجب إنشاء `HeaderView` واستدعاء `pick_longer` مع الإبقاء على `assert_eq!`."
                            .to_string(),
                    );
                }
                for required in ["authorization=bearer_xyz", "authorization", "bearer_xyz"] {
                    if !parsed.has_string_literal(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 03: يجب الإبقاء على التحقق من \"{required}\"."
                        ));
                    }
                }
            }
            "04_reborrow_and_nll.rs" => {
                let Some(apply_fn) = parsed.fn_body("apply_generic") else {
                    return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على الدالة العامة `fn apply_generic`."
                            .to_string(),
                    );
                };
                if !apply_fn.sig_contains_ident("FnOnce") || apply_fn.sig_contains_ident("String") {
                    return Err(
                        "انتهاك توقيع التدريب 04: يجب أن تبقى `apply_generic<T, F: FnOnce(T)>` عامة دون تخصيصها لـ `String`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 04: يجب الإبقاء على `fn main`.".to_string());
                };
                let main_compact = main_body.body_compact();
                if !main_body.contains_call("apply_generic")
                    || !(main_compact.contains("&mut*r") || main_compact.contains("&mut(*r)"))
                {
                    return Err(
                        "انتهاك إعادة الاستعارة في التدريب 04: يجب تمرير `&mut *r` صراحةً إلى `apply_generic` بدل استهلاك `r`."
                            .to_string(),
                    );
                }
                if !main_body.contains_call("push_str")
                    || !main_body.contains_macro_call("assert_eq")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على `push_str` وتأكيدات `assert_eq!` داخل `main`."
                            .to_string(),
                    );
                }
                for required in [":ok", ":done", "auth:ok:done"] {
                    if !parsed.has_string_literal(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 04: يجب الإبقاء على التحقق من \"{required}\"."
                        ));
                    }
                }
            }
            "05_variance_and_hrtb.rs" => {
                let Some(measure_fn) = parsed.fn_body("measure_local") else {
                    return Err(
                        "انتهاك بنية التدريب 05: يجب الإبقاء على الدالة `fn measure_local`."
                            .to_string(),
                    );
                };
                if !measure_fn.has_hrtb_trait_bound("Fn") || !measure_fn.contains_call("transform")
                {
                    return Err(
                        "انتهاك HRTB في التدريب 05: يجب تقييد `measure_local` بـ `for<'a> Fn(&'a str) -> &'a str` واستدعاء `transform`."
                            .to_string(),
                    );
                }
                let Some(replace_fn) = parsed.fn_body("replace_if_nonempty") else {
                    return Err(
                        "انتهاك بنية التدريب 05: يجب الإبقاء على الدالة `fn replace_if_nonempty`."
                            .to_string(),
                    );
                };
                if !replace_fn.sig_compact().contains("&mut&'") {
                    return Err(
                        "انتهاك توقيع التدريب 05: يجب الإبقاء على المعامل الثابت `&mut &'a str` في `replace_if_nonempty`."
                            .to_string(),
                    );
                }
                let Some(main_body) = parsed.fn_body("main") else {
                    return Err("انتهاك بنية التدريب 05: يجب الإبقاء على `fn main`.".to_string());
                };
                if !main_body.contains_call("measure_local")
                    || !main_body.contains_call("replace_if_nonempty")
                    || !main_body.contains_macro_call("assert_eq")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 05: يجب استدعاء `measure_local` و`replace_if_nonempty` مع الإبقاء على `assert_eq!`."
                            .to_string(),
                    );
                }
                for required in ["srv:ready", "v2"] {
                    if !parsed.has_string_literal(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 05: يجب الإبقاء على التحقق من \"{required}\"."
                        ));
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn assert_drill_harness_self_checks() {
        let drills = [
            "01_move_and_borrow.rs",
            "02_split_borrow.rs",
            "03_write_lifetimes.rs",
            "04_reborrow_and_nll.rs",
            "05_variance_and_hrtb.rs",
        ];
        for drill in drills {
            assert!(
                verify_drill_source_invariants(drill, "fn main() {}").is_err(),
                "self-check: empty fn main() {{}} must be rejected for {drill}"
            );
        }

        let bypass_cases = [
            (
                "01_move_and_borrow.rs",
                "fn count_bytes(msg: String) -> usize { msg.len() } fn main() { let p = String::from(\"AUDIT|auth|ok\"); assert_eq!(count_bytes(p.clone()), 13); }",
            ),
            (
                "02_split_borrow.rs",
                "fn main() { let scores = [15, 25, 28, 38]; assert_eq!(scores, [15, 25, 28, 38]); }",
            ),
            (
                "03_write_lifetimes.rs",
                "struct HeaderView { key: String, value: String } fn pick_longer(a: &str, b: &str) -> String { a.to_string() } fn main() { let v = HeaderView { key: String::new(), value: String::new() }; assert_eq!(pick_longer(\"authorization=bearer_xyz\", \"bearer_xyz\"), \"authorization\"); }",
            ),
            (
                "04_reborrow_and_nll.rs",
                "fn apply_generic<F: FnOnce(&mut String)>(val: &mut String, f: F) { f(val); } fn main() { let mut r = String::new(); apply_generic(&mut r, |s| s.push_str(\":ok\")); r.push_str(\":done\"); assert_eq!(r, \"auth:ok:done\"); }",
            ),
            (
                "05_variance_and_hrtb.rs",
                "fn measure_local<'a, F: Fn(&'a str) -> &'a str>(_: &str, _: &str, transform: F) -> usize { transform(\"srv:ready\").len() } fn replace_if_nonempty<'a>(slot: &mut &'a str, c: &'a str) { *slot = c; } fn main() { let mut s = \"v2\"; replace_if_nonempty(&mut s, \"v2\"); assert_eq!(measure_local(\"\", \"\", |x| x), 9); }",
            ),
        ];
        for (drill, bypass) in bypass_cases {
            assert!(
                verify_drill_source_invariants(drill, bypass).is_err(),
                "self-check: trivial bypass must be rejected for {drill}"
            );
        }
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_harness_self_checks();

        ex_guard_kit::DrillSuite::new("ex_01", env!("CARGO_MANIFEST_DIR"))
            .binary_drills(&[
                "01_move_and_borrow.rs",
                "02_split_borrow.rs",
                "03_write_lifetimes.rs",
                "04_reborrow_and_nll.rs",
                "05_variance_and_hrtb.rs",
            ])
            .with_source_guard(verify_drill_source_invariants)
            .run();
    }
}
