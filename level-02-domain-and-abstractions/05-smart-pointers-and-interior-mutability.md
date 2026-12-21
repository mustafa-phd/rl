# 2.5 المؤشرات الذكية والتعديل الداخلي (`Box`, `Rc`, `Weak`, `Cell`, `RefCell`, `Cow`)

المؤشرات الذكية في Rust هياكل تملك بيانات وتطبّق سمتي **`Deref`** (لتعمل كمرجع عادي) و **`Drop`** (لتحرير المورد تلقائيًا)، وتتيح أنماطًا لا تغطيها الملكية البسيطة: التخصيص الفردي على Heap (`Box`)، الملكية المشتركة وكسر الحلقات (`Rc`/`Weak`)، التعديل الداخلي (`Cell`/`RefCell`)، وتجنّب النسخ إلا عند الحاجة (`Cow`).

## مثال عملي

```rust
use std::{borrow::Cow, cell::RefCell, rc::{Rc, Weak}};

// 1) Box<T>: ضروري للأنواع العودية ذات الحجم غير المحدود وقت الترجمة
enum List { Cons(i32, Box<List>), Nil }
fn sum(l: &List) -> i32 { match l { List::Cons(v, n) => v + sum(n), List::Nil => 0 } }

// 2) Cow<'a, str>: صفر تخصيص دون تعديل، وتخصيص String فقط عند التعديل
fn sanitize<'a>(s: &'a str) -> Cow<'a, str> {
    if s.contains('\r') { Cow::Owned(s.replace('\r', "")) } else { Cow::Borrowed(s) }
}

fn main() {
    let list = List::Cons(10, Box::new(List::Cons(20, Box::new(List::Nil))));
    println!("sum={}", sum(&list));

    // 3) Rc<RefCell<T>>: ملكية مشتركة + تعديل داخلي داخل خيط واحد
    let log = Rc::new(RefCell::new(Vec::<&str>::new()));
    let (a, b) = (Rc::clone(&log), Rc::clone(&log)); // يزيد العدّاد فقط O(1)
    a.borrow_mut().push("init"); b.borrow_mut().push("ready");
    println!("log={:?}", log.borrow());

    // 4) Weak<T>: مرجع ضعيف (كمرجع الابن للأب) يكسر الحلقات ويعيد None بعد الإسقاط
    let parent = Rc::new("root");
    let weak: Weak<&str> = Rc::downgrade(&parent);
    assert_eq!(weak.upgrade().as_deref(), Some(&"root"));
    drop(parent);
    assert!(weak.upgrade().is_none());

    let (clean, fixed) = (sanitize("safe-line"), sanitize("win\r\nline"));
    println!("borrowed={} | owned={}", matches!(clean, Cow::Borrowed(_)), fixed.trim());
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ تعريف نوع عودي بدون Box يجعل حجمه لا نهائيًا وقت الترجمة
enum BadList { Cons(i32, BadList), Nil } // خطأ ترجمة E0072: recursive type has infinite size
fn main() {}
```

**لماذا يفشل؟** يجب أن يعرف المترجم حجم كل نوع بالبايت وقت الترجمة؛ `BadList` يحتوي نفسه مباشرةً فحجمه ∞، وتغليفه بـ `Box<BadList>` يحوّله لمؤشر ثابت الحجم (8 بايت).

## مقارنة المؤشرات الذكية (خيط واحد مقابل متعددة الخيوط)

| المؤشر | الملكية | فحص قواعد الاستعارة | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Box<T>`** | مالك وحيد على Heap | وقت الترجمة | أنواع عودية، هياكل ضخمة، `Box<dyn Trait>` |
| **`Rc<T>`** | مشتركة (خيط واحد) | وقت الترجمة (قراءة فقط) | رسوم بيانية أو أشجار تشارك عقدًا في خيط واحد |
| **`Cell<T>`** | مالك وحيد | **وقت الترجمة** (نسخ/استبدال لـ `Copy` دون `panic!`) | عدّادات أو أعلام صغيرة (`u32`, `bool`) بتعديل داخلي خفيف |
| **`RefCell<T>`** | مالك وحيد | **وقت التشغيل** (يُحدث `panic!` عند الخرق) | تعديل داخلي لأنواع غير `Copy` مثل `Vec` أو Cache في خيط واحد |
| **`Cow<'a, T>`** | مستعارة أو مملوكة | وقت الترجمة | دوال تعدّل البيانات نادرًا وتريد صفر نسخ في المسار الشائع |
| **`Arc<Mutex<T>>`** | مشتركة **بين الخيوط** | وقت التشغيل (حجب/قفل) | بديل `Rc<RefCell<T>>` الآمن للتزامن (المستوى 4) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **`Cell` مقابل `RefCell`:** أحيانًا تكون البنية ثابتة خارجيًا (`&self`) لكنها تحتاج تعديلًا داخليًا؛ اختر `Cell<T>` لقيم `Copy` (ينسخ القيمة دون حراس استعارة أو `panic!`)، و`RefCell<T>` للأنواع الأكبر أو غير `Copy` حيث يُنقل فحص الاستعارة لوقت التشغيل.
- **خطر الحلقات المرجعية (Reference Cycles):** إذا أشار `Rc` أ إلى ب وب إلى أ، فلن يصل العدّاد للصفر أبدًا! اكسر الحلقات باستخدام **`Weak<T>`** (`Rc::downgrade`) ثم تحقّق من صلاحيته عبر `Weak::upgrade()` التي تعيد `None` بعد إسقاط المالك.

## خطأ شائع

> **الخطأ:** الاحتفاظ بحارس `let mut r = cell.borrow_mut();` عبر نطاق طويل ثم استدعاء دالة أخرى تستدعي `cell.borrow()` على نفس الـ `RefCell`.
> **التصحيح:** ذلك يسبّب `panic!` فوريًا (`already mutably borrowed`)! اجعل نطاق `borrow_mut()` قصيرًا جدًا (داخل `{ ... }` أو عبر `drop(r)`).

## توقّع النتيجة

ما قيمة `Rc::strong_count(&a)` في كل سطر طباعة؟

```rust
use std::rc::Rc;
fn main() {
    let a = Rc::new(10);
    println!("1) {}", Rc::strong_count(&a));
    { let _b = Rc::clone(&a); println!("2) {}", Rc::strong_count(&a)); }
    println!("3) {}", Rc::strong_count(&a));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`1`** ثم **`2`** ثم **`1`**. `Rc::clone` يرفع العدّاد بمقدار 1، وعند خروج `_b` من النطاق يستدعي `Drop` فينخفض العدّاد إلى 1 وتبقى الذاكرة محفوظة حتى يخرج `a`.

</details>

## تحدي

اكتب دالة `normalize_path<'a>(p: &'a str) -> Cow<'a, str>` تعيد `Cow::Borrowed(p)` إذا لم يحتوِ المسار على `"//"`، وتعيد `Cow::Owned` بعد استبدال `"//"` بـ `"/"` إن وجدت، وتحقّق في `main` أن المسار النظيف لم يُخصّص له ذاكرة جديدة.

<details>
<summary>الحل المقترح</summary>

```rust
use std::borrow::Cow;
fn normalize_path<'a>(p: &'a str) -> Cow<'a, str> {
    if p.contains("//") { Cow::Owned(p.replace("//", "/")) } else { Cow::Borrowed(p) }
}
fn main() {
    let (a, b) = (normalize_path("/etc/hosts"), normalize_path("/var//log"));
    assert!(matches!(a, Cow::Borrowed(_)));
    assert_eq!(b, "/var/log");
    println!("a={a}, b={b}");
}
```

</details>

---

- `Box<T>` للملكية المفردة على Heap والأنواع العودية؛ `Rc<T>` للملكية المشتركة في خيط واحد، و`Weak<T>` لكسر الحلقات.
- `Cell<T>` للتعديل الداخلي بالنسخ لقيم `Copy` دون `panic!`؛ و`RefCell<T>` للأنواع غير `Copy` بفحص وقت التشغيل — قلّص نطاق `borrow_mut()`.
- `Cow<'a, T>` يمنحك أداءً صفري التخصيص في المسار الشائع مع مرونة التعديل عند الحاجة.

**المصادر:** [The Rust Programming Language (Ch. 15)](https://doc.rust-lang.org/book/)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **التالي:** [2.6 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](06-collections-complexity-and-hashing.md)
