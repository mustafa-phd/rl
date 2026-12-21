# 2.5 المؤشرات الذكية والتعديل الداخلي (`Box`, `Rc`, `RefCell`, `Cow`)

المؤشرات الذكية في Rust هياكل تملك بيانات وتطبّق سمتي **`Deref`** (لتعمل كمرجع عادي) و **`Drop`** (لتحرير المورد تلقائيًا)، وتتيح لك ثلاثة أنماط لا تغطيها الملكية البسيطة: التخصيص الفردي على Heap (`Box`)، الملكية المشتركة (`Rc`)، التعديل الداخلي (`RefCell`)، وتجنّب النسخ إلا عند الحاجة (`Cow`).

## مثال عملي

```rust
use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

// 1) Box<T>: ضروري للأنواع العودية (Recursive) ذات الحجم غير المحدود وقت الترجمة
enum List { Cons(i32, Box<List>), Nil }

// 2) Cow<'a, str>: صفر تخصيص إذا لم يحتج النص لتعديل، ويخصّص String فقط عند التعديل
fn sanitize<'a>(input: &'a str) -> Cow<'a, str> {
    if input.contains('\r') {
        Cow::Owned(input.replace('\r', "")) // تخصيص عند الحاجة فقط
    } else {
        Cow::Borrowed(input)                // صفر نسخ وتخصيص!
    }
}

fn main() {
    let _list = List::Cons(1, Box::new(List::Nil));

    // 3) Rc<RefCell<T>>: ملكية مشتركة + تعديل داخلي داخل خيط واحد
    let shared_log = Rc::new(RefCell::new(Vec::<&str>::new()));
    let worker_a = Rc::clone(&shared_log); // يزيد عدّاد المراجع فقط (O(1))
    let worker_b = Rc::clone(&shared_log);

    worker_a.borrow_mut().push("init");
    worker_b.borrow_mut().push("ready");
    println!("log={:?}", shared_log.borrow());

    let clean = sanitize("safe-line");
    let fixed = sanitize("win\r\nline");
    println!("borrowed={} | owned={}", matches!(clean, Cow::Borrowed(_)), fixed.trim());
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ تعريف نوع عودي بدون Box يجعل حجمه لا نهائيًا وقت الترجمة
enum BadList {
    Cons(i32, BadList), // خطأ ترجمة E0072: recursive type `BadList` has infinite size
    Nil,
}

fn main() {}
```

**لماذا يفشل؟** يجب أن يعرف المترجم حجم كل نوع بالبايت وقت الترجمة؛ `BadList` يحتوي نفسه مباشرةً فحجمه ∞. تغليفه بـ `Box<BadList>` يحوّله لمؤشر ثابت الحجم (8 بايت).

## مقارنة المؤشرات الذكية (خيط واحد مقابل متعددة الخيوط)

| المؤشر | الملكية | فحص قواعد الاستعارة | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Box<T>`** | مالك وحيد على Heap | وقت الترجمة | أنواع عودية، هياكل ضخمة، `Box<dyn Trait>` |
| **`Rc<T>`** | مشتركة (خيط واحد فقط) | وقت الترجمة (قراءة فقط) | رسوم بيانية أو أشجار تشارك عقدًا في خيط واحد |
| **`RefCell<T>`** | مالك وحيد | **وقت التشغيل** (يُحدث `panic!` عند الخرق) | تعديل داخلي (Interior Mutability) مثل Mock أو Cache في خيط واحد |
| **`Cow<'a, T>`** | مستعارة أو مملوكة | وقت الترجمة | دوال تعدّل البيانات نادرًا وتريد صفر نسخ في الحالة الشائعة |
| **`Arc<Mutex<T>>`** | مشتركة **بين الخيوط** | وقت التشغيل (حجب/قفل) | بديل `Rc<RefCell<T>>` الآمن للتزامن (المستوى 4) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يوجد التعديل الداخلي (`RefCell` / `Cell`)؟** أحيانًا تكون البنية ثابتة منطقيًا من الخارج (`&self`) لكنها تحتاج لتحديث عدّاد داخلي أو ذاكرة تخزين مؤقت (Cache). `RefCell` ينقل فحص قاعدة "قراء متعددون أو كاتب واحد" من وقت الترجمة إلى وقت التشغيل.
- **خطر تسريب الذاكرة (Reference Cycles):** إذا أشار `Rc` أ إلى `Rc` ب وأشار ب إلى أ، لن يصل العدّاد للصفر أبدًا! اكسر الحلقات دائمًا باستخدام **`Weak<T>`** (`Rc::downgrade`).

## خطأ شائع

> **الخطأ:** الاحتفاظ بحارس `let mut r = cell.borrow_mut();` عبر نطاق طويل ثم استدعاء دالة أخرى تستدعي `cell.borrow()` على نفس الـ `RefCell`.
> **التصحيح:** ذلك يسبّب `panic!` فوريًا (`already mutably borrowed`)! اجعل نطاق `borrow_mut()` قصيرًا جدًا (أو أغلقه داخل `{ ... }` أو استدعِ `drop(r)`).

## توقّع النتيجة

ما قيمة `Rc::strong_count(&a)` في كل سطر طباعة؟

```rust
use std::rc::Rc;

fn main() {
    let a = Rc::new(10);
    println!("1) {}", Rc::strong_count(&a));
    {
        let _b = Rc::clone(&a);
        println!("2) {}", Rc::strong_count(&a));
    }
    println!("3) {}", Rc::strong_count(&a));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`1`** ثم **`2`** ثم **`1`**.
`Rc::clone` يرفع العدّاد بمقدار 1، وعند خروج `_b` من النطاق يستدعي `Drop` فينخفض العدّاد إلى 1 وتبقى الذاكرة محفوظة حتى يخرج `a` نفسه.

</details>

## تحدي

اكتب دالة `normalize_path<'a>(p: &'a str) -> Cow<'a, str>` تعيد `Cow::Borrowed(p)` إذا لم يبدأ المسار بـ `"//"`، وتعيد `Cow::Owned` بعد استبدال `"//"` بـ `"/"` إن وجدت، وتحقّق في `main` أن المسار النظيف لم يُخصّص له ذاكرة جديدة.

<details>
<summary>الحل المقترح</summary>

```rust
use std::borrow::Cow;

fn normalize_path<'a>(p: &'a str) -> Cow<'a, str> {
    if p.contains("//") {
        Cow::Owned(p.replace("//", "/"))
    } else {
        Cow::Borrowed(p)
    }
}

fn main() {
    let a = normalize_path("/etc/hosts");
    let b = normalize_path("/var//log");
    assert!(matches!(a, Cow::Borrowed(_)));
    assert_eq!(b, "/var/log");
    println!("a={a}, b={b}");
}
```

</details>

---

- `Box<T>` للملكية المفردة على Heap والأنواع العودية؛ `Rc<T>` للملكية المشتركة في خيط واحد (واكسر الحلقات بـ `Weak<T>`).
- `RefCell<T>` ينقل فحص الاستعارة لوقت التشغيل — قلّص نطاق `borrow_mut()` لتفادي `panic!`.
- `Cow<'a, T>` يمنحك أداءً صفري التخصيص في المسار الشائع مع مرونة التعديل عند الحاجة.

**المصادر:** The Rust Programming Language (Ch. 15)، Too Many Linked Lists | **التالي:** [2.6 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](06-collections-complexity-and-hashing.md)
