# 5.1 المؤشرات الذكية (`Box<T>`, `Rc<T>`, `RefCell<T>`)

**المؤشر الذكي (Smart Pointer)** هو هيكل يملك بيانات على الـ Heap ويطبّق `Deref` (ليتصرف كمرجع) و `Drop` (ليحرّر الذاكرة تلقائيًا) — وتلجأ إليه عندما تحتاج إلى حجم ثابت لنوع عودي، أو تعدد ملاك، أو تعديل داخلي.

## مثال عملي

```rust
use std::cell::RefCell;
use std::rc::Rc;

// 1) Box<T>: يسمح بنوع عودي (Recursive) لأن حجم المؤشر معروف وثابت
#[derive(Debug)]
enum List {
    Cons(i32, Box<List>),
    Nil,
}

fn main() {
    let list = List::Cons(1, Box::new(List::Cons(2, Box::new(List::Nil))));
    println!("القائمة: {list:?}");

    // 2) Rc<RefCell<T>>: عدة ملاك مع إمكانية التعديل داخل خيط واحد
    let shared = Rc::new(RefCell::new(vec![10, 20]));
    let a = Rc::clone(&shared);     // يزيد عدّاد المراجع فقط (لا ينسخ البيانات)
    let b = Rc::clone(&shared);

    a.borrow_mut().push(30);        // فحص قاعدة الاستعارة وقت التشغيل
    println!("من b: {:?} (عدد الملاك: {})", b.borrow(), Rc::strong_count(&shared));
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ تعريف نوع عودي بدون Box: حجمه لا نهائي وقت الترجمة
enum List {
    Cons(i32, List), // ❌ خطأ: recursive type `List` has infinite size
    Nil,
}

fn main() {
    let _ = List::Nil;
}
```

**لماذا يفشل؟** المترجم يحتاج معرفة حجم `List` بالبايت وقت الترجمة، وبما أن `List` تحتوي `List` مباشرة فحجمها لا نهائي؛ تغليفها بـ `Box<List>` يحوّلها إلى مؤشر بحجم ثابت (8 بايت على أنظمة 64-بت).

## متى تختار كل مؤشر ذكي؟ (دليل سريع)

| المؤشر | عدد الملاك | التعديل | وقت فحص قواعد الاستعارة | آمن بين الخيوط؟ |
| --- | --- | --- | --- | --- |
| **`Box<T>`** | مالك واحد | مع `mut` | وقت الترجمة | نعم |
| **`Rc<T>`** | متعدد | قراءة فقط | وقت الترجمة | **لا** (خيط واحد فقط) |
| **`RefCell<T>`** | مالك واحد | تعديل داخلي (Interior Mutability) | **وقت التشغيل** (يسبب `panic!` عند المخالفة) | **لا** (خيط واحد فقط) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى ينكسر `RefCell<T>`؟** إذا أخذت `borrow_mut()` مرتين متداخلتين في نفس الوقت، ينجح الكود في الترجمة لكنه **ينهار بـ `panic!` وقت التشغيل** — لذا استخدمه فقط عندما تكون متأكدًا من منطق الاستعارة لكن المترجم لا يستطيع إثباته.
- **خطر دورات المراجع مع `Rc`:** إذا أشار `Rc` A إلى B و B إلى A، فلن يصل العدّاد إلى صفر أبدًا (Memory Leak)؛ يُحل ذلك بكسر الدورة عبر `Weak<T>`.

## خطأ شائع

> **الخطأ:** كتابة `shared.clone()` وظنًا أن `Rc::clone` ينسخ البيانات كاملة مثل `String::clone`.
> **التصحيح:** فضّل كتابة `Rc::clone(&shared)` لتوضيح للقارئ أنه مجرد زيادة عدّاد مراجع رخيص جدًا (O(1)) وليس نسخًا عميقًا للبيانات.

## توقّع النتيجة

ما قيمة `Rc::strong_count(&x)` في السطر الأخير؟

```rust
use std::rc::Rc;

fn main() {
    let x = Rc::new(String::from("Rust"));
    {
        let _y = Rc::clone(&x);
        println!("داخل النطاق: {}", Rc::strong_count(&x));
    }
    println!("خارج النطاق: {}", Rc::strong_count(&x));
}
```

<details>
<summary>تحقق من توقعك</summary>

داخل النطاق: **`2`**، وخارج النطاق: **`1`**.
بمجرد خروج `_y` من النطاق يستدعى `Drop` فينقص العدّاد تلقائيًا؛ ولا تُحرَّر الذاكرة الفعلية إلا عندما يصبح العدّاد `0`.

</details>

## تحدي

أنشئ عدّادًا مشتركًا `Rc<RefCell<u32>>` يبدأ بقيمة `0`، أنشئ منه مالكَين `worker1` و `worker2` باستخدام `Rc::clone`، اجعل الأول يزيده بـ `3` والثاني يزيده بـ `7`، ثم اطبع القيمة النهائية (`10`).

<details>
<summary>الحل المقترح</summary>

```rust
use std::cell::RefCell;
use std::rc::Rc;

fn main() {
    let counter = Rc::new(RefCell::new(0u32));
    let worker1 = Rc::clone(&counter);
    let worker2 = Rc::clone(&counter);

    *worker1.borrow_mut() += 3;
    *worker2.borrow_mut() += 7;

    println!("المجموع: {}", counter.borrow());
}
```

</details>

---

- استخدم `Box<T>` للأنواع العودية أو لنقل ملكية بيانات كبيرة على الـ Heap أو مع `Box<dyn Trait>`.
- استخدم `Rc<T>` لتعدد الملاك في خيط واحد، واجمعه مع `RefCell<T>` عند الحاجة للتعديل الداخلي.
- `RefCell<T>` ينقل فحص الاستعارة إلى وقت التشغيل: مخالفة قاعدة القارئ/الكاتب تسبّب `panic!`.

**المصادر:** The Rust Programming Language (Ch. 15)، Too Many Linked Lists | **التالي:** [5.2 التزامن الآمن](02-concurrency-and-atomics.md)
