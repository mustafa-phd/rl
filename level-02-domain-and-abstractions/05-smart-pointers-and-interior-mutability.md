# 2.5 المؤشرات الذكية والتعديل الداخلي (`Deref`, `Box`, `Rc`/`Arc`, `Weak`, `Cell`/`RefCell`, `OnceLock`/`LazyLock`, `Cow`, `UnsafeCell`)

المؤشرات الذكية في Rust هياكل تملك بيانات وتطبّق سمتي **`Deref`** (لتعمل كمرجع عادي عبر التحويل التلقائي) و **`Drop`** (لتحرير المورد تلقائيًا بـ RAII)، وتتيح أنماطًا لا تغطيها الملكية البسيطة: التخصيص الفردي على Heap (`Box`)، الملكية المشتركة وكسر الحلقات (`Rc`/`Arc`/`Weak`)، التعديل الداخلي (`Cell`/`RefCell` والتهيئة الكسولة `OnceCell`/`OnceLock`/`LazyCell`/`LazyLock` المبنية جميعها على **`UnsafeCell`**)، وتجنّب النسخ إلا عند الحاجة (`Cow`).

**خريطة الدرس:** نبدأ بالمثال العملي الموحّد، ثم نفكّك قواعد **`Deref` / `DerefMut` Coercion**، ثم نغوص في **`Box<T>`** مقابل **`Box<[T]>`** (نحيف مقابل سمين ومحاذير `Box::drop`)، ثم نقارن **`Rc<T>`** و **`Arc<T>`** مع **`Weak<T>`** لكسر الحلقات المرجعية، ثم نميّز بدقة بين **`Cell<T>`** (بلا `panic!`) و **`RefCell<T>`** (فحص استعارة وقت التشغيل)، ونغطي التهيئة لمرة واحدة عبر **`OnceCell`/`OnceLock`** و **`LazyCell`/`LazyLock`**، ثم نوسّع **`Cow<'a, str>`** و **`Cow<'a, [T]>`**، وأخيرًا نكشف **`UnsafeCell<T>`** بوصفها الأساس السليم الوحيد للتعديل الداخلي في Rust.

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

**لماذا يفشل؟** يجب أن يعرف المترجم حجم كل نوع بالبايت وقت الترجمة لحجزه على المكدس؛ `BadList` يحتوي نفسه مباشرةً فحجمه ∞، وتغليفه بـ `Box<BadList>` يحوّله لمؤشر ثابت الحجم (8 بايت) فيُحلّ الخطأ **`E0072`**.

---

## قواعد تحويل `Deref` و `DerefMut` (`Deref Coercion`)

لماذا تقبل دالة `fn greet(s: &str)` تمرير `&String` أو حتى `&Box<String>` دون كتابة `&**b`؟ لأن المترجم يطبّق **تحويل `Deref` التلقائي** وقت الترجمة (بصفر تكلفة زمنية) في ثلاث حالات بالضبط:

1. **`&T` ← `&U`** عندما `T: Deref<Target = U>` (مثل `&String` ← `&str`، و `&Vec<T>` ← `&[T]`).
2. **`&mut T` ← `&mut U`** عندما `T: DerefMut<Target = U>` (مثل `&mut String` ← `&mut str`).
3. **`&mut T` ← `&U`** عندما `T: Deref<Target = U>` (يخفض المرجع القابل للتعديل إلى مرجع مشترك بأمان).

> **لماذا يُمنع العكس (`&T` ← `&mut U`)؟** لأن تحويل مرجع مشترك إلى مرجع حصري قابل للتعديل يخرق قاعدة الاستعارة الأساسية (قد توجد مراجع `&T` أخرى حيّة في الوقت نفسه).
> **قاعدة تصميم (`API Guidelines`):** لا تطبّق `Deref` إلا على **المؤشرات الذكية**؛ لا تستخدمها لمحاكاة الوراثة الكائنية، واستخدم `AsRef<U>` للتحويلات الصريحة.

---

## تشريح `Box<T>` مقابل `Box<[T]>` (مؤشر نحيف مقابل مؤشر سمين)

يمتلك `Box<T>` قيمة واحدة على `Heap` ويحرّرها تلقائيًا عند خروجه من النطاق؛ ونستخدمه في أربع حالات: الأنواع العودية (`E0072`)، تجنّب نسخ هياكل ضخمة على المكدس، كائنات السمات `Box<dyn Trait>`، و**الشرائح المملوكة ثابتة الطول `Box<[T]>` و `Box<str>`**.

تأمّل الفرق في الحجم على معمارية 64-بت:
- **`Box<i32>` = `8` بايت (مؤشر نحيف):** عنوان واحد على الـ Heap لأن حجم `i32` معروف وقت الترجمة.
- **`Box<[i32]>` / `Box<str>` = `16` بايت (مؤشر سمين):** `(ptr, len)` فقط — أصغر من `Vec<i32>` / `String` (**`24` بايت**: `ptr, len, cap`) لأننا نستغني عن حقل `capacity` بمجرد أن يصبح الطول ثابتًا!
- **انتبه لإعادة التخصيص في `vec.into_boxed_slice()`:** إذا كانت `vec.len() == vec.capacity()` فإن التحويل **صفري النسخ**؛ أما إذا كانت **`len < capacity`** (سعة زائدة غير مستخدمة)، فتعيد `into_boxed_slice()` **تخصيص الذاكرة (`realloc`)** لتقليص الحجز إلى المقاس الدقيق `len` بالضبط (مثل `shrink_to_fit`) قبل إسقاط حقل السعة.
- **تحذير فيضان المكدس (`Stack Overflow`) في `Box::drop` للأنواع العودية:** عند إسقاط قائمة عودية عميقة مثل `enum List { Cons(i32, Box<List>), Nil }` تحوي عشرات الآلاف من العُقد، يستدعي `Drop` التلقائي المُولَّد من المترجم نفسه تكراريًا (`Box::drop` ← `List::drop` ← `Box::drop` ...) فيستهلك إطار مكدس لكل عقدة حتى ينهار البرنامج بـ **`Stack Overflow`**. في البنى الإنتاجية العميقة، طبّق **`Drop` تكراريًا بحلقة `while let`** باستخدام `std::mem::replace` بدل الاعتماد على `Drop` التلقائي.

```rust
use std::mem::size_of;

fn main() {
    let boxed_slice: Box<[u8]> = vec![1, 2, 3, 4].into_boxed_slice();
    assert_eq!(size_of::<Box<i32>>(), size_of::<usize>());         // 8B (نحيف)
    assert_eq!(size_of::<Box<[u8]>>(), 2 * size_of::<usize>());    // 16B (سمين: ptr + len)
    assert_eq!(size_of::<Vec<u8>>(), 3 * size_of::<usize>());      // 24B (ptr + len + cap)
    println!("Box<i32>={}B | Box<[u8]>={}B | Vec<u8>={}B | len={}",
        size_of::<Box<i32>>(), size_of::<Box<[u8]>>(), size_of::<Vec<u8>>(), boxed_slice.len());
}
```

---

## `Rc<T>` مقابل `Arc<T>` + `Weak<T>` وكسر الحلقات المرجعية

عندما تشترك عدة أجزاء في ملكية بيانات واحدة للقراءة فقط، تحتفظ الذاكرة على الـ Heap ببنية تحكّم تحتوي **عدّادين**:

```text
  Rc<T> (خيط واحد — !Send + !Sync)          Arc<T> (متعدد الخيوط — Send + Sync إذا T كذلك)
  ┌──────────────────────────────┐          ┌──────────────────────────────────┐
  │ strong: Cell<usize>          │          │ strong: AtomicUsize              │
  │ weak:   Cell<usize>          │          │ weak:   AtomicUsize              │
  │ value:  T                    │          │ value:  T                        │
  └──────────────────────────────┘          └──────────────────────────────────┘
   زيادة/نقصان بتعليمة عادية سريعة            زيادة/نقصان بتعليمة ذرية (Atomic RMW)
```

- **لماذا نفضّل `Rc::clone(&x)` و `Arc::clone(&x)` على `x.clone()`؟** كلاهما ينفّذ الدالة نفسها بالضبط، لكن النمط الاصطلاحي في Rust يكتب `Rc::clone(&x)` / `Arc::clone(&x)` لسبب هندسي واضح في مراجعات الكود والتدقيق: الإشارة الصريحة إلى أن العملية **زيادة رخيصة `O(1)` لعدّاد المراجع فقط** وليست نسخًا عميقًا مكلفًا للبيانات `T` على الـ Heap (بينما `x.clone()` يترك القارئ مترددًا هل ينسخ `Vec` ضخمًا أم مجرد عدّاد).
- **لماذا لا نستخدم `Arc` دائمًا؟** لأن عمليات `AtomicUsize` (مثل `lock xadd` على `x86_64`) تُلزم حواجز ذاكرة وتنافس خطوط الكاش بين الأنوية؛ في خيط واحد يقدّم `Rc` نفس الدلالة بلا تكلفة ذرية، ويمنع المترجم نقله بين الخيوط وقت الترجمة (`!Send`).
- **الحلقات المرجعية (`Reference Cycles`) وتسرب الذاكرة:** أمان الذاكرة في Rust يضمن **انعدام السلوك غير المعرّف (No UB)**، لكنه **لا يمنع تسرب الذاكرة (`Memory Leaks` آمنة نوعيًا)**. إذا حمل الأب `Rc<Child>` وحمل الابن `Rc<Parent>`، فلن يصل `strong_count` إلى `0` أبدًا ولن يُستدعى `Drop`!
- **الحل (`Weak<T>`) وحجز كتلة التحكم (`Control Block Pinning`):** اجعل الاتجاه الثانوي (مثل إشارة الابن للأب) **`Weak<T>`** عبر `Rc::downgrade`؛ وعند القراءة تستدعي `weak.upgrade() -> Option<Rc<T>>`. انتبه لتفصيل ذاكرة حاسم: عند وصول `strong_count == 0` يُستدعى **`Drop::drop` للقيمة `T`** فورًا، **لكن تخصيص كتلة التحكم (`Heap Control Block`) نفسه لا يُحرَّر من الـ Heap إلا عند وصول `weak_count == 0`** (لأن العدّاد الضعيف نفسه مخزّن داخل تلك الكتلة). لذلك فإن إبقاء مراجع `Weak<T>` حيّة لفترة طويلة لقيم `T` كبيرة الحجم يُبقي مساحة تخصيصها محجوزة على الـ Heap حتى تُسقط كل الـ `Weak`.

```rust
use std::{cell::RefCell, rc::{Rc, Weak}};

struct Node {
    name: &'static str,
    parent: RefCell<Weak<Node>>,      // مرجع ضعيف يكسر الحلقة
    children: RefCell<Vec<Rc<Node>>>, // الأب يملك الأبناء بملكية قوية
}

fn main() {
    let parent = Rc::new(Node { name: "root", parent: RefCell::new(Weak::new()), children: RefCell::new(vec![]) });
    let child = Rc::new(Node { name: "leaf", parent: RefCell::new(Rc::downgrade(&parent)), children: RefCell::new(vec![]) });
    parent.children.borrow_mut().push(Rc::clone(&child));

    println!("parent strong={} weak={} | child->parent={}",
        Rc::strong_count(&parent), Rc::weak_count(&parent),
        child.parent.borrow().upgrade().unwrap().name);
}
```

---

## `Cell<T>` مقابل `RefCell<T>` — التعديل الداخلي بوعي كامل

يسمح **التعديل الداخلي (`Interior Mutability`)** بتعديل بيانات داخلية عبر مرجع مشترك `&self` مع الحفاظ على سلامة الذاكرة، لكن بطريقتين مختلفتين جذريًا:

| المعيار | **`Cell<T>`** | **`RefCell<T>`** |
| --- | --- | --- |
| **آلية العمل** | **تحريك/استبدال كامل للداخل (`Move-in / Move-out`)**: الدوال `set` و `replace` و `swap` و `take` تعمل حتى مع الأنواع **غير الـ `Copy`** (`take` تتطلب `T: Default` فقط)، بينما **`get()` وحدها تتطلب `T: Copy`** | **فحص استعارة ديناميكي** عبر عدّاد `borrow_state: Cell<isize>` (`0` فارغ، `>0` قراءة، `-1` كتابة) |
| **هل يعيد مرجعًا `&T` أو `&mut T` للداخل؟** | **أبدًا** — لذلك يستحيل حدوث تداخل مراجع (Aliasing) | **نعم** — عبر حراس RAII (`Ref<T>` و `RefMut<T>`) تُنقص العدّاد عند `Drop` |
| **خطر `panic!` وقت التشغيل** | **صفر (مستحيل أن يُحدث `panic!`)** | **ممكن** إذا طلبت `borrow_mut()` أثناء وجود أي `borrow()` أو `borrow_mut()` حيّ (استخدم `try_borrow_mut()` لتفادي الـ `panic!`) |
| **أفضل استخدام** | عدّادات وأعلام `Copy` (`u32`, `bool`, `usize`)، أو تبديل/استخراج قيم غير `Copy` (مثل `String`/`Vec`) عبر `set`/`replace`/`swap`/`take` بلا `panic!` | تعديل هياكل غير `Copy` في مكانها (`Vec::push`, `HashMap::insert`) عبر `&mut T` في خيط واحد مثل سجل التدقيق في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) |

---

## التهيئة لمرة واحدة والتهيئة الكسولة (`OnceCell`/`OnceLock` و `LazyCell`/`LazyLock`)

كثيرًا ما تحتاج قيمة تُحسَب أو تُهيَّأ **مرة واحدة فقط** ثم تُقرأ عبر `&T` طوال عمر البرنامج دون `RefCell` ولا `Mutex` متكرر. وفّرت المكتبة القياسية أربع أدوات رسمية مبنية فوق `UnsafeCell`:

| الأداة | الخيوط | إصدار الاستقرار | متى تختارها؟ |
| --- | --- | --- | --- |
| **`std::cell::OnceCell<T>`** | خيط واحد (`!Sync`) | Rust `1.70.0` | خلية تكتبها مرة واحدة (`get_or_init` / `set`) بقيم تعتمد على سياق لحظي |
| **`std::sync::OnceLock<T>`** | متعددة الخيوط (`Sync`) | Rust `1.70.0` | ثوابت `static` تُهيَّأ مرة واحدة وقت التشغيل من إعدادات أو متغيرات بيئة |
| **`std::cell::LazyCell<T>`** | خيط واحد (`!Sync`) | Rust `1.80.0` | قيمة تُهيَّأ كسولًا عند أول وصول عبر دالة تهيئة ثابتة (`Deref`) |
| **`std::sync::LazyLock<T>`** | متعددة الخيوط (`Sync`) | Rust `1.80.0` | البديل القياسي لـ `lazy_static!`/`once_cell` لثوابت `static` كسولة وآمنة بين الخيوط |

```rust
use std::cell::OnceCell;
use std::sync::LazyLock;

static DEFAULT_BANNER: LazyLock<String> = LazyLock::new(|| format!("sys-v{}", 2));

fn main() {
    let cached: OnceCell<String> = OnceCell::new();
    let v1 = cached.get_or_init(|| String::from("computed-once"));
    let v2 = cached.get_or_init(|| String::from("ignored")); // لا يُعاد التقييم
    assert_eq!(v1, "computed-once");
    assert_eq!(v1, v2);
    assert_eq!(*DEFAULT_BANNER, "sys-v2");
    println!("once={v1} | lazy={}", *DEFAULT_BANNER);
}
```

---

## `Cow<'a, str>` و `Cow<'a, [T]>` — صفر نسخ حتى لحظة التعديل

`Cow` (*Clone-on-Write*) تعداد قياسي بسيط وقوي:
`enum Cow<'a, B: ToOwned + ?Sized> { Borrowed(&'a B), Owned(B::Owned) }`.
لا يقتصر على النصوص (`Cow<'a, str>` / `String`) بل يعمل بالآلية نفسها على الشرائح (`Cow<'a, [T]>` / `Vec<T>`)؛ استدعاء **`to_mut()`** يستنسخ البيانات إلى `Owned` **فقط** عند أول تعديل فعلي:

```rust
use std::borrow::Cow;

// يمرّر الشريحة بلا أي تخصيص إذا كانت كل القيم ضمن الحد، ويخصّص Vec فقط عند أول تصحيح
fn clamp_bytes<'a>(buf: &'a [u8], max: u8) -> Cow<'a, [u8]> {
    let mut out = Cow::Borrowed(buf);
    for i in 0..buf.len() {
        if buf[i] > max {
            out.to_mut()[i] = max; // أول تعديل يحوّلها إلى Cow::Owned مرة واحدة فقط
        }
    }
    out
}

fn main() {
    let ok = clamp_bytes(&[1, 2, 3], 10);
    let clamped = clamp_bytes(&[1, 99, 3], 10);
    assert!(matches!(ok, Cow::Borrowed(_)));
    assert_eq!(clamped.as_ref(), &[1, 10, 3]);
    println!("ok_borrowed={} | clamped={:?}", matches!(ok, Cow::Borrowed(_)), clamped);
}
```

---

## `UnsafeCell<T>` — الأساس السليم الوحيد للتعديل الداخلي في Rust

سؤال مهندس أنظمة جوهري: **كيف تستطيع `Cell` و `RefCell` و `Mutex` و `AtomicUsize` تعديل قيمة خلف `&self` دون أن يفسد محوّل LLVM الكود؟**

في Rust، يحمل المرجع المشترك `&T` عقدًا صارمًا أمام المترجم و LLVM: «الذاكرة المشار إليها **لن تُكتب أبدًا** طوال عمر هذا المرجع» (مما يتيح لـ LLVM حفظ القيمة في سجل معالج وإزالة القراءات المتكررة). لذلك فإن تحويل `&T` إلى `*mut T` والكتابة فيه مباشرة **سلوك غير معرّف (Instant UB)** حتى لو كنت في خيط واحد!

الاستثناء الوحيد المعترف به داخل المترجم هو **`std::cell::UnsafeCell<T>`** (بنية لغة خاصة — `lang item` — بصفر تكلفة حجمية `#[repr(transparent)]`):
- وجود `UnsafeCell<T>` يخبر المترجم و LLVM بإيقاف افتراض «القراءة فقط» لبايتات `T` الداخلية.
- **كل** أدوات التعديل الداخلي في Rust (`Cell`, `RefCell`, `Mutex`, `RwLock`, `OnceCell`, `Atomic*`) مبنية حصرًا فوق `UnsafeCell<T>`.

```rust
use std::cell::UnsafeCell;

// نسخة تعليمية مصغّرة من Cell<T> تُظهر لماذا UnsafeCell هو البوابة السليمة الوحيدة
struct MiniCell<T: Copy> {
    inner: UnsafeCell<T>, // يُعطّل افتراض عدم التعديل لـ &MiniCell<T> بأمان أمام LLVM
}
impl<T: Copy> MiniCell<T> {
    fn new(v: T) -> Self { Self { inner: UnsafeCell::new(v) } }
    fn get(&self) -> T {
        // SAFETY: MiniCell ليس Sync (بسبب UnsafeCell)، ولا يُسلّم أي مرجع &T للخارج
        unsafe { *self.inner.get() }
    }
    fn set(&self, v: T) {
        // SAFETY: لا يوجد مرجع آخر يشير للداخل أثناء الكتابة، والوصول محصور بخيط واحد
        unsafe { *self.inner.get() = v; }
    }
}

fn main() {
    let c = MiniCell::new(10u32);
    c.set(c.get() + 5);
    assert_eq!(c.get(), 15);
    println!("mini_cell={}", c.get());
}
```

## مقارنة المؤشرات الذكية (خيط واحد مقابل متعددة الخيوط)

| المؤشر | الملكية | فحص قواعد الاستعارة | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Box<T>` / `Box<[T]>`** | مالك وحيد على Heap | وقت الترجمة | أنواع عودية، هياكل ضخمة، `Box<dyn Trait>`، شرائح ثابتة الطول (`16B`) |
| **`Rc<T>`** | مشتركة (خيط واحد، `!Send`) | وقت الترجمة (قراءة فقط) | رسوم بيانية أو أشجار تشارك عقدًا في خيط واحد (مع `Weak<T>` لكسر الحلقات) |
| **`Cell<T>`** | مالك وحيد | **وقت الترجمة** (نسخ/استبدال دون `panic!`) | عدّادات أو أعلام صغيرة (`u32`, `bool`) بتعديل داخلي خفيف |
| **`RefCell<T>`** | مالك وحيد | **وقت التشغيل** (يُحدث `panic!` عند التداخل) | تعديل داخلي لأنواع غير `Copy` مثل `Vec` أو Cache في خيط واحد |
| **`Cow<'a, T>`** | مستعارة أو مملوكة | وقت الترجمة | دوال تعدّل البيانات نادرًا وتريد صفر نسخ في المسار الشائع (`str` أو `[T]`) |
| **`Arc<Mutex<T>>`** | مشتركة **بين الخيوط** | وقت التشغيل (قفل ذري) | بديل `Rc<RefCell<T>>` الآمن للتزامن (المستوى 4) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **`Cell` مقابل `RefCell`:** اختر `Cell<T>` لقيم `Copy` (مع `get`) أو لاستبدال قيم غير `Copy` بالكامل (`set`/`replace`/`swap`/`take` دون حراس استعارة أو `panic!`)، و`RefCell<T>` عندما تحتاج استعارة داخلية `&T`/`&mut T` لتعديل هيكل كبير في مكانه حيث يُنقل فحص الاستعارة لوقت التشغيل. وللتهيئة لمرة واحدة فضّل `OnceCell`/`LazyCell` (خيط واحد) أو `OnceLock`/`LazyLock` (متعدد الخيوط).
- **متى يتوقف `Rc<RefCell<T>>`؟** بمجرد دخول خيط ثانٍ (`std::thread::spawn` أو `tokio::spawn`) سيرفض المترجم تمريره لأن **`Rc<T>`** هو `!Send + !Sync`. أما **`RefCell<T>`** فهو **`Send`** عندما يكون `T: Send` (يمكن نقل قيمة مملوكة منه إلى خيط آخر، بينما يبقى `RefCell<Rc<u32>>` `!Send`)، لكنه **`!Sync`** فلا يمكن مشاركة `&RefCell<T>` أو `Arc<RefCell<T>>` بين الخيوط؛ عندها تنتقل إلى `Arc<Mutex<T>>` أو `Arc<RwLock<T>>`. وتذكّر دائمًا أن `Weak<T>` ضروري لكسر الحلقات المرجعية في كل من `Rc` و `Arc`.

## خطأ شائع

> **الخطأ:** الاحتفاظ بحارس `let mut r = cell.borrow_mut();` عبر نطاق طويل ثم استدعاء دالة أخرى تستدعي `cell.borrow()` على نفس الـ `RefCell`.
> **التصحيح:** ذلك يسبّب `panic!` فوريًا (`already mutably borrowed`)! اجعل نطاق `borrow_mut()` قصيرًا جدًا (داخل `{ ... }` أو عبر `drop(r)`), أو استخدم `try_borrow()` / `try_borrow_mut()` في المسارات التي قد تتداخل.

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

اكتب دالة `normalize_path<'a>(p: &'a str) -> Cow<'a, str>` (المناظرة لتمرين `normalize_slashes` في `ex-02-typestate`) تعيد `Cow::Borrowed(p)` إذا لم يحتوِ المسار على `"//"`، وتعيد `Cow::Owned` بعد تقليص **جميع** الشرطات المائلة المتتالية (مثل `"/var//log///app"` ← `"/var/log/app"`) في مرور خطي واحد `O(n)` دون ترك أي `"//"` متبقية، وتحقّق في `main` أن المسار النظيف لم يُخصّص له ذاكرة جديدة.

<details>
<summary>الحل المقترح</summary>

```rust
use std::borrow::Cow;

// ملاحظة: استخدام `p.replace("//", "/")` مرة واحدة خطأ شائع لأنه يحوّل `///` إلى `//`!
// الحل السليم بمرور خطي واحد O(n) يقلّص أي عدد متتالٍ من الشرطات المائلة:
fn normalize_path<'a>(p: &'a str) -> Cow<'a, str> {
    if !p.contains("//") {
        return Cow::Borrowed(p);
    }
    let mut out = String::with_capacity(p.len());
    let mut prev_slash = false;
    for ch in p.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    Cow::Owned(out)
}

fn main() {
    let clean = normalize_path("/etc/hosts");
    let fixed = normalize_path("/var//log///app");
    assert!(matches!(clean, Cow::Borrowed(_)));
    assert!(matches!(fixed, Cow::Owned(_)));
    assert_eq!(fixed, "/var/log/app");
    println!("clean={clean}, fixed={fixed}");
}
```

</details>

---

- `Deref` / `DerefMut` تمنح المؤشرات الذكية تحويلًا تلقائيًا (`&T -> &U`، `&mut T -> &mut U`، `&mut T -> &U`) دون كسر قواعد الاستعارة؛ و`Box<[T]>` يوفّر 8 بايت عن `Vec<T>` للشرائح ثابتة الطول.
- `Rc<T>` للخيط الواحد و`Arc<T>` للخيوط المتعددة، و`Weak<T>` يكسر الحلقات المرجعية التي تسبّب تسرب الذاكرة؛ و`Cow<'a, str>` / `Cow<'a, [T]>` يوفّران صفر نسخ حتى أول تعديل.
- `Cell<T>` للتعديل الداخلي بالنسخ بلا `panic!`، و`RefCell<T>` بفحص استعارة وقت التشغيل — وكلاهما (وكل أدوات التعديل الداخلي) مبني حصرًا على **`UnsafeCell<T>`**؛ جرّب `Cow` و `RefCell` عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 15)](https://doc.rust-lang.org/book/)، [std::cell::UnsafeCell Documentation](https://doc.rust-lang.org/std/cell/struct.UnsafeCell.html)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.4 المكررات والدوال المغلقة](04-iterators-and-closures.md) | **التالي:** [2.6 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](06-collections-complexity-and-hashing.md)
