# 2.4 المؤشرات الذكية والتعديل الداخلي (`Deref`, `Box`, `Rc`/`Arc`, `Weak`, `Cell`/`RefCell`, `OnceCell`/`LazyCell`, `Cow`, `UnsafeCell`)

المؤشرات الذكية في Rust هياكل تملك بيانات وتطبّق **`Deref`** (للتحويل التلقائي كمرجع) و **`Drop`** (لتحرير المورد بـ RAII)، فتتيح التخصيص الفردي (`Box` للأنواع العودية وكائنات السمات المملوكة `Box<dyn Trait>`)، والملكية المشتركة وكسر الحلقات (`Rc`/`Arc`/`Weak`)، والتعديل الداخلي (`Cell`/`RefCell`/`OnceCell`/`LazyCell` فوق **`UnsafeCell`**)، وتجنّب النسخ (`Cow`).

**خريطة الدرس:** نبدأ بـ **`Box<T>`** (للأنواع العودية وتقليص الحالات الضخمة من [الدرس 2.1](01-structs-enums-and-adts.md))، ثم `Rc<RefCell<T>>` و`Weak<T>` و`Cow<'a, str>` قبل **مثال عملي** جامع، ثم نفكّك `Deref`/`DerefMut` و **`Drop` (RAII بترتيب LIFO)** و`Box<[T]>` و **`Box<dyn Trait + Send + Sync + 'static>`** (من [الدرس 2.3](03-associated-types-and-trait-objects.md))، وأخيرًا `Cell` و`RefCell` و`OnceCell`/`LazyCell` و`UnsafeCell<T>`.

## `Box<T>`: التخصيص الفردي على الـ `Heap`، الأنواع العودية، وتقليص الحالات الضخمة

يخصّص **`Box<T>`** قيمةً واحدةً على الـ `Heap` ويخزّن على الـ `Stack` مؤشرًا مالكًا وحيدًا ثابت الحجم (8 بايت على 64-بت). وهذا يحلّ مشكلتين واجهناهما في [الدرس 2.1](01-structs-enums-and-adts.md):
1. **الأنواع العودية (`Recursive ADTs`):** مثل أشجار التعبير `Expr` حيث يرفض المترجم التضمين المباشر بالخطأ `E0072` لأن حجم النوع يصبح لا نهائيًا؛ تغليف الأبناء بـ `Box<Expr>` يكسر اللانهاية بمؤشر ثابت الحجم.
2. **تقليص الحالات الضخمة في `enum`:** تغليف حالة نادرة ضخمة (`[u8; 256]`) بـ `Box<[u8; 256]>` يقلّص حجم التعداد على المكدس من `257` بايت إلى `16` بايت فقط!

```rust
enum Expr {
    Val(i32),
    Add(Box<Expr>, Box<Expr>),
}
impl Expr {
    fn eval(&self) -> i32 {
        match self {
            Expr::Val(n) => *n,
            Expr::Add(lhs, rhs) => lhs.eval() + rhs.eval(),
        }
    }
}
let ast = Expr::Add(Box::new(Expr::Val(10)), Box::new(Expr::Val(32)));
println!("eval={}", ast.eval());
// eval=42
```

وبالمثل، يقلّص تغليف حالة نادرة ضخمة داخل `Box` حجم التعداد كله على المكدس من `257` بايت إلى `16` بايت فقط:

```rust
use std::mem::size_of;

enum FatEvent { Ping(u8), Payload([u8; 256]) }
enum LeanEvent { Ping(u8), Payload(Box<[u8; 256]>) }

let fat = [FatEvent::Ping(1), FatEvent::Payload([7u8; 256])];
let lean = [LeanEvent::Ping(1), LeanEvent::Payload(Box::new([7u8; 256]))];
let mut checksum = 0u8;
for e in &fat {
    checksum += match e { FatEvent::Ping(id) => *id, FatEvent::Payload(b) => b[0] };
}
for e in &lean {
    checksum += match e { LeanEvent::Ping(id) => *id, LeanEvent::Payload(b) => b[0] };
}
assert_eq!((checksum, size_of::<FatEvent>(), size_of::<LeanEvent>()), (16, 257, 16));
println!("Fat={}B | Lean={}B", size_of::<FatEvent>(), size_of::<LeanEvent>());
// Fat=257B | Lean=16B
```

> **تحذير أمني وهندسي (`Stack Overflow DoS` من الإسقاط العودي التلقائي):** عند إسقاط شجرة `Expr` أو قائمة `List` عميقة جدًا بعشرات الآلاف من العُقد، يستدعي `Drop` التلقائي نفسه عوديًا حتى يفيض مكدس الخيط (**Stack Overflow — DoS**). في المحلّلات والمفسّرات نفّذ **إسقاطًا تكراريًا (`Iterative Drop`)** بمكدس صريح على الكومة (`Vec<Expr>`) أو حلقة `while let` مع حد أقصى للعمق.

### خطأ قريب (Near-Miss)

عندما يحتوي التعداد نفسه مباشرةً دون مؤشر ثابت الحجم مثل `Box<T>`، يصبح حجمه على المكدس غير محدود فيرفضه المترجم فورًا:

```rust
// ❌ تعريف نوع عودي بدون Box يجعل حجمه لا نهائيًا وقت الترجمة
enum BadList { Cons(i32, BadList), Nil } // خطأ ترجمة E0072: recursive type has infinite size
```

**لماذا يفشل؟** يجب أن يعرف المترجم حجم كل نوع بالبايت وقت الترجمة لحجزه على المكدس؛ `BadList` يحتوي نفسه مباشرةً فحجمه ∞، وتغليفه بـ `Box<BadList>` يحوّله لمؤشر ثابت الحجم (8 بايت) فيُحلّ الخطأ **`E0072`**.

## الملكية المشتركة والتعديل الداخلي (`Rc<RefCell<T>>`، `Weak<T>`) و `Cow<'a, str>`

عندما تحتاج أكثر من مالك أو تعديلًا داخليًا أو تجنّب نسخ غير ضروري، توفر المكتبة القياسية ثلاث أدوات متكاملة نبنيها خطوة بخطوة:

### 1. `Rc<RefCell<T>>`: ملكية مشتركة وتعديل داخلي في خيط واحد

يجمع **`Rc<RefCell<T>>`** عدّاد المراجع (`Rc::clone` بتكلفة `O(1)` داخل خيط واحد) مع التعديل الداخلي المفحوص وقت التشغيل عبر `borrow()` و `borrow_mut()`:

```rust
use std::{cell::RefCell, rc::Rc};

let log = Rc::new(RefCell::new(Vec::<&str>::new()));
let (a, b) = (Rc::clone(&log), Rc::clone(&log));
a.borrow_mut().push("init");
b.borrow_mut().push("ready");
assert_eq!(*log.borrow(), vec!["init", "ready"]);
```

### 2. `Weak<T>`: مرجع ضعيف يكسر الحلقات

يُنشأ **`Weak<T>`** عبر `Rc::downgrade` ولا يمنع تحرير الأصل؛ نرقّيه مؤقتًا بـ `.upgrade()` التي تعيد `None` بمجرد إسقاط الأصل:

```rust
use std::rc::{Rc, Weak};

let parent = Rc::new("root");
let weak: Weak<&str> = Rc::downgrade(&parent);
assert_eq!(weak.upgrade().as_deref(), Some(&"root"));
drop(parent);
assert!(weak.upgrade().is_none());
```

### 3. `Cow<'a, str>`: النسخ عند الكتابة فقط

تُعيد **`Cow<'a, str>`** القيمة المستعارة `Cow::Borrowed` بصفر تخصيص عند القراءة، وتخصّص `Cow::Owned` فقط عند الحاجة إلى تعديل النص:

```rust
use std::borrow::Cow;

fn sanitize<'a>(s: &'a str) -> Cow<'a, str> {
    if s.contains('\r') { Cow::Owned(s.replace('\r', "")) } else { Cow::Borrowed(s) }
}

assert!(matches!(sanitize("safe-line"), Cow::Borrowed(_)));
assert_eq!(sanitize("win\r\nline").trim(), "win\nline");
```

## مثال عملي: دمج `Rc<RefCell<T>>` و `Weak<T>` و `Cow<'a, str>`

الآن نجمع الأدوات الثلاث في مسار تدقيق واحد يسجّل سطورًا معقّمة بـ `Cow` داخل سجل مشترك `Rc<RefCell<_>>` مع مراقب ضعيف `Weak`:

```rust
use std::{borrow::Cow, cell::RefCell, rc::{Rc, Weak}};

fn sanitize<'a>(s: &'a str) -> Cow<'a, str> {
    if s.contains('\r') { Cow::Owned(s.replace('\r', "")) } else { Cow::Borrowed(s) }
}

let log: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
let observer: Weak<RefCell<Vec<String>>> = Rc::downgrade(&log);
let (clean, fixed) = (sanitize("safe-line"), sanitize("win\r\nline"));

log.borrow_mut().push(clean.as_ref().to_owned());
log.borrow_mut().push(fixed.trim().to_owned());
println!("entries={} | borrowed={}", observer.upgrade().unwrap().borrow().len(), matches!(clean, Cow::Borrowed(_)));
// entries=2 | borrowed=true
```

---

## قواعد تحويل `Deref` و `DerefMut` (`Deref Coercion`)

لماذا تقبل دالة `fn greet(s: &str)` تمرير `&String` أو حتى `&Box<String>` دون كتابة `&**b`؟ لأن المترجم يطبّق **تحويل `Deref` التلقائي** وقت الترجمة (بصفر تكلفة زمنية) في ثلاث حالات بالضبط:

1. **`&T` ← `&U`** عندما `T: Deref<Target = U>` (مثل `&String` ← `&str`، و `&Vec<T>` ← `&[T]`).
2. **`&mut T` ← `&mut U`** عندما `T: DerefMut<Target = U>` (مثل `&mut String` ← `&mut str`).
3. **`&mut T` ← `&U`** عندما `T: Deref<Target = U>` (يخفض المرجع القابل للتعديل إلى مرجع مشترك بأمان).

> **لماذا يُمنع العكس (`&T` ← `&mut U`)؟** لأن تحويل مرجع مشترك إلى مرجع حصري قابل للتعديل يخرق قاعدة الاستعارة الأساسية (قد توجد مراجع `&T` أخرى حيّة في الوقت نفسه).
> **قاعدة تصميم (`API Guidelines`):** لا تطبّق `Deref` إلا على **المؤشرات الذكية**؛ لا تستخدمها لمحاكاة الوراثة الكائنية، واستخدم `AsRef<U>` للتحويلات الصريحة.

### سمة `Drop` (تنظيف RAII الحتمي بترتيب LIFO و `std::mem::drop`)

تُنفَّذ `Drop::drop(&mut self)` تلقائيًا وحتميًا عند خروج القيمة من النطاق **بترتيب عكسي للإنشاء (LIFO)**، ما يضمن إغلاق الملفات والأقفال دون جامع قمامة. ويمنع المترجم استدعاء `x.drop()` مباشرةً (**`E0040`**) لأنه سيُعيد استدعاء `Drop` تلقائيًا عند نهاية النطاق مسبّبًا تحريرًا مزدوجًا (**Double Free**)! لتحرير مورد مبكرًا استدعِ **`std::mem::drop(x)`** التي تستهلك `x` بالملكية وتُسقطه فورًا:

```rust
use std::ops::{Deref, DerefMut};

struct Guarded<T> { name: &'static str, value: T }

impl<T> Deref for Guarded<T> {
    type Target = T;
    fn deref(&self) -> &T { &self.value }
}
impl<T> DerefMut for Guarded<T> {
    fn deref_mut(&mut self) -> &mut T { &mut self.value }
}
impl<T> Drop for Guarded<T> {
    fn drop(&mut self) { println!("drop {}", self.name); }
}

fn len_of(s: &str) -> usize { s.len() }

let first = Guarded { name: "first", value: String::from("rust") };
let mut second = Guarded { name: "second", value: String::from("ok") };
second.push('!'); // DerefMut: &mut Guarded<String> -> &mut String
assert_eq!(len_of(&first), 4); // Deref Coercion: &Guarded<String> -> &String -> &str
drop(first); // تحرير مبكر آمن بدل first.drop() الممنوعة (E0040)
// drop first
println!("second={}", &*second);
// second=ok!
// drop second
```

---

## تشريح `Box<T>` مقابل `Box<[T]>` (مؤشر نحيف مقابل مؤشر سمين)

يمتلك `Box<T>` قيمة واحدة على `Heap` ويحرّرها تلقائيًا عند خروجه من النطاق؛ ونستخدمه في أربع حالات: الأنواع العودية (`E0072`)، تجنّب نسخ هياكل ضخمة على المكدس، كائنات السمات `Box<dyn Trait>`، و**الشرائح المملوكة ثابتة الطول `Box<[T]>` و `Box<str>`**.

تأمّل الفرق في الحجم على معمارية 64-بت:
- **`Box<i32>` = `8` بايت (مؤشر نحيف):** عنوان واحد على الـ Heap لأن حجم `i32` معروف وقت الترجمة.
- **`Box<[i32]>` / `Box<str>` = `16` بايت (مؤشر سمين):** `(ptr, len)` فقط — أصغر من `Vec<i32>` / `String` (**`24` بايت**: `ptr, len, cap`) لأننا نستغني عن حقل `capacity` بمجرد أن يصبح الطول ثابتًا!
- **انتبه لإعادة التخصيص في `vec.into_boxed_slice()`:** إذا كانت `vec.len() == vec.capacity()` فإن التحويل **صفري النسخ**؛ أما إذا كانت **`len < capacity`** (سعة زائدة غير مستخدمة)، فتعيد `into_boxed_slice()` **تخصيص الذاكرة (`realloc`)** لتقليص الحجز إلى المقاس الدقيق `len` بالضبط (مثل `shrink_to_fit`) قبل إسقاط حقل السعة.
- **تحذير `Stack Overflow` في `Box::drop` العودي:** إسقاط قائمة عودية عميقة (`enum List { Cons(i32, Box<List>), Nil }`) بعشرات الآلاف من العُقد يستدعي `Drop` التلقائي عوديًا حتى يفيض المكدس؛ في البنى العميقة نفّذ `Drop` تكراريًا بحلقة `while let` مع `std::mem::replace`.

```rust
use std::mem::size_of;

let boxed_slice: Box<[u8]> = vec![1, 2, 3, 4].into_boxed_slice();
assert_eq!(size_of::<Box<i32>>(), size_of::<usize>());         // 8B (نحيف)
assert_eq!(size_of::<Box<[u8]>>(), 2 * size_of::<usize>());    // 16B (سمين: ptr + len)
assert_eq!(size_of::<Vec<u8>>(), 3 * size_of::<usize>());      // 24B (ptr + len + cap)
println!("Box<i32>={}B | Box<[u8]>={}B | Vec<u8>={}B | len={}",
    size_of::<Box<i32>>(), size_of::<Box<[u8]>>(), size_of::<Vec<u8>>(), boxed_slice.len());
// Box<i32>=8B | Box<[u8]>=16B | Vec<u8>=24B | len=4
```

### كائنات السمات المملوكة على الكومة: `Box<dyn Trait + Send + Sync + 'static>`

في [الدرس 2.3](03-associated-types-and-trait-objects.md) استعرضنا كائنات السمات المستعارة (`&dyn Trait`). عندما تحتاج **ملكية كاملة** لكائن سمة على الـ Heap (لتخزين أنواع غير متجانسة داخل `Vec<Box<dyn Trait>>` أو إرجاعها من دالة)، يظهر التوقيع الإنتاجي الشهير `Box<dyn Trait + Send + Sync + 'static>`:

| القطعة | ماذا تعني بالضبط؟ | لماذا نحتاجها؟ |
| --- | --- | --- |
| **`Box<...>`** | ملكية وحيدة على `Heap` بمؤشر سمين (16 بايت) | لأن `dyn Trait` نوع `?Sized` لا يمكن تخزينه بالقيمة على المكدس أو في `Vec` مباشرة |
| **`dyn Trait`** | محو النوع الملموس واستبداله بمؤشر `vtable` | السماح بتخزين أنواع ملموسة مختلفة خلف نوع موحّد وقت التشغيل |
| **`+ Send + Sync`** | إضافة سمات علامة تلقائية (**Auto Traits**) إلى الـ `dyn` | يسمح بنقل الكائن (`Send`) ومشاركة مرجعه (`Sync`) بين الخيوط (نفصّلها في المستوى 4) |
| **`+ 'static`** | قيد عمر كائن السمة (الافتراضي داخل `Box<dyn Trait>`) | **لا تعني «يعيش للأبد»!** بل تعني أن النوع المختبئ **لا يحتوي مراجع مؤقتة غير `'static`** |

> **فارق العمر الافتراضي:** `Box<dyn Trait>` يُفهم تلقائيًا كـ `Box<dyn Trait + 'static>`، بينما المرجع `&'a dyn Trait` يُفهم كـ `&'a (dyn Trait + 'a)` — فإذا كان النوع المختبئ يستعير بيانات بعمر `'a`، يمكنك وضعه في `Box<dyn Trait + 'a>`.

```rust
trait Rule { fn name(&self) -> &'static str; }
struct AllowAll;
struct DenyRoot;
impl Rule for AllowAll { fn name(&self) -> &'static str { "allow" } }
impl Rule for DenyRoot { fn name(&self) -> &'static str { "deny-root" } }

let rules: Vec<Box<dyn Rule>> = vec![Box::new(AllowAll), Box::new(DenyRoot)];
println!("rules={},{}", rules[0].name(), rules[1].name());
// rules=allow,deny-root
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
- **الحل (`Weak<T>`):** اجعل الاتجاه الثانوي (إشارة الابن للأب) **`Weak<T>`** عبر `Rc::downgrade`، وعند القراءة استدعِ `weak.upgrade() -> Option<Rc<T>>` للتحقق من بقاء الأب حيًا.
- **حجز كتلة التحكم (`Control Block Pinning`):** عند وصول `strong_count == 0` يُستدعى `Drop::drop` لـ `T` فورًا، لكن كتلة التحكم على الـ Heap لا تُحرَّر إلا عند `weak_count == 0`؛ لذا يُبقي احتفاظك بـ `Weak<T>` طويل العمر مساحة `T` محجوزة حتى تسقط كل المراجع الضعيفة.

```rust
use std::{cell::RefCell, rc::{Rc, Weak}};

struct Node {
    name: &'static str,
    parent: RefCell<Weak<Node>>,      // مرجع ضعيف يكسر الحلقة
    children: RefCell<Vec<Rc<Node>>>, // الأب يملك الأبناء بملكية قوية
}

let parent = Rc::new(Node { name: "root", parent: RefCell::new(Weak::new()), children: RefCell::new(vec![]) });
let child = Rc::new(Node { name: "leaf", parent: RefCell::new(Rc::downgrade(&parent)), children: RefCell::new(vec![]) });
parent.children.borrow_mut().push(Rc::clone(&child));

println!("parent strong={} weak={} | child->parent={}",
    Rc::strong_count(&parent), Rc::weak_count(&parent),
    child.parent.borrow().upgrade().unwrap().name);
// parent strong=1 weak=1 | child->parent=root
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

## التهيئة لمرة واحدة والتهيئة الكسولة (`OnceCell` و `LazyCell`)

كثيرًا ما تحتاج قيمة تُحسَب أو تُهيَّأ **مرة واحدة فقط** عند الحاجة الأولى إليها، ثم تُقرأ عبر مرجع مشترك `&T` طوال عمرها دون `RefCell` ولا إعادة حساب متكررة. وفّرت المكتبة القياسية أداتين مخصّصتين للخيط الواحد داخل `std::cell`:

| الأداة | متى تُهيَّأ القيمة؟ | إصدار الاستقرار | متى تختارها؟ |
| --- | --- | --- | --- |
| **`std::cell::OnceCell<T>`** | عند أول استدعاء لـ `get_or_init` أو `set` | Rust `1.70.0` | خلية تكتبها مرة واحدة فقط بقيمة تعتمد على سياق لحظي |
| **`std::cell::LazyCell<T>`** | كسولًا عند أول وصول عبر `Deref` (`*lazy`) | Rust `1.80.0` | قيمة تُهيَّأ تلقائيًا بدالة ثابتة عند أول قراءة فقط |

> **للبرامج متعددة الخيوط:** عندما تنتقل في [المستوى 4](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) إلى مشاركة القيم بين الخيوط وثوابت `static`، ستستخدم النظيرين المتزامنين **`OnceLock<T>`** و **`LazyLock<T>`** بالواجهة نفسها تقريبًا.

```rust
use std::cell::{LazyCell, OnceCell};

fn build_banner() -> String {
    format!("sys-v{}", 2)
}

fn compute_once() -> String {
    String::from("computed-once")
}

fn compute_ignored() -> String {
    String::from("ignored")
}

let banner: LazyCell<String> = LazyCell::new(build_banner);
let cached: OnceCell<String> = OnceCell::new();
let v1 = cached.get_or_init(compute_once);
let v2 = cached.get_or_init(compute_ignored); // لا يُعاد التقييم
assert_eq!(v1, "computed-once");
assert_eq!(v1, v2);
assert_eq!(*banner, "sys-v2");
println!("once={v1} | lazy={}", *banner);
// once=computed-once | lazy=sys-v2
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

let ok = clamp_bytes(&[1, 2, 3], 10);
let clamped = clamp_bytes(&[1, 99, 3], 10);
assert!(matches!(ok, Cow::Borrowed(_)));
assert_eq!(clamped.as_ref(), &[1, 10, 3]);
println!("ok_borrowed={} | clamped={:?}", matches!(ok, Cow::Borrowed(_)), clamped);
// ok_borrowed=true | clamped=[1, 10, 3]
```

---

## `UnsafeCell<T>` — الأساس السليم الوحيد للتعديل الداخلي في Rust

سؤال مهندس أنظمة جوهري: **كيف تستطيع `Cell` و `RefCell` و `OnceCell` تعديل قيمة خلف مرجع مشترك `&self` دون أن يفسد محوّل LLVM الكود؟**

في Rust، يحمل المرجع المشترك `&T` عقدًا صارمًا أمام المترجم و LLVM: «الذاكرة المشار إليها **لن تُكتب أبدًا** طوال عمر هذا المرجع»، مما يتيح لـ LLVM حفظ القيمة في سجل معالج وإزالة القراءات المتكررة. لذلك لا يمكن لأي كود عادي تعديل بايتات خلف `&T` إلا عبر بوابة واحدة يعترف بها المترجم صراحةً: **`std::cell::UnsafeCell<T>`** (بنية لغة خاصة — `lang item` — بصفر تكلفة حجمية `#[repr(transparent)]`).

- وجود **`UnsafeCell<T>`** يخبر المترجم و LLVM بإيقاف افتراض «القراءة فقط» لبايتات `T` الداخلية، فكل أدوات التعديل الداخلي في المكتبة القياسية (`Cell` و `RefCell` و `OnceCell` و `LazyCell` وأقفال المستوى 4) مبنية فوقه داخليًا.
- **لماذا نستخدم `Cell<T>` الآمنة هنا بدل التعامل المباشر مع `UnsafeCell<T>`؟** لأن `Cell<T>` تغلّف `UnsafeCell<T>` بواجهة آمنة تمامًا تمنع تسليم أي مرجع `&T` للداخل، فتُتيح القراءة والتبديل عبر `get` و `set` و `replace` و `take` بلا أي خطر `panic!` وبصفر كود غير آمن (أما كيفية بناء بدائيات فوق `UnsafeCell<T>` وإثبات سلامتها مع Miri فندرسها بتفصيل كامل في [المستوى 7](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md)).

```rust
use std::cell::Cell;

struct RetryBudget {
    remaining: Cell<u32>,
    last_reason: Cell<String>,
}

impl RetryBudget {
    fn new(limit: u32) -> Self {
        Self {
            remaining: Cell::new(limit),
            last_reason: Cell::new(String::new()),
        }
    }

    fn record_attempt(&self, reason: &str) -> u32 {
        let next = self.remaining.get().saturating_sub(1);
        self.remaining.set(next);
        self.last_reason.set(reason.to_string());
        next
    }

    fn take_last_reason(&self) -> String {
        self.last_reason.take() // يستبدل القيمة بـ String فارغ دون حاجة إلى Copy
    }
}

let budget = RetryBudget::new(3);
assert_eq!(budget.record_attempt("timeout"), 2);
assert_eq!(budget.take_last_reason(), "timeout");
assert_eq!(budget.take_last_reason(), "");
println!("remaining={}", budget.remaining.get());
// remaining=2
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
- **متى يتوقف `Rc<RefCell<T>>`؟** عند دخول خيط ثانٍ (`std::thread::spawn`) يرفضه المترجم لأن `Rc<T>` هو `!Send + !Sync`؛ أما `RefCell<T>` فهو `Send` (إذا `T: Send`) لكنه `!Sync` فلا يُشارَك بـ `Arc<RefCell<T>>`؛ انتقل عندها إلى `Arc<Mutex<T>>` أو `Arc<RwLock<T>>`، واستخدم `Weak<T>` لكسر الحلقات في كليهما.

## خطأ شائع

> **الخطأ:** الاحتفاظ بحارس `let mut r = cell.borrow_mut();` عبر نطاق طويل ثم استدعاء دالة أخرى تستدعي `cell.borrow()` على نفس الـ `RefCell`.
> **التصحيح:** ذلك يسبّب `panic!` فوريًا (`already mutably borrowed`)! اجعل نطاق `borrow_mut()` قصيرًا جدًا (داخل `{ ... }` أو عبر `drop(r)`), أو استخدم `try_borrow()` / `try_borrow_mut()` في المسارات التي قد تتداخل.

## توقّع النتيجة

ما قيمة `Rc::strong_count(&a)` في كل سطر طباعة؟

```rust
use std::rc::Rc;
let a = Rc::new(10);
println!("1) {}", Rc::strong_count(&a));
{
    let _b = Rc::clone(&a);
    println!("2) {}", Rc::strong_count(&a));
}
println!("3) {}", Rc::strong_count(&a));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`1`** ثم **`2`** ثم **`1`**. `Rc::clone` يرفع العدّاد بمقدار 1، وعند خروج `_b` من النطاق يستدعي `Drop` فينخفض العدّاد إلى 1 وتبقى الذاكرة محفوظة حتى يخرج `a`.

</details>

## تحدي

اكتب دالة `sanitize_log_line(line: &str) -> Cow<'_, str>` تمنع حقن السطور (**Log Injection**) في سجلات الخادم:
- تعيد `Cow::Borrowed(line)` بصفر تخصيص على Heap إذا خلا السطر من أي محرف تحكّم ASCII (`0x00..=0x1F` أو `0x7F` مثل `\r` و `\n` و `\x1b`).
- وتعيد `Cow::Owned` بمرور خطي واحد `O(n)` يستبدل كل محرف تحكّم ASCII بمسافة `' '` عند وجوده.
- تحقّق بتأكيدات `assert!` أن السطر النظيف يُعاد داخل `Cow::Borrowed` وأن السطر الملوّث يُعاد داخل `Cow::Owned` بالقيمة المعقّمة المتوقّعة.

<details>
<summary>الحل المقترح</summary>

```rust
use std::borrow::Cow;

// ملاحظة: استخدام `line.replace('\n', " ")` وحده خطأ شائع لأنه يترك `\r` و `\0` وتسلسلات ANSI مثل `\x1b`!
// الفحص عبر `is_ascii_control()` يغطي جميع محارف التحكم (0x00..=0x1F و 0x7F) بمرور خطي واحد O(n):
fn sanitize_log_line(line: &str) -> Cow<'_, str> {
    let mut has_ctrl = false;
    for b in line.bytes() {
        if b.is_ascii_control() {
            has_ctrl = true;
            break;
        }
    }
    if !has_ctrl {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        out.push(if ch.is_ascii_control() { ' ' } else { ch });
    }
    Cow::Owned(out)
}

let clean = sanitize_log_line("GET /health 200 OK");
let dirty = sanitize_log_line("user=alice\r\nFAKE=admin\x1b[31m");
assert!(matches!(clean, Cow::Borrowed("GET /health 200 OK")));
assert!(matches!(dirty, Cow::Owned(_)));
assert_eq!(dirty.as_ref(), "user=alice  FAKE=admin [31m");
println!(
    "clean_borrowed={} | dirty={dirty}",
    matches!(clean, Cow::Borrowed(_))
);
// clean_borrowed=true | dirty=user=alice  FAKE=admin [31m
```

</details>

---

- `Deref` / `DerefMut` تمنح المؤشرات الذكية تحويلًا تلقائيًا (`&T -> &U`، `&mut T -> &mut U`، `&mut T -> &U`) دون كسر قواعد الاستعارة؛ و`Box<[T]>` يوفّر 8 بايت عن `Vec<T>` للشرائح ثابتة الطول.
- `Rc<T>` للخيط الواحد و`Arc<T>` للخيوط المتعددة، و`Weak<T>` يكسر الحلقات المرجعية التي تسبّب تسرب الذاكرة؛ و`Cow<'a, str>` / `Cow<'a, [T]>` يوفّران صفر نسخ حتى أول تعديل.
- `Cell<T>` للتعديل الداخلي بالنسخ بلا `panic!`، و`RefCell<T>` بفحص استعارة وقت التشغيل — وكلاهما (وكل أدوات التعديل الداخلي) مبني حصرًا على **`UnsafeCell<T>`**؛ جرّب `Cow` و `RefCell` عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 15)](https://doc.rust-lang.org/book/)، [std::cell::UnsafeCell Documentation](https://doc.rust-lang.org/std/cell/struct.UnsafeCell.html)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.3 الأنواع المرتبطة وكائنات السمات](03-associated-types-and-trait-objects.md) | **التالي:** [2.5 المكررات والدوال المغلقة](05-iterators-and-closures.md) | **الدليل:** [دليل المستوى](./README.md)
