# 2.4 المؤشرات الذكية والتعديل الداخلي (`Deref`, `Box`, `Rc`, `Weak`, `Cell`/`RefCell`, `OnceCell`/`LazyCell`, `Cow`)

في المستوى الأول تعلمنا أن لكل قيمة مالكًا واحدًا على المكدس أو الكومة، وأن التعديل يتطلب مرجعًا حصريًا `&mut`. لكن ماذا لو احتجت إلى شجرة تحتوي نفسها، أو بيانات يشاركها أكثر من مالك في خيط واحد، أو تعديل عدّاد داخلي عبر مرجع قراءة `&self`؟ هنا تأتي **المؤشرات الذكية** في Rust: هياكل تملك بيانات وتنظّفها تلقائيًا عند انتهاء نطاقها وتسمح باستخدامها كأنها مراجع عادية.

**خريطة الدرس:** نبني كل مؤشر ذكي داخل نطاق الخيط الواحد: نبدأ بـ **`Box<T>`** و **`Box<[T]>`** و **`Box<dyn Trait>`**، ثم **`Deref`/`DerefMut`** و **`Drop`**، ثم **`Rc<T>`** و **`Weak<T>`**، تليهما **`Cell<T>`** مقابل **`RefCell<T>`** في **مثال عملي** لشجرة، ثم **`OnceCell`/`LazyCell`** و **`Cow`**، ونختم بقسم متقدم اختياري يشرح الأساس الداخلي للتعديل الداخلي (`UnsafeCell<T>`).

## 1. `Box<T>`: التخصيص الفردي على الكومة، الأنواع العودية، وتقليص الحالات الضخمة

**المشكلة في جملة:** كيف تبني نوعًا يحتوي نفسه (مثل شجرة حسابية) دون أن يصبح حجمه لا نهائيًا وقت الترجمة؟

**تشبيه حسي واضح:** بدل أن تضع صندوقًا داخل نفسه إلى ما لا نهاية، تضع داخل الصندوق **بطاقة عنوان صغيرة ثابتة الحجم** تشير إلى الصندوق التالي في المستودع (`Heap`).

**كود قصير:** يضع `Box<Expr>` العُقد الفرعية على الكومة بمؤشر ثابت الحجم (`8` بايت) على المكدس:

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

**ما يحدث خطوة خطوة:**
1. لو كتبنا `Add(Expr, Expr)` مباشرةً لرفضه المترجم بالخطأ **`E0072`** لأن حجمه لا نهائي.
2. تغليف الأبناء بـ `Box<Expr>` يجعل حجم كل فرع مؤشرًا ثابتًا (`8` بايت) يحرّر ذاكرته تلقائيًا عند الخروج من النطاق.
3. بالمثل، يقلّص تغليف حالة نادرة ضخمة داخل `Box` حجم التعداد كله على المكدس من `257` بايت إلى `16` بايت فقط:

```rust
use std::mem::size_of;

#[allow(dead_code)]
enum FatEvent { Ping(u8), Payload([u8; 256]) }
#[allow(dead_code)]
enum LeanEvent { Ping(u8), Payload(Box<[u8; 256]>) }

assert_eq!((size_of::<FatEvent>(), size_of::<LeanEvent>()), (257, 16));
println!("Fat={}B | Lean={}B", size_of::<FatEvent>(), size_of::<LeanEvent>());
// Fat=257B | Lean=16B
```

> **تنبيه للشجر العميقة جدًا:** إسقاط شجرة عميقة بعشرات الآلاف من العُقد يستدعي `Drop` عوديًا وقد يفيض مكدس التنفيذ؛ في المحلّلات الإنتاجية يُفضّل تنفيذ إسقاط تكراري بحلقة `while let`.

### خطأ قريب (Near-Miss): نوع عودي بلا `Box`

عندما يحتوي التعداد نفسه مباشرةً دون مؤشر ثابت الحجم مثل `Box<T>`، يصبح حجمه على المكدس غير محدود فيرفضه المترجم فورًا:

```rust
// ❌ تعريف نوع عودي بدون Box يجعل حجمه لا نهائيًا وقت الترجمة
enum BadList { Cons(i32, BadList), Nil } // خطأ ترجمة E0072: recursive type has infinite size
```

**لماذا يفشل؟** يحتاج المترجم لمعرفة حجم كل نوع بالبايت وقت الترجمة؛ تغليف الابن بـ `Box<BadList>` يحلّ الخطأ **`E0072`**.

---

## 2. `Box<[T]>` و `Box<dyn Trait>`: الشرائح المملوكة وكائنات السمات

يدعم `Box` أيضًا الأنواع غير محددة الحجم (`?Sized`) مثل الشرائح الثابتة `Box<[T]>` (بحجم `16` بايت: `ptr` + `len` فقط، أصغر من `Vec<T>` بـ `8` بايت لأنها تستغني عن السعة `capacity`) وكائنات السمات المملوكة `Box<dyn Trait>`:

```rust
use std::mem::size_of;

let boxed_slice: Box<[u8]> = vec![1, 2, 3, 4].into_boxed_slice();
assert_eq!(size_of::<Box<i32>>(), size_of::<usize>());         // 8B
assert_eq!(size_of::<Box<[u8]>>(), 2 * size_of::<usize>());    // 16B
assert_eq!(size_of::<Vec<u8>>(), 3 * size_of::<usize>());      // 24B
println!("Box<[u8]>={}B | Vec<u8>={}B | len={}",
    size_of::<Box<[u8]>>(), size_of::<Vec<u8>>(), boxed_slice.len());
// Box<[u8]>=16B | Vec<u8>=24B | len=4
```

ولملكية كائنات سمات مختلفة داخل `Vec` واحد على الكومة، نستخدم **`Box<dyn Trait>`** (التي تُفهم تلقائيًا كـ `Box<dyn Trait + 'static>`، أي أن النوع المختبئ لا يحمل مراجع مؤقتة):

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

## 3. تحويل `Deref` / `DerefMut` وسمة `Drop` للتنظيف التلقائي

تطبّق المؤشرات الذكية سمة **`Deref`** ليحوّل المترجم `&String` تلقائيًا إلى `&str` و `&Box<T>` إلى `&T` بصفر تكلفة زمنية (وكذلك `&mut T` إلى `&mut U` عبر `DerefMut`، ويُمنع العكس من `&T` إلى `&mut U`).

أما سمة **`Drop`** فتُنفّذ تلقائيًا عند خروج القيمة من النطاق بترتيب عكسي للإنشاء (آخر ما يدخل يُحرَّر أولًا — `LIFO`). ويُمنع استدعاء `x.drop()` يدويًا (`E0040`) لتفادي التحرير المزدوج؛ وللتحرير المبكر نستخدم **`drop(x)`**:

```rust
use std::ops::{Deref, DerefMut};
struct Guarded<T> { name: &'static str, value: T }
impl<T> Deref for Guarded<T> {
    type Target = T;
    fn deref(&self) -> &T { &self.value }
}
impl<T> DerefMut for Guarded<T> { fn deref_mut(&mut self) -> &mut T { &mut self.value } }
impl<T> Drop for Guarded<T> { fn drop(&mut self) { println!("drop {}", self.name); } }
let first = Guarded { name: "first", value: String::from("rust") };
let mut second = Guarded { name: "second", value: String::from("ok") };
second.push('!');
assert_eq!(first.len(), 4);
drop(first); // drop first
println!("second={}", &*second); // second=ok!
```

---

## 4. `Rc<T>` و `Weak<T>`: الملكية المشتركة في خيط واحد وكسر الحلقات

**المشكلة في جملة:** كيف تشترك عدة أجزاء من البرنامج في قراءة نفس البيانات داخل خيط واحد دون نسخها ودون أن تُحرَّر قبل أن ينتهي الجميع منها؟

**تشبيه حسي واضح:** **`Rc<T>`** مثل مصباح في غرفة مشتركة له عدّاد للأشخاص داخلها: كل من يدخل (`Rc::clone`) يزيد العدّاد بـ 1، وآخر شخص يخرج يطفئ المصباح تلقائيًا. أما **`Weak<T>`** فمثل شخص ينظر من النافذة فقط؛ لا يُبقي المصباح مضاءً، ويتحقق أولًا عبر `upgrade()` هل ما زال مضاءً.

**كود قصير:** ننشئ مالكَين قويّين ومراقبًا ضعيفًا، ثم نسقط المالكين فنرى `upgrade()` تعيد `None`:

```rust
use std::rc::{Rc, Weak};

let root = Rc::new("config-v1");
let reader = Rc::clone(&root);
let observer: Weak<&str> = Rc::downgrade(&root);
assert_eq!((Rc::strong_count(&root), Rc::weak_count(&root)), (2, 1));
assert_eq!(observer.upgrade().as_deref(), Some(&"config-v1"));

drop(reader);
drop(root);
assert!(observer.upgrade().is_none());
println!("upgraded_after_drop={}", observer.upgrade().is_some());
// upgraded_after_drop=false
```

**ما يحدث خطوة خطوة:**
1. نفضّل `Rc::clone(&root)` على `root.clone()` لتوضيح أن العملية زيادة رخيصة `O(1)` للعدّاد وليست نسخًا عميقًا.
2. إذا حمل الأب `Rc<Child>` والابن `Rc<Parent>` تنشأ **حلقة مرجعية** تسرب الذاكرة؛ لذا نستخدم `Weak<Parent>` للاتجاه العكسي.
3. عند وصول `strong_count == 0` تُسقط القيمة `T` فورًا، وتُحرَّر كتلة التحكم على الكومة عند وصول `weak_count == 0`.

---

## 5. `Cell<T>` مقابل `RefCell<T>`: التعديل الداخلي في خيط واحد

يسمح **التعديل الداخلي (`Interior Mutability`)** بتعديل بيانات داخلية عبر مرجع مشترك `&self` داخل الخيط الواحد بأسلوبين:

| المعيار | **`Cell<T>`** | **`RefCell<T>`** |
| --- | --- | --- |
| **آلية العمل** | **استبدال كامل للداخل (`Move-in / Move-out`)**: `set`/`replace`/`take` تعمل حتى مع غير `Copy`، بينما `get()` تتطلب `T: Copy` | **فحص استعارة وقت التشغيل** عبر حراس `Ref<T>` و `RefMut<T>` |
| **هل يعيد مرجعًا للداخل؟** | **أبدًا** — لذا يستحيل تداخل المراجع | **نعم** — عبر `borrow()` و `borrow_mut()` |
| **خطر `panic!` وقت التشغيل** | **صفر (مستحيل)** | **ممكن** عند تداخل `borrow_mut()` مع استعارة أخرى (استخدم `try_borrow_mut()` لتفاديه) |
| **أفضل استخدام** | عدّادات وأعلام `Copy`، أو تبديل قيم كاملة بلا `panic!` | تعديل هياكل مثل `Vec` في مكانها عبر `&mut T` في خيط واحد |

## مثال عملي: بناء شجرة قابلة للتعديل بـ `Rc<RefCell<T>>` و `Weak<T>`

نجمع الملكية المشتركة مع التعديل الداخلي وكسر الحلقة المرجعية في شجرة عُقد:

```rust
use std::{cell::RefCell, rc::{Rc, Weak}};

struct Node {
    name: &'static str,
    parent: RefCell<Weak<Node>>,
    children: RefCell<Vec<Rc<Node>>>,
}
let parent = Rc::new(Node {
    name: "root", parent: RefCell::new(Weak::new()), children: RefCell::new(vec![]),
});
let child = Rc::new(Node {
    name: "leaf", parent: RefCell::new(Rc::downgrade(&parent)), children: RefCell::new(vec![]),
});
parent.children.borrow_mut().push(Rc::clone(&child));
println!("up={}", child.parent.borrow().upgrade().unwrap().name); // up=root
```

---

## 6. `OnceCell<T>` و `LazyCell<T>` و `Cow<'a, T>`

- **`OnceCell<T>`** (مستقرة منذ `1.70`) تُهيَّأ **مرة واحدة فقط** عند أول `get_or_init`، و **`LazyCell<T>`** (مستقرة منذ `1.80`) تُهيَّأ كسولًا عند أول قراءة عبر `*lazy` داخل خيط واحد:

```rust
use std::cell::{LazyCell, OnceCell};

fn build_banner() -> String { format!("sys-v{}", 2) }
fn compute_once() -> String { String::from("computed-once") }
fn compute_ignored() -> String { String::from("ignored") }

let banner: LazyCell<String> = LazyCell::new(build_banner);
let cached: OnceCell<String> = OnceCell::new();
let v1 = cached.get_or_init(compute_once);
let v2 = cached.get_or_init(compute_ignored); // لا يُعاد التقييم
assert_eq!(v1, v2);
println!("once={v1} | lazy={}", *banner);
// once=computed-once | lazy=sys-v2
```

- أما تعداد **`Cow<'a, T>`** (*Clone-on-Write*) فيمرّر القيمة المستعارة `Cow::Borrowed` بصفر تخصيص ما دامت سليمة، ولا يخصّص `Cow::Owned` إلا عند الحاجة لتعديل فعلي (أو عند أول استدعاء لـ `to_mut()`):

```rust
use std::borrow::Cow;

fn strip_cr<'a>(s: &'a str) -> Cow<'a, str> {
    if s.contains('\r') { Cow::Owned(s.replace('\r', "")) } else { Cow::Borrowed(s) }
}
fn clamp_bytes<'a>(buf: &'a [u8], max: u8) -> Cow<'a, [u8]> {
    let mut out = Cow::Borrowed(buf);
    for i in 0..buf.len() { if buf[i] > max { out.to_mut()[i] = max; } }
    out
}
let clean = strip_cr("safe-line");
let clamped = clamp_bytes(&[1, 99, 3], 10);
println!("borrowed={} | clamped={clamped:?}", matches!(clean, Cow::Borrowed(_)));
// borrowed=true | clamped=[1, 10, 3]
```

---

## مقارنة المؤشرات الذكية في الخيط الواحد

| المؤشر | الملكية | فحص قواعد الاستعارة | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Box<T>` / `Box<[T]>`** | مالك وحيد على Heap | وقت الترجمة | أنواع عودية، هياكل ضخمة، `Box<dyn Trait>`، شرائح ثابتة الطول (`16B`) |
| **`Rc<T>` / `Weak<T>`** | مشتركة في خيط واحد | وقت الترجمة (قراءة فقط) | رسوم بيانية أو أشجار تشارك عقدًا في خيط واحد مع كسر الحلقات بـ `Weak<T>` |
| **`Cell<T>`** | مالك وحيد | **وقت الترجمة** (نسخ/استبدال دون `panic!`) | عدّادات وأعلام `Copy` أو استبدال كامل لقيم غير `Copy` عبر `take`/`replace` |
| **`RefCell<T>`** | مالك وحيد | **وقت التشغيل** (يُحدث `panic!` عند التداخل) | تعديل داخلي لأنواع غير `Copy` مثل `Vec` أو سجل تدقيق في خيط واحد |
| **`Cow<'a, T>`** | مستعارة أو مملوكة | وقت الترجمة | دوال تعدّل البيانات نادرًا وتريد صفر نسخ في المسار الشائع (`str` أو `[T]`) |

---

## قسم متقدم يمكن تخطيه: كيف يعمل التعديل الداخلي تحت الغطاء (`UnsafeCell<T>`)

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند دراسة المستوى 7.

في Rust يحمل المرجع المشترك `&T` عقدًا أمام المترجم: «الذاكرة المشار إليها لن تتغير طوال عمر المرجع». لذا فإن البوابة الوحيدة السليمة لإيقاف هذا الافتراض هي **`std::cell::UnsafeCell<T>`** (`lang item` بصفر تكلفة حجمية)، وعليها تُبنى `Cell` و `RefCell` و `OnceCell` و `LazyCell` داخليًا.

في كود التطبيقات اليومي نستخدم **`Cell<T>`** الآمنة بدل التعامل المباشر مع `UnsafeCell<T>`، فحتى الأنواع غير الـ `Copy` مثل `String` يمكن استبدالها واستخراجها بـ `set` و `take` بلا أي خطر `panic!`:

```rust
use std::cell::Cell;
struct RetryBudget { remaining: Cell<u32>, last_reason: Cell<String> }
impl RetryBudget {
    fn new(limit: u32) -> Self {
        Self { remaining: Cell::new(limit), last_reason: Cell::new(String::new()) }
    }
    fn record(&self, reason: &str) -> u32 {
        let next = self.remaining.get().saturating_sub(1);
        self.remaining.set(next);
        self.last_reason.set(reason.to_string());
        next
    }
}
let b = RetryBudget::new(3);
assert_eq!((b.record("timeout"), b.last_reason.take()), (2, String::from("timeout")));
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **`Cell` مقابل `RefCell`:** اختر `Cell<T>` لقيم `Copy` أو لاستبدال قيم غير `Copy` بالكامل (`set`/`replace`/`take` دون حراس استعارة أو `panic!`)، و `RefCell<T>` عندما تحتاج استعارة داخلية `&mut T` لتعديل هيكل كبير في مكانه، و `OnceCell`/`LazyCell` للتهيئة لمرة واحدة.
- **حدود الخيط الواحد (متى تنتقل إلى المستوى 4؟):** جميع الأدوات `Rc<T>` و `Cell<T>` و `RefCell<T>` و `OnceCell<T>` و `LazyCell<T>` مصمّمة للعمل **داخل خيط واحد فقط** بأقل تكلفة ممكنة؛ ولمشاركة الملكية أو التعديل عبر عدة خيوط ستدرس نظائرها في [المستوى 4: الخيوط والقنوات](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md).

## خطأ شائع

> **الخطأ:** الاحتفاظ بحارس `let mut r = cell.borrow_mut();` عبر نطاق طويل ثم استدعاء دالة أخرى تستدعي `cell.borrow()` على نفس الـ `RefCell`.
> **التصحيح:** ذلك يسبّب `panic!` فوريًا (`already mutably borrowed`)! اجعل نطاق `borrow_mut()` قصيرًا جدًا (داخل `{ ... }` أو عبر `drop(r)`)، أو استخدم `try_borrow()` / `try_borrow_mut()` في المسارات التي قد تتداخل.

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

fn sanitize_log_line(line: &str) -> Cow<'_, str> {
    let mut dirty = false;
    for b in line.bytes() {
        if b.is_ascii_control() { dirty = true; }
    }
    if !dirty { return Cow::Borrowed(line); }
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() { out.push(if ch.is_ascii_control() { ' ' } else { ch }); }
    Cow::Owned(out)
}
let clean = sanitize_log_line("GET /health 200 OK");
let dirty = sanitize_log_line("user=alice\r\nFAKE=admin\x1b[31m");
assert!(matches!(clean, Cow::Borrowed(_)) && dirty.as_ref() == "user=alice  FAKE=admin [31m");
```

</details>

---

- `Box<T>` للأنواع العودية وتقليص الحالات الضخمة، و `Box<[T]>` يوفّر 8 بايت عن `Vec<T>`، و `Deref`/`Drop` يمنحان التحويل التلقائي والتنظيف الحتمي بترتيب عكسي للإنشاء.
- `Rc<T>` للملكية المشتركة في خيط واحد و `Weak<T>` يكسر الحلقات المرجعية؛ و `Cow<'a, str>` / `Cow<'a, [T]>` يوفّران صفر نسخ حتى أول تعديل.
- `Cell<T>` للتعديل الداخلي بلا `panic!` و `RefCell<T>` بفحص استعارة وقت التشغيل؛ جرّب `Cow` و `RefCell` عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 15)](https://doc.rust-lang.org/book/)، [std::cell::UnsafeCell Documentation](https://doc.rust-lang.org/std/cell/struct.UnsafeCell.html)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.3 الأنواع المرتبطة وكائنات السمات](03-associated-types-and-trait-objects.md) | **التالي:** [2.5 المكررات والدوال المغلقة](05-iterators-and-closures.md) | **الدليل:** [دليل المستوى](./README.md)
