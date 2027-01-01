# 2.4 المؤشرات الذكية والتعديل الداخلي (`Deref`, `Box`, `Rc`, `Weak`, `Cell`/`RefCell`, `OnceCell`/`LazyCell`, `Cow`)

في المستوى الأول تعلمنا أن لكل قيمة مالكًا واحدًا على المكدس أو الكومة، وأن التعديل يتطلب مرجعًا حصريًا `&mut`. لكن ماذا لو احتجت إلى شجرة تحتوي نفسها، أو بيانات يشاركها أكثر من مالك في خيط واحد، أو تعديل عدّاد داخلي عبر مرجع قراءة `&self`؟ هنا تأتي **المؤشرات الذكية** في Rust: هياكل تملك بيانات وتنظّفها تلقائيًا عند انتهاء نطاقها وتسمح باستخدامها كأنها مراجع عادية.

**خريطة الدرس:** نبني كل مؤشر ذكي داخل نطاق الخيط الواحد: نبدأ بتخصيص الكومة عبر **`Box<T>`** وشرائحه وكائنات السمات، ثم سمتَي **`Deref`** و **`Drop`**، ثم الملكية المشتركة **`Rc<T>`** و **`Weak<T>`**، تليهما **`Cell<T>`** مقابل **`RefCell<T>`** في **مثال عملي** لشجرة، ثم التهيئة الكسولة (`OnceCell`/`LazyCell`) والنسخ عند الكتابة **`Cow`**، ونختم بقسم متقدم اختياري يشرح الأساس الداخلي للتعديل الداخلي (`UnsafeCell<T>`).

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

لو كتبنا `Add(Expr, Expr)` مباشرةً لرفضه المترجم بالخطأ **`E0072`** لأن الحجم يصبح لا نهائيًا وقت الترجمة. تغليف الأبناء بـ `Box<Expr>` يجعل حجم كل فرع مؤشرًا ثابتًا (`8` بايت) على المكدس ويحرّر ذاكرته تلقائيًا عند الخروج من النطاق.

وبالمثل، يقلّص تغليف حالة نادرة ضخمة داخل `Box` حجم التعداد كله على المكدس من `257` بايت إلى `16` بايت فقط:

```rust
enum FatEvent {
    Ping(u8),
    Payload([u8; 256]),
}
enum LeanEvent {
    Ping(u8),
    Payload(Box<[u8; 256]>),
}
let fat_ping = FatEvent::Ping(1);
let lean_ping = LeanEvent::Ping(1);
let fat_payload = FatEvent::Payload([0; 256]);
let lean_payload = LeanEvent::Payload(Box::new([0; 256]));
let _ = (
    matches!(fat_ping, FatEvent::Ping(1)),
    matches!(lean_ping, LeanEvent::Ping(1)),
    matches!(fat_payload, FatEvent::Payload([0, ..])),
    matches!(lean_payload, LeanEvent::Payload(buf) if buf[0] == 0),
);
println!(
    "Fat={}B | Lean={}B",
    std::mem::size_of::<FatEvent>(),
    std::mem::size_of::<LeanEvent>(),
);
// Fat=257B | Lean=16B
```

يحجز `FatEvent` على المكدس حجم أكبر حالة فيه (`[u8; 256]`) زائد بايت الوسم فيصل إلى `257` بايت حتى عند تمثيل `Ping(u8)` الصغيرة. أما `LeanEvent` فينقل المصفوفة الضخمة خلف مؤشر `Box<[u8; 256]>` (`8` بايت)، فينخفض حجم التعداد كله على المكدس إلى `16` بايت فقط.

> **تنبيه للشجر العميقة جدًا:** إسقاط شجرة عميقة بعشرات الآلاف من العُقد يستدعي `Drop` عوديًا وقد يفيض مكدس التنفيذ؛ في المحلّلات الإنتاجية يُفضّل تنفيذ إسقاط تكراري بحلقة `while let`.

### خطأ قريب (Near-Miss): نوع عودي بلا `Box`

عندما يحتوي التعداد نفسه مباشرةً دون مؤشر ثابت الحجم مثل `Box<T>`، يصبح حجمه على المكدس غير محدود فيرفضه المترجم فورًا:

```rust
// ❌ تعريف نوع عودي بدون Box يجعل حجمه لا نهائيًا وقت الترجمة
enum BadList { // خطأ ترجمة E0072: recursive type has infinite size
    Cons(i32, BadList),
    Nil,
}
```

**لماذا يفشل؟** يحتاج المترجم لمعرفة حجم كل نوع بالبايت وقت الترجمة؛ تغليف الابن بـ `Box<BadList>` يحلّ الخطأ **`E0072`**.

---

## 2. `Box<[T]>` و `Box<dyn Trait>`: الشرائح المملوكة وكائنات السمات

**المشكلة في جملة:** أحيانًا نملك بيانات على الكومة بطول ثابت لا يحتاج لإعادة نمو (`Vec` يهدر 8 بايت للسعة)، أو نريد امتلاك كائنات سمات مختلفة داخل مجموعة واحدة.

**تشبيه حسي واضح:** `Box<[T]>` مثل صندوق شحن مقصوص على مقاس البضاعة بالضبط (`ptr + len` فقط بلا مساحة احتياطية للنمو)، و`Box<dyn Trait>` مثل بطاقة ملكية كاملة لكائن سمة يعيش على الكومة — وحدود هذا التشبيه أن `Box<dyn Trait>` يُفهم افتراضيًا كـ `+ 'static` فلا يقبل مراجع مؤقتة.

**كود قصير:** نقارن أحجام `Box<i32>` و`Box<[u8]>` و`Vec<u8>` على المكدّس:

```rust
let boxed_slice: Box<[u8]> = vec![1, 2, 3, 4].into_boxed_slice();
println!(
    "Box<i32>={}B | Box<[u8]>={}B | Vec<u8>={}B | len={}",
    std::mem::size_of::<Box<i32>>(),
    std::mem::size_of::<Box<[u8]>>(),
    std::mem::size_of::<Vec<u8>>(),
    boxed_slice.len(),
);
// Box<i32>=8B | Box<[u8]>=16B | Vec<u8>=24B | len=4
```

يحوّل `into_boxed_slice()` المتجه إلى شريحة مملوكة ثابتة الطول بحجم `16` بايت على المكدّس بدل `24` بايت لـ `Vec`، لأن الطول (`4`) يبقى محفوظًا داخل المؤشر العريض دون حقل سعة إضافي للنمو.

ولملكية كائنات سمات مختلفة داخل `Vec` واحد على الكومة، نستخدم **`Box<dyn Trait>`** (التي تُفهم تلقائيًا كـ `Box<dyn Trait + 'static>`، أي أن النوع المختبئ لا يحمل مراجع مؤقتة):

```rust
trait Rule {
    fn name(&self) -> &'static str;
}
struct Policy(&'static str);
impl Rule for Policy {
    fn name(&self) -> &'static str {
        self.0
    }
}
let rules: Vec<Box<dyn Rule>> = vec![Box::new(Policy("allow")), Box::new(Policy("deny-root"))];
println!("rules={},{}", rules[0].name(), rules[1].name());
// rules=allow,deny-root
```

يغلّف `Box::new(...)` القيمتين خلف عقد السمة الموحّد `Box<dyn Rule>` داخل `Vec` واحد على الكومة، فيتولى التوزيع الديناميكي عبر جدول الدوال استدعاء `name()` المناسبة لكل عنصر وقت التشغيل.

---

## 3. تحويل `Deref` / `DerefMut` وسمة `Drop` للتنظيف التلقائي

**المشكلة في جملة:** كيف نجعل المؤشرات الذكية تتصرف بسلاسة كالمراجع العادية عند القراءة والتعديل، وتنظّف مواردها تلقائيًا دون استدعاء يدوي متكرّر؟

**تشبيه حسي واضح:** `Deref` مثل غلاف شفاف يسمح لك باستخدام القيمة الداخلية مباشرةً، و`Drop` مثل حارس يُغلق الأنوار تلقائيًا عند مغادرة الغرفة بترتيب عكسي للدخول (**`LIFO`** — *Last-In, First-Out*) — وحدود هذا التشبيه أنك لا تستطيع استدعاء `x.drop()` يدويًا (`E0040`) بل تستخدم `drop(x)` للتحرير المبكر.

تطبّق المؤشرات الذكية سمة **`Deref`** ليحوّل المترجم `&String` تلقائيًا إلى `&str` و `&Box<T>` إلى `&T` بصفر تكلفة زمنية (وكذلك `&mut T` إلى `&mut U` عبر `DerefMut`، ويُمنع العكس من `&T` إلى `&mut U`):

```rust
struct Guard(String);
impl std::ops::Deref for Guard {
    type Target = String;
    fn deref(&self) -> &String {
        &self.0
    }
}
impl std::ops::DerefMut for Guard {
    fn deref_mut(&mut self) -> &mut String {
        &mut self.0
    }
}
let mut guard = Guard(String::from("ok"));
guard.push('!');
println!("len={}", guard.len());
// len=3
```

يوفّر تنفيذ `Deref` و `DerefMut` على `Guard` تحويلًا تلقائيًا إلى `String` دون كتابة `.0` يدويًا، لذلك تعمل `guard.push('!')` ثم `guard.len()` مباشرةً على الغلاف.

أما سمة **`Drop`** فتُشغَّل تلقائيًا عند خروج القيمة من النطاق (أو مبكرًا عند استدعاء `drop(first)`):

```rust
struct Guard(&'static str);
impl Drop for Guard {
    fn drop(&mut self) {
        println!("drop {}", self.0);
    }
}
let first = Guard("first");
let _second = Guard("second");
drop(first);
// drop first
// drop second
```

يحرّر `drop(first)` القيمة `Guard("first")` مبكرًا قبل نهاية النطاق فيُشغَّل `Drop::drop` فورًا، ثم يُسقط `_second` تلقائيًا عند خروج النطاق فتظهر `drop first` قبل `drop second`.

---

## 4. `Rc<T>` و `Weak<T>`: الملكية المشتركة في خيط واحد وكسر الحلقات

**المشكلة في جملة:** كيف تشترك عدة أجزاء من البرنامج في قراءة نفس البيانات داخل خيط واحد دون نسخها ودون أن تُحرَّر قبل أن ينتهي الجميع منها؟

**تشبيه حسي واضح:** **`Rc<T>`** مثل مصباح في غرفة مشتركة له عدّاد للأشخاص داخلها: كل من يدخل (`Rc::clone`) يزيد العدّاد بـ 1، وآخر شخص يخرج يطفئ المصباح تلقائيًا. أما **`Weak<T>`** فمثل شخص ينظر من النافذة فقط؛ لا يُبقي المصباح مضاءً، ويتحقق أولًا عبر `upgrade()` هل ما زال مضاءً.

**كود قصير:** ننشئ مالكَين قويّين ومراقبًا ضعيفًا، ثم نسقط المالكين فنرى `upgrade()` تعيد `None`:

```rust
let root = std::rc::Rc::new("config-v1");
let reader = std::rc::Rc::clone(&root);
let observer: std::rc::Weak<&str> = std::rc::Rc::downgrade(&root);
println!("counts=({}, {}) | up={:?}",
    std::rc::Rc::strong_count(&root), std::rc::Rc::weak_count(&root), observer.upgrade());
// counts=(2, 1) | up=Some("config-v1")

drop(reader);
drop(root);
println!("upgraded_after_drop={}", observer.upgrade().is_some());
// upgraded_after_drop=false
```

نفضّل `Rc::clone(&root)` على `root.clone()` لإبراز أن العملية زيادة رخيصة `O(1)` للعدّاد لا نسخ عميق. وإذا حمل الأب `Rc<Child>` والابن `Rc<Parent>` تنشأ **حلقة مرجعية** تسرّب الذاكرة؛ لذا نستخدم `Weak<Parent>` للاتجاه العكسي. وعند وصول `strong_count == 0` تُسقط القيمة `T` فورًا، وتُحرَّر كتلة التحكم على الكومة عند وصول `weak_count == 0`.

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

**المشكلة في جملة:** في بنية شجرة، يحتاج الأب إلى ملكية أبنائه وتعديل قائمتهم، ويحتاج الابن للعودة إلى أبيه دون إنشاء حلقة ملكية تسرّب الذاكرة.

**تشبيه حسي واضح:** الأب يمسك بأبنائه بقبضة ملكية قوية (`Rc<Node>`) داخل درج قابل للتعديل (`RefCell`)، بينما يكتفي الابن ببطاقة عنوان مؤقتة لأبيه (`Weak<Node>`) لا تمنع إغلاق المبنى — وحدود هذا التشبيه أن كل تعديل عبر `RefCell` يُفحص وقت التشغيل وقد يطلق `panic!` إذا تداخلت استعارتان.

**كود قصير:** نجمع الملكية المشتركة مع التعديل الداخلي وكسر الحلقة المرجعية في شجرة عُقد:

```rust
struct Node {
    name: &'static str,
    parent: std::cell::RefCell<std::rc::Weak<Node>>,
    children: std::cell::RefCell<Vec<std::rc::Rc<Node>>>,
}
fn make_node(name: &'static str, parent: std::rc::Weak<Node>) -> std::rc::Rc<Node> {
    std::rc::Rc::new(Node {
        name,
        parent: std::cell::RefCell::new(parent),
        children: std::cell::RefCell::new(vec![]),
    })
}
let parent = make_node("root", std::rc::Weak::new());
let child = make_node("leaf", std::rc::Rc::downgrade(&parent));
parent.children.borrow_mut().push(std::rc::Rc::clone(&child));
println!("up={}", child.parent.borrow().upgrade().unwrap().name);
// up=root
```

يشير `child.parent` إلى `parent` عبر `Rc::downgrade(&parent)` كمرجع ضعيف يكسر الحلقة المرجعية، بينما يضيف `parent.children.borrow_mut().push(...)` الابن بملكية قوية عبر التعديل الداخلي، ثم يقرأ الابن اسم أبيه بأمان عبر `upgrade()`.

---

## 6. `OnceCell<T>` و `LazyCell<T>` و `Cow<'a, T>`

**المشكلة في جملة:** أحيانًا نريد تهيئة قيمة مكلفة مرةً واحدةً فقط عند أول طلب، أو تجنّب نسخ نص/شريحة على الكومة إلا إذا احتجنا فعلًا لتعديلها.

**تشبيه حسي واضح:** `OnceCell`/`LazyCell` مثل ختم يُملأ مرةً واحدةً ولا يتغيّر بعدها أبدًا، و`Cow` مثل استمارة مقروءة فقط لا تُطبع منها نسخة جديدة إلا إذا أمسكت القلم لتعديلها — وحدود هذا التشبيه أن `OnceCell`/`LazyCell` مخصّصان لخيط واحد فقط (ومقابلهما للخيوط المتعددة في المستوى 4).

- **`OnceCell<T>`** (مستقرة منذ `1.70`) تُهيَّأ **مرة واحدة فقط** عند أول `get_or_init`، و **`LazyCell<T>`** (مستقرة منذ `1.80`) تُهيَّأ كسولًا عند أول قراءة عبر `*lazy` داخل خيط واحد:

```rust
fn build_banner() -> String {
    format!("sys-v{}", 2)
}
fn init_once() -> String {
    String::from("computed-once")
}
let banner: std::cell::LazyCell<String> = std::cell::LazyCell::new(build_banner);
let cached: std::cell::OnceCell<String> = std::cell::OnceCell::new();
let v1 = cached.get_or_init(init_once);
let v2 = cached.get_or_init(build_banner); // لا يُعاد التقييم
println!("same={} | once={v1} | lazy={}", v1 == v2, *banner);
// same=true | once=computed-once | lazy=sys-v2
```

يُهيّئ أول `get_or_init` القيمة `"computed-once"`، ويتجاهل الاستدعاء الثاني الدالة `build_banner` دون إعادة تقييم لتبقى `v1 == v2`، بينما تُقيّم `LazyCell` الدالة `build_banner` تلقائيًا عند أول فكّ مرجع `*banner`.

- أما تعداد **`Cow<'a, T>`** (*Clone-on-Write*) فيمرّر القيمة المستعارة `Cow::Borrowed` بصفر تخصيص ما دامت سليمة، ولا يخصّص `Cow::Owned` إلا عند الحاجة لتعديل فعلي (أو عند أول استدعاء لـ `to_mut()`):

```rust
fn strip_cr<'a>(text: &'a str) -> std::borrow::Cow<'a, str> {
    if text.contains('\r') {
        std::borrow::Cow::Owned(text.replace('\r', ""))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}
let clean = strip_cr("safe-line");
println!("borrowed={}", matches!(clean, std::borrow::Cow::Borrowed(_)));
// borrowed=true
```

تفحص `strip_cr` وجود المحرف `\r` فتعيد `Cow::Borrowed(text)` بصفر نسخ إذا كان النص نظيفًا، ولا تُخصِّص `String` جديدًا عبر `Cow::Owned` إلا عند الحاجة الفعلية إلى إزالة المحرف.

وبالأسلوب نفسه نطبّق النسخ عند الكتابة على شرائح البايتات عبر `Cow<'a, [u8]>` ودالة `out.to_mut()`:

```rust
fn clamp_bytes<'a>(buf: &'a [u8], max: u8) -> std::borrow::Cow<'a, [u8]> {
    let mut out = std::borrow::Cow::Borrowed(buf);
    for i in 0..buf.len() {
        if buf[i] > max {
            out.to_mut()[i] = max;
        }
    }
    out
}
println!("clamped={:?}", clamp_bytes(&[1, 99, 3], 10));
// clamped=[1, 10, 3]
```

يبدأ `out` بحالة `Cow::Borrowed(buf)` دون أي تخصيص مسبق في الكومة، وعند مصادفة العنصر `99 > 10` تستدعي `out.to_mut()` النسخ مرةً واحدةً فقط ثم تعدّل القيمة إلى `10`.

ومع اكتمال أدوات المستوى الثاني (`Option` و`Cow<'a, str>` ومدد الصلاحية الصريحة)، يمكنك ترقية ماسح حجب الأسرار من مخزن `&mut String` في المستوى الأول إلى تصميم صفريّ النسخ يعيد `Cow::Borrowed(line)` للسطور النظيفة ولا يخصّص `Cow::Owned` إلا عند رصد سرّ فعلي.

يطبّق مختبر [`exercises/ex-02-typestate/src/redaction.rs`](../exercises/ex-02-typestate/src/redaction.rs) هذا التدرّج عبر المراحل الأربع (`redact_kv_stage1` إلى `redact_auth_schemes_stage4`)، ثم يجمعها في `redact_secret_cow` و`parse_and_redact_record` لإبقاء `level` و`service` مستعارَين من السطر الأصلي.

---

## مقارنة المؤشرات الذكية في الخيط الواحد

يساعدك الجدول التالي على اختيار المؤشر الذكي الأنسب داخل الخيط الواحد وفق نوع الملكية وموعد فحص الاستعارة:

| المؤشر | الملكية | فحص قواعد الاستعارة | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Box<T>` / `Box<[T]>`** | مالك وحيد على Heap | وقت الترجمة | أنواع عودية، هياكل ضخمة، `Box<dyn Trait>`، شرائح ثابتة الطول (`16B`) |
| **`Rc<T>` / `Weak<T>`** | مشتركة في خيط واحد | وقت الترجمة (قراءة فقط) | رسوم بيانية أو أشجار تشارك عقدًا في خيط واحد مع كسر الحلقات بـ `Weak<T>` |
| **`Cell<T>`** | مالك وحيد | **وقت الترجمة** (نسخ/استبدال دون `panic!`) | عدّادات وأعلام `Copy` أو استبدال كامل لقيم غير `Copy` عبر `take`/`replace` |
| **`RefCell<T>`** | مالك وحيد | **وقت التشغيل** (يُحدث `panic!` عند التداخل) | تعديل داخلي لأنواع غير `Copy` مثل `Vec` أو سجل تدقيق في خيط واحد |
| **`Cow<'a, T>`** | مستعارة أو مملوكة | وقت الترجمة | دوال تعدّل البيانات نادرًا وتريد صفر نسخ في المسار الشائع (`str` أو `[T]`) |

---

## قسم متقدم يمكن تخطيه: كيف يعمل التعديل الداخلي داخليًا (`UnsafeCell<T>`)

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند دراسة المستوى 7.

في Rust يحمل المرجع المشترك `&T` عقدًا أمام المترجم: «الذاكرة المشار إليها لن تتغير طوال عمر المرجع». لذا فإن البوابة الوحيدة السليمة لإيقاف هذا الافتراض هي **`std::cell::UnsafeCell<T>`** (`lang item` بصفر تكلفة حجمية)، وعليها تُبنى `Cell` و `RefCell` و `OnceCell` و `LazyCell` داخليًا.

في كود التطبيقات اليومي نستخدم **`Cell<T>`** الآمنة بدل التعامل المباشر مع `UnsafeCell<T>`، فحتى الأنواع التي لا تطبّق `Copy` مثل `String` يمكن استبدالها واستخراجها بـ `set` و `take` بلا أي خطر `panic!`:

```rust
struct RetryBudget {
    remaining: std::cell::Cell<u32>,
    last_reason: std::cell::Cell<String>,
}
impl RetryBudget {
    fn record(&self, reason: &str) -> u32 {
        let next = self.remaining.get().saturating_sub(1);
        self.remaining.set(next);
        self.last_reason.set(reason.to_string());
        next
    }
}
let budget = RetryBudget {
    remaining: std::cell::Cell::new(3),
    last_reason: std::cell::Cell::new(String::new()),
};
println!("{} | {}", budget.record("timeout"), budget.last_reason.take());
// 2 | timeout
```

تستقبل `record(&self, ...)` مرجعًا مشتركًا فقط، لكنها تنقص `remaining` عبر `Cell::get`/`set` وتستبدل `last_reason` بقيمة `String` جديدة بلا حراس استعارة أو `panic!`. ثم يستخرج `budget.last_reason.take()` النص المخزّن ويترك `String::new()` مكانه.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **`Cell` مقابل `RefCell`:** اختر `Cell<T>` لقيم `Copy` أو لاستبدال القيم بالكامل عبر `set`/`replace`/`take` دون حراس استعارة أو `panic!`؛ واختر `RefCell<T>` للاستعارة الداخلية `&mut T` على هيكل كبير في مكانه، و`OnceCell`/`LazyCell` للتهيئة مرة واحدة.
- **حدود الخيط الواحد (متى تنتقل إلى المستوى 4؟):** جميع الأدوات `Rc<T>` و `Cell<T>` و `RefCell<T>` و `OnceCell<T>` و `LazyCell<T>` مصمّمة للعمل **داخل خيط واحد فقط** بأقل تكلفة ممكنة؛ ولمشاركة الملكية أو التعديل عبر عدة خيوط ستدرس نظائرها في [المستوى 4: الخيوط والقنوات](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md).

## خطأ شائع

> **الخطأ:** الاحتفاظ بحارس `let mut r = cell.borrow_mut();` عبر نطاق طويل ثم استدعاء دالة أخرى تستدعي `cell.borrow()` على مثيل `RefCell` نفسه.
> **التصحيح:** ذلك يسبّب `panic!` فوريًا (`already mutably borrowed`)! اجعل نطاق `borrow_mut()` قصيرًا جدًا (داخل `{ ... }` أو عبر `drop(r)`)، أو استخدم `try_borrow()` / `try_borrow_mut()` في المسارات التي قد تتداخل.

## توقّع النتيجة

ما قيمة `Rc::strong_count(&shared)` في كل سطر طباعة؟

```rust
let shared = std::rc::Rc::new(10);
println!("1) {}", std::rc::Rc::strong_count(&shared));
{
    let _clone = std::rc::Rc::clone(&shared);
    println!("2) {}", std::rc::Rc::strong_count(&shared));
}
println!("3) {}", std::rc::Rc::strong_count(&shared));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`1`** ثم **`2`** ثم **`1`**. `Rc::clone` يرفع العدّاد بمقدار 1، وعند خروج `_clone` من النطاق يستدعي `Drop` فينخفض العدّاد إلى 1 وتبقى الذاكرة محفوظة حتى يخرج `shared`.

</details>

## تحدي

اكتب دالة `sanitize_log_line(line: &str) -> Cow<'_, str>` تمنع حقن السطور (**Log Injection**) في سجلات الخادم:
- تعيد `Cow::Borrowed(line)` بصفر تخصيص على Heap إذا خلا السطر من أي محرف تحكّم ASCII (`0x00..=0x1F` أو `0x7F` مثل `\r` و `\n` و `\x1b`).
- وتعيد `Cow::Owned` بمرور خطي واحد `O(n)` يستبدل كل محرف تحكّم ASCII بمسافة `' '` عند وجوده.
- اطبع النتيجة لتتحقّق أن السطر النظيف يُعاد داخل `Cow::Borrowed` وأن السطر الملوّث يُعاد داخل `Cow::Owned` بالقيمة المعقّمة المتوقّعة.

<details>
<summary>الحل المقترح</summary>

```rust
fn sanitize_log_line(line: &str) -> std::borrow::Cow<'_, str> {
    let mut has_ctrl = false;
    for byte in line.bytes() {
        has_ctrl |= byte.is_ascii_control();
    }
    if !has_ctrl {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        out.push(if ch.is_ascii_control() { ' ' } else { ch });
    }
    std::borrow::Cow::Owned(out)
}

let clean = sanitize_log_line("GET /health 200");
let dirty = sanitize_log_line("a\nb");
println!(
    "clean_borrowed={} ({clean}) | dirty_owned={} ({dirty})",
    matches!(clean, std::borrow::Cow::Borrowed(_)),
    matches!(dirty, std::borrow::Cow::Owned(_)),
);
// clean_borrowed=true (GET /health 200) | dirty_owned=true (a b)
```

تفحص `sanitize_log_line` بايتات السطر أولًا وتعيد `Cow::Borrowed(line)` بصفر تخصيص إذا خلا من محارف التحكم؛ وإلا تبني `String` جديدة تستبدل كل محرف تحكم بمسافة داخل `Cow::Owned`. وهكذا يعود `"GET /health 200"` مستعارًا كما هو، بينما يعود `"a\nb"` مملوكًا ومعقّمًا كـ `"a b"`.

</details>

---

- `Box<T>` للأنواع العودية وتقليص الحالات الضخمة، و `Box<[T]>` يوفّر 8 بايت عن `Vec<T>`، و `Deref`/`Drop` يمنحان التحويل التلقائي والتنظيف الحتمي بترتيب عكسي للإنشاء.
- `Rc<T>` للملكية المشتركة في خيط واحد و `Weak<T>` يكسر الحلقات المرجعية؛ و `Cow<'a, str>` / `Cow<'a, [T]>` يوفّران صفر نسخ حتى أول تعديل.
- `Cell<T>` للتعديل الداخلي بلا `panic!` و `RefCell<T>` بفحص استعارة وقت التشغيل؛ جرّب `Cow` و `RefCell` عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 15)](https://doc.rust-lang.org/book/)، [std::cell::UnsafeCell Documentation](https://doc.rust-lang.org/std/cell/struct.UnsafeCell.html)، [Too Many Linked Lists](https://rust-unofficial.github.io/too-many-lists/index.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.3 الأنواع المرتبطة وكائنات السمات](03-associated-types-and-trait-objects.md) | **التالي:** [2.5 المكررات والدوال المغلقة](05-iterators-and-closures.md) | **الدليل:** [دليل المستوى](./README.md)
