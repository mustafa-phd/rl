# 2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs & Pattern Matching)

تجمع Rust بين **الأنواع الجُدائية (Product Types — `struct`)** التي تحمل كل الحقول معًا، و**الأنواع المجموعية (Sum Types — `enum`)** التي تمثّل حالة واحدة بالضبط من عدة احتمالات تحمل بيانات مختلفة، مع **مطابقة شاملة (`match`)** يجبرك المترجم فيها على تغطية كل حالة، وتخطيط ذاكرة مضغوط يستغل **تحسين الفجوات (Niche Optimization)** لإلغاء وسم التعداد عند الإمكان.

**خريطة الدرس:** نبدأ من الصفر بالهياكل (`struct`) ودوالها (`&self` مقابل `self`)، ثم التعدادات (`enum`) والمطابقة الشاملة وحارس المطابقة (`Match Guard`) قبل جمعها في **مثال عملي**، ثم نغوص في **تخطيط الذاكرة والحشو (`Padding`)** و**تحسين الفجوات (`Niche Optimization`)** و `Box<T>`، ثم **التعدادات التكرارية** وروابط الأنماط (`ref` / `@`) وتمرير الأخطاء بـ **`?` و `From`**، وأخيرًا `#[non_exhaustive]`.

## الهياكل (`struct`)، `Self`، والفرق بين `&self` و `self`

الهيكل **`struct`** (نوع جُدائي) يجمع عدة حقول ذات أنواع محددة في كيان واحد، وتُربط به الدوال داخل كتلة **`impl`**. داخل `impl` تظهر ثلاث قواعد أساسية:
- **`Self` واختصار الحقول:** تشير **`Self`** إلى اسم النوع نفسه (`Endpoint`)، وكتابة `port` تختصر `port: port`، بينما يحوّل **`host.into()`** الشريحة `&str` إلى `String` تلقائيًا عبر `From<&str>`.
- **`&self` (استعارة للقراءة):** تقرأ الدالة الحقول وتُبقي النسخة صالحة للاستخدام بعد الاستدعاء.
- **`self` (استهلاك الملكية):** تنقل الدالة ملكية الهيكل كاملًا لتُخرج حقله دون نسخ، ويُبطَل المتغير الأصلي بعدها.

```rust
struct Endpoint { host: String, port: u16 }

impl Endpoint {
    fn new(host: &str, port: u16) -> Self { Self { host: host.into(), port } }
    fn describe(&self) -> String { format!("{}:{}", self.host, self.port) } // &self: قراءة فقط
    fn into_host(self) -> String { self.host }                              // self: يستهلك الملكية
}

let ep = Endpoint::new("127.0.0.1", 443);
assert_eq!(ep.describe(), "127.0.0.1:443");
assert_eq!(ep.into_host(), "127.0.0.1"); // استُهلك ep هنا دون نسخ host
```

## التعدادات (`enum`)، المطابقة الشاملة، وحارس المطابقة (`Match Guard`)

التعداد **`enum`** (نوع مجموعي) يمثّل **حالة واحدة بالضبط** من عدة احتمالات، ويمكن أن يحمل ثلاثة أشكال من المتغيّرات: حالة وحدة بلا بيانات (`Anonymous`)، حالة هيكلية بحقول مسمّاة (`Token { user_id, scope }`)، وحالة صفّية (`Revoked(u64)`).

عند تفريغ `ev: &AuthEvent` عبر **`match`**، يمكنك إضافة **حارس مطابقة (`Match Guard`)** مثل `if *scope == "admin"` (حيث يفكّ `*scope` طبقة المرجع الإضافية لأن `ev` مرجع)، وإذا فشل الشرط ينتقل التنفيذ للذراع التالي:

```rust
enum AuthEvent {
    Anonymous,
    Token { user_id: u64, scope: &'static str },
    Revoked(u64),
}

fn audit(ev: &AuthEvent) -> String {
    match ev {
        AuthEvent::Anonymous => "زائر".into(),
        AuthEvent::Token { user_id, scope } if *scope == "admin" => format!("مشرف #{user_id}"),
        AuthEvent::Token { user_id, scope } => format!("مستخدم #{user_id} ({scope})"),
        AuthEvent::Revoked(id) => format!("موقوف #{id}"),
    }
}

assert_eq!(audit(&AuthEvent::Anonymous), "زائر");
assert_eq!(audit(&AuthEvent::Token { user_id: 7, scope: "admin" }), "مشرف #7");
assert_eq!(audit(&AuthEvent::Revoked(9)), "موقوف #9");
```

### خطأ قريب (Near-Miss)

```rust
enum State { Open, Closed, HalfOpen }
// ❌ نسيان تغطية إحدى حالات enum في match
fn label(s: State) -> &'static str {
    match s {
        State::Open => "مفتوح",
        State::Closed => "مغلق", // خطأ ترجمة E0004: الحالة State::HalfOpen غير مغطاة!
    }
}
println!("{}", label(State::HalfOpen));
```

**لماذا يفشل؟** `match` في Rust **شامل إجباريًا (Exhaustive)**؛ عند إضافة حالة جديدة إلى `enum` لاحقًا، يكشف لك المترجم فورًا كل مكان في النظام نسيت تحديثه بالخطأ **`E0004`**.

## مثال عملي: دمج `Endpoint` و `AuthEvent` في سجل تدقيق واحد

بعد بناء الهيكل والتعداد والمطابقة على حدة، نجمعها معًا لطباعة نقطة الاتصال مع سلسلة أحداث المصادقة:

```rust
struct Endpoint { host: String, port: u16 }
impl Endpoint {
    fn new(host: &str, port: u16) -> Self { Self { host: host.into(), port } }
    fn describe(&self) -> String { format!("{}:{}", self.host, self.port) }
    fn into_host(self) -> String { self.host }
}

enum AuthEvent { Anonymous, Token { user_id: u64, scope: &'static str }, Revoked(u64) }
fn audit(ev: &AuthEvent) -> String {
    match ev {
        AuthEvent::Anonymous => "زائر".into(),
        AuthEvent::Token { user_id, scope } if *scope == "admin" => format!("مشرف #{user_id}"),
        AuthEvent::Token { user_id, scope } => format!("مستخدم #{user_id} ({scope})"),
        AuthEvent::Revoked(id) => format!("موقوف #{id}"),
    }
}

fn main() {
    let ep = Endpoint::new("127.0.0.1", 443);
    println!("{} -> host={}", ep.describe(), ep.into_host());
    for ev in [AuthEvent::Anonymous, AuthEvent::Token { user_id: 7, scope: "admin" }, AuthEvent::Revoked(9)] {
        println!("{}", audit(&ev));
    }
    // 127.0.0.1:443 -> host=127.0.0.1
    // زائر
    // مشرف #7
    // موقوف #9
}
```

---

## تخطيط الذاكرة، تحسين الفجوات (`Niche Optimization`)، وتقليص الحالات الضخمة

### 1. تحسين الفجوات وإلغاء الوسم (`Discriminant Elision`)

في الأصل، يشغل `enum` في الذاكرة حجم **أكبر حالة + وسم التمييز (Discriminant) + الحشو (Padding)** لمواءمة المحاذاة (`Alignment`). لذلك فإن `Option<u64>` يشغل **16 بايت** على معماريات 64-بت (حيث محاذاة `u64` تساوي 8 بايت: 8 بايت للـ `u64` + 1 بايت للوسم + 7 بايت حشو؛ بينما قد يصبح 12 بايت على معماريات 32-بت بمحاذاة 4 بايت لـ `u64`)؛ لأن جميع أنماط البتات `2^64` صالحة كقيم لـ `u64`.

لكن إذا امتلك النوع الداخلي **نمط بتات غير صالح (Niche)** — مثل القيمة `0` في المؤشرات غير الفارغة (`&T`, `Box<T>`, `NonZeroU64`, `NonZeroUsize`) أو القيم `2..=255` في `bool` — يُخزّن مترجم Rust حالة `None` داخل تلك الفجوة مباشرةً **ويلغي بايت الوسم بالكامل (0 بايت إضافية)**.

ويعمل هذا التحسين عبر **عدة مستويات متداخلة**؛ فيظل **`Option<Option<bool>>`** بحجم **1 بايت فقط**. لكن **قيم الوسم الخام غير مضمونة (`Unspecified`)** بين إصدارات المترجم (تجريبيًا على `rustc 1.100.1`: `Some(Some(false))=0`، `Some(Some(true))=1`، `Some(None)=2`، و`None=255` أي `0xFF` وليس `3`!). لذا لا تعتمد على البايتات الخام بـ `transmute` دون `#[repr(u8)]`؛ الضمان المستقر هو `size_of` فقط:

```text
Option<u64> (16 بايت — لا توجد فجوة):
┌─────────┬───────────────┬──────────────────────┐
│ tag (1B)│ padding (7B)  │   u64 payload (8B)   │
└─────────┴───────────────┴──────────────────────┘

Option<NonZeroU64> أو Option<&T> (8 بايت — فجوة الصفر تمثّل None):
┌────────────────────────────────────────────────┐
│  0x0000_0000_0000_0000 => None                 │
│  أي قيمة غير صفرية     => Some(val)            │
└────────────────────────────────────────────────┘
```

### 2. حشو الهياكل (`Struct Padding`) وتغليف الحالات الضخمة بـ `Box<T>`

- **إعادة ترتيب الحقول تلقائيًا (`#[repr(Rust)]` مقابل `#[repr(C)]`):** يعيد `rustc` ترتيب حقول الهياكل تلقائيًا لتقليل بايتات الحشو، بينما يُجبر `#[repr(C)]` المترجم على إبقاء ترتيب الحقول كما كُتبت (ضروري لحدود FFI). فلهيكل حقوله `(u8, u64, u8)`:
  - بـ **`#[repr(Rust)]`** يعيد المترجم ترتيبها إلى `(u64, u8, u8)` ← **16 بايت** فقط (8 + 1 + 1 + 6 حشو).
  - بـ **`#[repr(C)]`** تبقى بالترتيب `(u8, 7B pad, u64, u8, 7B pad)` ← **24 بايت**!
- **تثبيت تمثيل الوسم الصريح (`#[repr(u8)]`):** للتعدادات الخالية من البيانات (C-like Enums) أو رموز البروتوكولات السلكية، يفرض `#[repr(u8)]` حجم بايت واحد بالضبط للوسم مع قيم صريحة (مثل `Ok = 0, Denied = 1`).
- **عزل الحالة الضخمة بـ `Box<T>`:** إذا احتوى `enum` على حالة صغيرة (1 بايت) وحالة نادرة ضخمة (`[u8; 256]`)، فستدفع **كل قيمة** من التعداد 257+ بايت على المكدس (Stack) مما يضعف محلية الكاش (`Cache Locality`)؛ تغليف الحالة الضخمة بـ `Box<[u8; 256]>` يقلّص التعداد كله إلى **16 بايت** (وسم + مؤشر 8 بايت مع حشو، أو حتى 8 بايت إن انطبق تحسين الفجوة).

```rust
use std::mem::size_of;
use std::num::{NonZeroU64, NonZeroUsize};

struct RustLayout { a: u8, b: u64, c: u8 }

#[repr(C)]
struct CLayout { a: u8, b: u64, c: u8 }

#[repr(u8)]
enum WireStatus { Ok = 0, Denied = 1 }

enum FatEvent {
    Ping(u8),
    Payload([u8; 256]),
}

enum LeanEvent {
    Ping(u8),
    Payload(Box<[u8; 256]>),
}

fn inspect_fat(e: &FatEvent) -> usize {
    match e { FatEvent::Ping(b) => *b as usize, FatEvent::Payload(buf) => buf.len() }
}

fn inspect_lean(e: &LeanEvent) -> usize {
    match e { LeanEvent::Ping(b) => *b as usize, LeanEvent::Payload(buf) => buf.len() }
}

fn main() {
    // 1) إثبات تحسين الفجوات (بما فيها التحسين متعدد المستويات)
    assert_eq!(size_of::<Option<u64>>(), 16); // على معمارية 64-بت (محاذاة u64 = 8B)
    assert_eq!(size_of::<Option<NonZeroU64>>(), 8);
    assert_eq!(size_of::<Option<NonZeroUsize>>(), size_of::<usize>());
    assert_eq!(size_of::<Option<&u64>>(), size_of::<usize>());
    assert_eq!(size_of::<Option<bool>>(), 1);
    assert_eq!(size_of::<Option<Option<bool>>>(), 1);

    // 2) مقارنة إعادة ترتيب الحقول في #[repr(Rust)] مقابل #[repr(C)] و #[repr(u8)]
    let r = RustLayout { a: 1, b: 2, c: 3 };
    let c = CLayout { a: 1, b: 2, c: 3 };
    assert_eq!(size_of::<RustLayout>(), 16);
    assert_eq!(size_of::<CLayout>(), 24);
    assert_eq!(size_of::<WireStatus>(), 1);
    assert_eq!(WireStatus::Ok as u8, 0);
    assert_eq!(WireStatus::Denied as u8, 1);

    // 3) أثر تغليف الحالة الضخمة بـ Box<T> على حجم الـ enum
    let fat = [FatEvent::Ping(1), FatEvent::Payload([0u8; 256])];
    let lean = [LeanEvent::Ping(1), LeanEvent::Payload(Box::new([0u8; 256]))];
    println!(
        "Rust={}B vs C={}B ({},{},{},{},{},{}) | Fat={}B ({}) | Lean={}B ({})",
        size_of::<RustLayout>(),
        size_of::<CLayout>(),
        r.a, r.b, r.c, c.a, c.b, c.c,
        size_of::<FatEvent>(),
        inspect_fat(&fat[0]) + inspect_fat(&fat[1]),
        size_of::<LeanEvent>(),
        inspect_lean(&lean[0]) + inspect_lean(&lean[1]),
    );
    // Rust=16B vs C=24B (1,2,3,1,2,3) | Fat=257B (257) | Lean=16B (257)
}
```

---

## التعدادات التكرارية (`Recursive ADTs`) ودور `Box<T>`

عند نمذجة أشجار التعبير (`AST`) أو القوائم المرتبطة، يحتاج التعداد إلى احتواء نفسه؛ لكن `rustc` يجب أن يعرف حجم كل نوع **ثابتًا وقت الترجمة (`Sized`)**. تضمين النوع داخل نفسه مباشرةً يُنتج معادلة لا نهائية الحجم (`size(Expr) = tag + 2 * size(Expr)`) فيرفضه المترجم فورًا بـ **`E0072`**.

### خطأ قريب: تعداد تكراري بلا توجيه غير مباشر (`Indirection`)

```rust
// ❌ نوع تكراري بحجم لا نهائي وقت الترجمة
enum BadExpr {
    Val(i32),
    Add(BadExpr, BadExpr), // خطأ ترجمة E0072: recursive type `BadExpr` has infinite size
}
let _ = BadExpr::Val(1);
```

**الحل:** كسر اللانهاية بمؤشر ذكي ثابت الحجم مثل `Box<Expr>` (يشغل `usize` واحدًا على المكدس ويشير إلى الابن على الـ Heap):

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

fn main() {
    let ast = Expr::Add(Box::new(Expr::Val(10)), Box::new(Expr::Val(32)));
    assert_eq!(ast.eval(), 42);
    println!("eval={}", ast.eval());
    // eval=42
}
```

> **تحذير أمني وهندسي (`Stack Overflow DoS` من الإسقاط العودي التلقائي):** عند إسقاط شجرة `Expr` أو قائمة `List` عميقة جدًا (مثل مدخلات JSON أو تعبيرات AST متداخلة بعمق عشرات الآلاف)، يستدعي `Drop` التلقائي نفسه عوديًا لكل عقدة حتى يفيض مكدس الخيط (**Stack Overflow — DoS**).

- **الحل الإنتاجي:** في المحلّلات والمفسّرات، لا تعتمد على `Drop` التلقائي للأشجار العميقة؛ نفّذ **إسقاطًا تكراريًا (`Iterative Drop`)** بمكدس صريح على الكومة (`Vec<Expr>`) أو حلقة `while let` مع حد أقصى لعمق التداخل أثناء التحليل.

---

## روابط الأنماط المتقدمة: `ref` / `ref mut` و `@` (Pattern Bindings)

عند مطابقة قيمة مملوكة (`match packet`)، ينقل النمط الافتراضي ملكية الحقول غير الـ `Copy` (مثل `String`) إلى متغير الذراع — ما يُسبّب **نقلًا جزئيًا (Partial Move)** يمنعك من استخدام الهيكل الأصلي بعدها.

- **`ref` و `ref mut`:** تعكسان السلوك داخل النمط؛ بدل نقل الحقل من الهيكل، تنشئان مرجعًا (`&T` أو `&mut T`) إلى الحقل في مكانه مع إبقاء الملكية سليمة.
- **رابط `@` (`name @ pattern`):** يتيح لك **التحقق من نمط فرعي** (مثل مجال `100..=999` أو تعداد محدد) **وربط القيمة المطابقة باسم متغير في الوقت نفسه** دون تكرار القيمة أو تفكيكها مرتين.
- **أنماط الشرائح (`Slice Patterns`):** تتيح تفكيك الشرائح والمصفوفات بالنمط مباشرةً مثل `[]` و `[only]` و `[first, .., last]` دون فهرسة يدوية معرضة للـ `panic!`.
- **تحديث الهياكل الوظيفي (`Struct Functional Update Syntax` — `..base`):** يبني نسخة معدّلة من هيكل مع إعادة استخدام بقية حقول `base` (انتبه: الحقول غير الـ `Copy` مثل `String` تُنقل ملكيتها من `base` ولا تُنسخ).

```rust
struct Packet {
    id: u16,
    payload: String,
}

fn summarize_slice(nums: &[u8]) -> String {
    match nums {
        [] => "empty".into(),
        [only] => format!("single={only}"),
        [first, .., last] => format!("range={first}..{last}"),
    }
}

fn main() {
    let mut pkt = Packet { id: 404, payload: String::from("not-found") };

    // 1) @ يربط الرقم المطابق للمجال بالاسم `code`، و `ref` يستعير payload دون نقله
    match pkt {
        Packet { id: code @ 400..=499, ref payload } => {
            println!("client error {code}: {payload}");
        }
        Packet { id, ref payload } => {
            println!("packet {id}: {payload}");
        }
    }

    // 2) `ref mut` لتعديل الحقل في مكانه داخل النمط مع بقاء ملكية `pkt` كاملة
    if let Packet { id: 404, ref mut payload } = pkt {
        payload.push_str("!");
    }

    // 3) تحديث الهيكل الوظيفي (`..pkt` ينقل payload إلى redirected) + أنماط الشرائح
    let redirected = Packet { id: 301, ..pkt };
    println!("redirected={} ({}) | slice={}", redirected.id, redirected.payload, summarize_slice(&[10, 20, 30]));
    // client error 404: not-found
    // redirected=301 (not-found!) | slice=range=10..30
}
```

### خطأ قريب: نقل جزئي (`Partial Move`) عند إهمال `ref`

```rust
struct Packet { id: u16, payload: String }

let pkt = Packet { id: 200, payload: String::from("ok") };
// ❌ النمط `payload` ينقل ملكية String خارج `pkt` (نقل جزئي)
match pkt {
    Packet { id, payload } => println!("{id}: {payload}"),
}
println!("{}", pkt.payload); // خطأ ترجمة E0382: borrow of partially moved value: `pkt`
```

**لماذا يفشل؟** `String` لا يطبّق `Copy`؛ ففكّه بالنمط `Packet { payload, .. }` ينقل ملكيته إلى ذراع `match` ويُتلفه عند نهايته، لذا يرفض المترجم استخدام `pkt.payload` لاحقًا بـ **`E0382`**. استخدم `ref payload` أو طابق على `&pkt`.

---

## تطوّر واجهات البرمجة بأمان مع `#[non_exhaustive]`

شمولية `match` سيف ذو حدّين في المكتبات العامة (`Public Crates`): إذا أضفتَ حالة جديدة إلى `pub enum ApiError` في إصدار ثانوي (`1.1.0`)، فستنكسر كل المشاريع المستهلكة التي تكتب `match err` بلا ذراع افتراضية — ما يفرض كسر التوافق الدلالي (**SemVer Breaking Change**).

تُحلّ هذه المعضلة بالسمة **`#[non_exhaustive]`**:
- **على `pub enum`:** تُلزم المستهلكين **خارج الحزمة (Downstream Crates)** بإضافة ذراع `_ => ...` في كل `match`، مما يسمح لمؤلف المكتبة بإضافة حالات جديدة مستقبلًا دون كسر التوافق.
- **على `pub struct`:** تمنع المستهلك الخارجي من إنشاء الهيكل مباشرةً بالصيغة الحرفية `Config { ... }` أو فكّه دون `..`، مما يسمح بإضافة حقول جديدة مستقبلًا بأمان.
- **ملاحظة مهمة:** داخل الحزمة نفسها يظل `match` شاملًا ليُذكّرك المترجم بحالاتك الجديدة، بينما يُفرض `_` تلقائيًا على كل مستهلك خارجي.

```rust
mod api {
    #[non_exhaustive]
    #[derive(Debug)]
    pub enum ApiError {
        Timeout,
        RateLimited { retry_after_secs: u64 },
        Internal,
    }
}

fn handle(err: &api::ApiError) -> String {
    // في الحزم المستهلكة خارجيًا يُجبرك #[non_exhaustive] على وجود ذراع `_`
    // لاستيعاب أي حالات جديدة (مثل `Internal`) دون كسر التوافق
    match err {
        api::ApiError::Timeout => "أعد المحاولة لاحقًا".into(),
        api::ApiError::RateLimited { retry_after_secs } => format!("انتظر {retry_after_secs}ث"),
        _ => "خطأ جديد غير معروف".into(),
    }
}

fn main() {
    let errs = [
        api::ApiError::Timeout,
        api::ApiError::RateLimited { retry_after_secs: 30 },
        api::ApiError::Internal,
    ];
    for e in &errs {
        println!("{}", handle(e));
    }
    // أعد المحاولة لاحقًا
    // انتظر 30ث
    // خطأ جديد غير معروف
}
```

---

## تمرير الأخطاء بالمعامل `?` والتحويل التلقائي عبر `From`

بدل تكديس `match` المتداخل لفحص كل `Result` أو `Option`، يفكّ المعامل **`?`** قيمة `Ok(v)` / `Some(v)` مباشرةً، أو يُرجع مبكرًا عند `Err(e)` / `None` مع استدعاء **`From::from(e)`** تلقائيًا لتحويل الخطأ الفرعي إلى نوع الخطأ الموحّد للدالة (انظر `enum ConfigError` أدناه):

```rust
use std::num::ParseIntError;

#[derive(Debug, PartialEq)]
enum ConfigError {
    MissingDelimiter,
    BadPort(ParseIntError),
}

impl From<ParseIntError> for ConfigError {
    fn from(err: ParseIntError) -> Self {
        Self::BadPort(err)
    }
}

fn parse_bind_addr(raw: &str) -> Result<(String, u16), ConfigError> {
    let (host, port_str) = raw.split_once(':').ok_or(ConfigError::MissingDelimiter)?;
    let port: u16 = port_str.parse()?; // يحوّل ParseIntError تلقائيًا إلى ConfigError::BadPort عبر From
    Ok((host.to_string(), port))
}

fn main() {
    assert_eq!(parse_bind_addr("127.0.0.1:443"), Ok(("127.0.0.1".into(), 443)));
    assert_eq!(parse_bind_addr("no-port"), Err(ConfigError::MissingDelimiter));
    assert!(matches!(parse_bind_addr("127.0.0.1:abc"), Err(ConfigError::BadPort(_))));
    println!("parsed={:?}", parse_bind_addr("localhost:8080").unwrap());
    // parsed=("localhost", 8080)
}
```

- يعمل `?` أيضًا داخل دوال تُعيد `Option<T>` (للخروج المبكر عند `None`)، وحتى داخل `fn main() -> Result<(), Box<dyn std::error::Error>>` لكتابة أدوات CLI نظيفة بلا `.unwrap()`.

---

## مقارنة: `match` مقابل `if let` مقابل `let...else` مقابل `matches!`

| الأداة | متى تختارها؟ | ميزة رئيسية |
| --- | --- | --- |
| **`match`** | عند معالجة كل حالات `enum` أو قيم متعددة | يفحص الشمولية وقت الترجمة |
| **`if let`** | عندما يهمّك نمط واحد فقط وتتجاهل الباقي | مختصر بدل ذراع `_ => ()` |
| **`let ... else`** | فك نمط إجباري أو خروج مبكر (`return`/`break`) | يبقي الكود مسطحًا دون تداخل |
| **`matches!(expr, pat)`** | اختبار منطقي سريع يعيد `bool` (يدعم Match Guards) | أنظف من `match` طويل داخل `assert!` و `.filter(...)` (مثل `matches!(ev, AuthEvent::Token { scope: "admin", .. })`) |

- **مستقبلات الدوال في `impl`:** `&self` للقراءة، `&mut self` للتعديل، `self` لاستهلاك القيمة وتحويلها (كما في `into_host`).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ADTs أقوى من الوراثة في نمذجة النطاق؟** بدل وضع حقلين متعارضين `token: Option<String>` و `revoked_reason: Option<String>` داخل `struct` واحد، يفرض `enum` أن تكون القيمة في **حالة واحدة فقط** صالحة في كل لحظة، كما يستغل تحسين الفجوات (`Niche Optimization`) لتخزين الحالات الفارغة بـ 0 بايت إضافية متى ما وُجدت قيم غير صالحة في النوع الداخلي.
- **متى يتوقف `enum` عن كونه الخيار المثالي؟** عندما تحتاج مجموعة حالات **مفتوحة** يستطيع مستخدم خارجي توسيعها بأنواعه الخاصة دون تعديل التعداد الأصلي؛ هنا ينتقل التصميم إلى السمات (`Traits` / `dyn Trait` في الدرس 2.3ب).

## خطأ شائع

> **الخطأ:** وضع `_ => ...` كحالة افتراضية في كل `match` على `enum` داخلي خاص بمشروعك، أو ترك حالة ضخمة غير مغلفة بـ `Box<T>` داخل `enum` يُنسخ بكثرة.
> **التصحيح:** تجنّب `_` على تعدادات نطاقك الداخلي كي يكتشف المترجم الحالات المنسية (واحصر `_` في تعدادات المكتبات الموسومة بـ `#[non_exhaustive]`)؛ وغلّف الحالات النادرة الضخمة بـ `Box<T>` لإبقاء حجم التعداد صغيرًا وصديقًا للكاش.

## توقّع النتيجة

ماذا يطبع هذا الكود؟
```rust
fn classify(port: u16) -> &'static str {
    match port {
        0 => "غير صالح",
        p if p < 1024 => "محجوز للنظام",
        443 | 8443 => "HTTPS",
        _ => "مخصص",
    }
}
println!("{}", classify(443));
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`محجوز للنظام`** وليس `HTTPS`! لأن `match` يختبر الأذرع **بالترتيب من الأعلى للأسفل**، والرقم `443` يحقق الشرط `p if p < 1024` أولًا. ضع الحالات الأخصّ دائمًا قبل الشروط الأعمّ.
</details>

## تحدي

عرّف تعدادًا `Command { Ping, Set { key: String, value: i32 }, Quit }` واكتب دالة `execute(cmd: &Command) -> String` تستخدم `match` لإرجاع وصف كل أمر، واستخدم `let Command::Set { value, .. } = &cmd else { return; };` في `main` لاستخراج القيمة وطباعتها.
<details>
<summary>الحل المقترح</summary>

```rust
enum Command { Ping, Set { key: String, value: i32 }, Quit }

fn execute(cmd: &Command) -> String {
    match cmd {
        Command::Ping => "PONG".into(),
        Command::Set { key, value } => format!("SET {key}={value}"),
        Command::Quit => "BYE".into(),
    }
}

fn main() {
    let cmd = Command::Set { key: "ttl".into(), value: 60 };
    for c in [&Command::Ping, &cmd, &Command::Quit] { println!("{}", execute(c)); }
    let Command::Set { value, .. } = &cmd else { return; };
    println!("value={value}");
    // PONG
    // SET ttl=60
    // BYE
    // value=60
}
```
</details>

---

- `struct` يجمع الحقول معًا (AND)، و `enum` يفرض حالة واحدة حصرية (OR) — معًا يبنيان نموذج نطاق دقيقًا بلا حالات متناقضة.
- تحسين الفجوات (`Niche Optimization`) يجعل `Option<NonZeroU64>` و `Option<&T>` بحجم 8 بايت فقط؛ واستخدم `Box<T>` لكسر الحجم اللانهائي في التعدادات التكرارية (`E0072`) وتقليص الحالات الضخمة.
- استخدم `ref`/`ref mut` لمنع النقل الجزئي، و`@` لربط القيمة مع فحص نمطها، والمعامل `?` مع `From` لتمرير الأخطاء بوضوح، و`#[non_exhaustive]` لتطور المكتبات دون كسر SemVer؛ وطبّقها في [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 5–6, 19)](https://doc.rust-lang.org/book/)، [The Rust Reference — Type Layout & Attributes](https://doc.rust-lang.org/reference/type-layout.html)، [Effective Rust](https://effective-rust.com/) | **السابق:** [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](../level-01-foundations/08-lifetime-variance.md) | **التالي:** [2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](02-typestate-and-invariants.md) | **الدليل:** [دليل المستوى](./README.md)
