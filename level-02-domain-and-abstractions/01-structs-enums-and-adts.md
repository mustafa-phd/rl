# 2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs & Pattern Matching)

تجمع Rust بين **الأنواع الجُدائية (`Product Types` — `struct`)** التي تحمل كل الحقول معًا، و**الأنواع المجموعية (`Sum Types` — `enum`)** التي تمثّل حالة واحدة بالضبط من عدة احتمالات تحمل بيانات مختلفة، مع **مطابقة شاملة (`match`)** يجبرك المترجم فيها على تغطية كل حالة، وتخطيط ذاكرة مضغوط يستغل **تحسين الفجوات (`Niche Optimization`)** لإلغاء وسم التعداد عند الإمكان.

**خريطة الدرس:** نبدأ ببناء الهياكل (`struct` المسمّاة والصفّية `Tuple Structs`) وماكرو **`format!`** ودوال `impl` (`&self` مقابل `self`)، ثم التعدادات (`enum`) والمطابقة الشاملة وحارسها (`Match Guard`) و**مثال عملي** جامع، ثم **تخطيط الذاكرة والحشو** و**تحسين الفجوات (`Niche Optimization`)**، ثم روابط الأنماط (`ref` / `@`) وتحديث الهياكل و`#[non_exhaustive]`، وأخيرًا **تمرير الأخطاء بـ `?`**.

## 1. بناء الهيكل (`struct`): الحقول المسمّاة والهياكل الصفّية (`Tuple Structs`)

عندما تحتاج إلى تمثيل كيان يتكوّن من عدة بيانات متلازمة — مثل نقطة اتصال شبكية تجمع عنوان الخادم `host` ورقم المنفذ `port` — يجمع الهيكل **`struct`** (نوع جُدائي: *AND*) هذه الحقول تحت اسم نوع واحد واضح بدل تمرير متغيرات متفرقة.

ننشئ نسخة من الهيكل بذكر اسم كل حقل وقيمته، ونقرأ الحقول بالنقطة (`ep.host` و `ep.port`):

```rust
struct Endpoint { host: String, port: u16 }

let ep = Endpoint { host: String::from("127.0.0.1"), port: 443 };
println!("{}:{}", ep.host, ep.port);
// 127.0.0.1:443
```

وأحيانًا تريد إعطاء **اسم نوع مستقل** لقيمة واحدة أو بضع قيم دون الحاجة إلى تسمية كل حقل (مثل تمييز رقم منفذ `Port` عن أي `u16` عادي كي لا تختلط المعاني). هنا نستخدم **الهيكل الصفي (`Tuple Struct`)** مثل `struct Port(u16);`: يُبنى باستدعاء اسمه مع القيم بين قوسين، وتُقرأ حقوله بالفهرسة النقطية **`.0` و `.1`** تمامًا مثل الصفوف (`Tuples`) التي درسناها في المستوى الأول:

```rust
struct Port(u16);

let https = Port(443);
println!("port={}", https.0);
// port=443
```

## 2. ماكرو `format!` وبناء الدوال داخل `impl` (`Self`، `&self`، و `self`)

قبل كتابة دوال تُعيد نصوصًا منسّقة، تعرّف على ماكرو **`format!`**: يعمل تمامًا مثل `println!` بالصيغة نفسها (`"{}:{}"` أو `"{x}"`)، لكنه بدل الطباعة على الشاشة **يُعيد نصًا مملوكًا من النوع `String`** يمكنك حفظه أو إرجاعه من دالة:

```rust
let host = "127.0.0.1";
let port = 443u16;
let addr: String = format!("{host}:{port}");
println!("{addr}");
// 127.0.0.1:443
```

لربط الدوال بهيكل `Endpoint`، نضعها داخل كتلة **`impl Endpoint`**. تشير **`Self`** داخل `impl` إلى النوع نفسه (`Endpoint`)، وكتابة `port` تختصر `port: port`، بينما تنشئ **`String::from(host)`** نصًا مملوكًا من الشريحة `&str`. أما الفرق بين **`&self`** و **`self`** فحاسم في الملكية:
- **`&self` (استعارة للقراءة):** تقرأ الدالة الحقول وتُبقي النسخة صالحة للاستخدام بعدها.
- **`self` (استهلاك الملكية):** تنقل الدالة ملكية الهيكل كاملًا لتُخرج حقله دون نسخ، ويُبطَل المتغير الأصلي بعدها.

```rust
struct Endpoint { host: String, port: u16 }

impl Endpoint {
    fn new(host: &str, port: u16) -> Self { Self { host: String::from(host), port } }
    fn describe(&self) -> String { format!("{}:{}", self.host, self.port) }
    fn into_host(self) -> String { self.host }
}

let ep = Endpoint::new("127.0.0.1", 443);
println!("{} -> {}", ep.describe(), ep.into_host());
// 127.0.0.1:443 -> 127.0.0.1
```

## 3. التعدادات (`enum`)، المطابقة الشاملة، وحارس المطابقة (`Match Guard`)

التعداد **`enum`** (نوع مجموعي: *OR*) يمثّل **حالة واحدة بالضبط** من عدة احتمالات، ويمكن لكل متغيّر أن يحمل شكله الخاص: حالة وحدة بلا بيانات (`Anonymous`)، حالة هيكلية بحقول مسمّاة (`Token { user_id, scope }`)، أو حالة صفّية (`Revoked(u64)`).

عند تفريغ `ev: &AuthEvent` عبر **`match`**، يمكنك إضافة **حارس مطابقة (`Match Guard`)** مثل `if *scope == "admin"` (حيث يفكّ `*scope` طبقة المرجع لأن `ev` مرجع)، وإذا فشل الشرط ينتقل التنفيذ إلى الذراع التالي:

```rust
enum AuthEvent { Anonymous, Token { user_id: u64, scope: &'static str }, Revoked(u64) }

fn audit(ev: &AuthEvent) -> String {
    match ev {
        AuthEvent::Anonymous => String::from("زائر"),
        AuthEvent::Token { user_id, scope } if *scope == "admin" => format!("مشرف #{user_id}"),
        AuthEvent::Token { user_id, scope } => format!("مستخدم #{user_id} ({scope})"),
        AuthEvent::Revoked(id) => format!("موقوف #{id}"),
    }
}

assert_eq!(audit(&AuthEvent::Token { user_id: 7, scope: "admin" }), "مشرف #7");
println!("{} | {}", audit(&AuthEvent::Anonymous), audit(&AuthEvent::Revoked(9)));
// زائر | موقوف #9
```

### خطأ قريب (Near-Miss): نسيان حالة في `match`

جرّب حذف ذراع واحدة من `match` على `enum`، وانظر كيف يوقفك المترجم قبل تشغيل البرنامج:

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

**لماذا يفشل؟** `match` في Rust **شامل إجباريًا (`Exhaustive`)**؛ عند إضافة حالة جديدة إلى `enum` لاحقًا، يكشف لك المترجم فورًا كل مكان نسيت تحديثه بالخطأ **`E0004`**.

## مثال عملي: دمج `Endpoint` و `AuthEvent` في سجل تدقيق واحد

بعد بناء الهيكل والتعداد والمطابقة وحارسها على حدة، نجمعها معًا لطباعة نقطة الاتصال مع سلسلة أحداث المصادقة:

```rust
struct Endpoint { host: String, port: u16 }
impl Endpoint {
    fn new(host: &str, port: u16) -> Self { Self { host: String::from(host), port } }
    fn describe(&self) -> String { format!("{}:{}", self.host, self.port) }
    fn into_host(self) -> String { self.host }
}

enum AuthEvent { Anonymous, Token { user_id: u64, scope: &'static str }, Revoked(u64) }
fn audit(ev: &AuthEvent) -> String {
    match ev {
        AuthEvent::Anonymous => String::from("زائر"),
        AuthEvent::Token { user_id, scope } if *scope == "admin" => format!("مشرف #{user_id}"),
        AuthEvent::Token { user_id, scope } => format!("مستخدم #{user_id} ({scope})"),
        AuthEvent::Revoked(id) => format!("موقوف #{id}"),
    }
}

let ep = Endpoint::new("127.0.0.1", 443);
println!("{} -> host={}", ep.describe(), ep.into_host());
// 127.0.0.1:443 -> host=127.0.0.1
let events = [
    AuthEvent::Anonymous,
    AuthEvent::Token { user_id: 7, scope: "admin" },
    AuthEvent::Revoked(9),
];
for ev in events {
    println!("{}", audit(&ev));
    // زائر
    // مشرف #7
    // موقوف #9
}
```

---

## تخطيط الذاكرة، تحسين الفجوات (`Niche Optimization`)، وحشو الهياكل

### 1. تحسين الفجوات وإلغاء الوسم (`Discriminant Elision`)

في الأصل، يشغل `enum` في الذاكرة حجم **أكبر حالة + وسم التمييز (`Discriminant`) + الحشو (`Padding`)** لمواءمة المحاذاة (`Alignment`). لذلك فإن `Option<u64>` يشغل **16 بايت** على معماريات 64-بت (8 بايت للـ `u64` + 1 بايت للوسم + 7 بايت حشو؛ بينما قد يصبح 12 بايت على معماريات 32-بت)؛ لأن جميع أنماط البتات `2^64` صالحة كقيم لـ `u64`.

لكن إذا امتلك النوع الداخلي **نمط بتات غير صالح (`Niche`)** — مثل القيمة `0` في المراجع غير الفارغة (`&T`) والأعداد غير الصفرية (`NonZeroU64`, `NonZeroUsize`) أو القيم `2..=255` في `bool` — يُخزّن مترجم Rust حالة `None` داخل تلك الفجوة مباشرةً **ويلغي بايت الوسم بالكامل (0 بايت إضافية)** (وينطبق المبدأ نفسه على المؤشرات الذكية التي سندرسها في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md)).

ويعمل هذا التحسين عبر **عدة مستويات متداخلة**؛ فيظل **`Option<Option<bool>>`** بحجم **1 بايت فقط**. لكن **قيم الوسم الخام غير مضمونة (`Unspecified`)** بين إصدارات المترجم (تجريبيًا على `rustc 1.100.1`: `Some(Some(false))=0`، `Some(Some(true))=1`، `Some(None)=2`، و`None=255`). لذا لا تعتمد على البايتات الخام بـ `transmute` دون `#[repr(u8)]`؛ الضمان المستقر هو `size_of` فقط:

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

لاحظ في المقطع التالي كيف يثبت `size_of` إلغاء الوسم على `NonZeroU64` والمراجع وحتى `Option<Option<bool>>`:

```rust
use std::mem::size_of;
use std::num::{NonZeroU64, NonZeroUsize};

assert_eq!(size_of::<Option<u64>>(), 16);
assert_eq!(size_of::<Option<NonZeroU64>>(), 8);
assert_eq!(size_of::<Option<NonZeroUsize>>(), size_of::<usize>());
assert_eq!(size_of::<Option<&u64>>(), size_of::<usize>());
assert_eq!(size_of::<Option<Option<bool>>>(), 1);
println!("niche ok: Option<NonZeroU64>={}B", size_of::<Option<NonZeroU64>>());
// niche ok: Option<NonZeroU64>=8B
```

### 2. حشو الهياكل (`#[repr(Rust)]` مقابل `#[repr(C)]`) وتمثيل الوسم (`#[repr(u8)]`)

يعيد `rustc` تلقائيًا في **`#[repr(Rust)]`** ترتيب حقول الهياكل لتقليل بايتات الحشو، بينما يُجبر **`#[repr(C)]`** المترجم على إبقاء ترتيب الحقول كما كُتبت (ضروري لحدود FFI). فلهيكل حقوله `(u8, u64, u8)`:
- بـ **`#[repr(Rust)]`** يعيد المترجم ترتيبها إلى `(u64, u8, u8)` ← **16 بايت** فقط (8 + 1 + 1 + 6 حشو).
- بـ **`#[repr(C)]`** تبقى بالترتيب `(u8, 7B pad, u64, u8, 7B pad)` ← **24 بايت**!
- أما للتعدادات الخالية من البيانات (رموز البروتوكولات السلكية)، فيفرض **`#[repr(u8)]`** حجم بايت واحد بالضبط للوسم مع قيم صريحة:

```rust
use std::mem::size_of;

struct RustLayout { a: u8, b: u64, c: u8 }
#[repr(C)]
struct CLayout { a: u8, b: u64, c: u8 }
#[repr(u8)]
enum WireStatus { Ok = 0, Denied = 1 }

let r = RustLayout { a: 1, b: 2, c: 3 };
let c = CLayout { a: 1, b: 2, c: 3 };
assert_eq!((r.a, r.b, r.c), (c.a, c.b, c.c));
assert_eq!(
    (size_of::<RustLayout>(), size_of::<CLayout>(), size_of::<WireStatus>()),
    (16, 24, 1),
);
assert_eq!((WireStatus::Ok as u8, WireStatus::Denied as u8), (0, 1));
println!("Rust={}B vs C={}B", size_of::<RustLayout>(), size_of::<CLayout>());
// Rust=16B vs C=24B
```

### 3. قيد الحجم الثابت وقت الترجمة (`E0072`) والحالات الضخمة في `enum`

لأن كل `enum` يُحجز على المكدس بحجم أكبر حالة فيه، تبرز حالتان هندسيتان مهمتان:
- **الحالة النادرة الضخمة:** إذا جمع `enum` بين حالة صغيرة (`Ping(u8)`) وحالة نادرة ضخمة (`Payload([u8; 256])`)، فستدفع **كل قيمة** من التعداد 257 بايت على المكدس مما يُضعف محلية الكاش (`Cache Locality`).
- **التعداد التكراري المباشر (`Recursive ADT`):** إذا احتوى `enum` نفسه مباشرةً (مثل شجرة تعبير `Expr::Add(Expr, Expr)`), ينتج حجم لا نهائي وقت الترجمة فيرفضه `rustc` بالخطأ **`E0072`**.

### خطأ قريب: تعداد تكراري بلا توجيه غير مباشر (`E0072`)

عندما يحتوي التعداد قيمة من نوعه مباشرةً دون مؤشر ثابت الحجم، يعجز المترجم عن حساب حجمه على المكدس ويرفض التعريف فورًا:

```rust
// ❌ نوع تكراري بحجم لا نهائي وقت الترجمة
enum BadExpr {
    Val(i32),
    Add(BadExpr, BadExpr), // خطأ ترجمة E0072: recursive type `BadExpr` has infinite size
}
let _ = BadExpr::Val(1);
```

**لماذا يفشل وما الحل؟** يحتاج المترجم إلى معرفة الحجم الدقيق لكل نوع بالبايت وقت الترجمة لحجزه على المكدس. وسنتعلّم في [الدرس 2.4 (المؤشرات الذكية)](04-smart-pointers-and-interior-mutability.md) كيف نكسر اللانهاية ونقلّص الحالات الضخمة بتخزين الابن أو المخزن المؤقت خلف مؤشر مالك ثابت الحجم على الكومة (`Heap`).

---

## روابط الأنماط المتقدمة: `ref` / `ref mut`، `@`، أنماط الشرائح، وتحديث الهياكل

عند مطابقة قيمة مملوكة (`match packet`)، ينقل النمط الافتراضي ملكية الحقول غير الـ `Copy` (مثل `String`) إلى متغير الذراع — ما يُسبّب **نقلًا جزئيًا (`Partial Move`)** يمنعك من استخدام الهيكل الأصلي بعدها.

- **`ref` و `ref mut`:** بدل نقل الحقل من الهيكل، تنشئان مرجعًا (`&T` أو `&mut T`) إلى الحقل في مكانه مع إبقاء الملكية سليمة.
- **رابط `@` (`name @ pattern`):** يتحقق من نمط فرعي (مثل مجال `400..=499`) **ويربط القيمة المطابقة باسم متغير في الوقت نفسه**:

```rust
struct Packet { id: u16, payload: String }

let mut pkt = Packet { id: 404, payload: String::from("not-found") };
match pkt {
    Packet { id: code @ 400..=499, ref payload } => {
        println!("client {code}: {payload}");
        // client 404: not-found
    }
    Packet { id, ref payload } => println!("ok {id}: {payload}"),
}
if let Packet { id: 404, ref mut payload } = pkt { payload.push_str("!"); }
println!("updated={}", pkt.payload);
// updated=not-found!
```

وبالمثل، تتيح **أنماط الشرائح (`Slice Patterns`)** تفكيك الشرائح بلا فهرسة يدوية (`[]`، `[only]`، `[first, .., last]`)، بينما يبني **تحديث الهياكل الوظيفي (`..base`)** نسخة معدّلة مع نقل بقية الحقول غير الـ `Copy` من `base`:

```rust
struct Packet { id: u16, payload: String }

fn summarize(nums: &[u8]) -> String {
    match nums {
        [] => String::from("empty"),
        [only] => format!("single={only}"),
        [first, .., last] => format!("range={first}..{last}"),
    }
}

let base = Packet { id: 404, payload: String::from("not-found!") };
let redirected = Packet { id: 301, ..base }; // ينقل payload من base
println!("{} ({}) | {}", redirected.id, redirected.payload, summarize(&[10, 20, 30]));
// 301 (not-found!) | range=10..30
```

### خطأ قريب: نقل جزئي (`Partial Move`) عند إهمال `ref`

تفكيك حقل غير `Copy` مثل `String` داخل `match` بالاسم المباشر ينقل ملكيته خارج الهيكل، مما يجعل استخدام الحقل الأصلي لاحقًا غير صالح:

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
- **على `pub enum`:** تُلزم المستهلكين **خارج الحزمة (`Downstream Crates`)** بإضافة ذراع `_ => ...` في كل `match`، مما يسمح لمؤلف المكتبة بإضافة حالات جديدة مستقبلًا دون كسر التوافق.
- **على `pub struct`:** تمنع المستهلك الخارجي من إنشاء الهيكل مباشرةً بالصيغة الحرفية `Config { ... }` أو فكّه دون `..`، مما يسمح بإضافة حقول جديدة مستقبلًا بأمان.
- **ملاحظة مهمة:** داخل الحزمة نفسها يظل `match` شاملًا ليُذكّرك المترجم بحالاتك الجديدة، بينما يُفرض `_` تلقائيًا على كل مستهلك خارجي.

```rust
mod api {
    #[non_exhaustive]
    pub enum ApiError { Timeout, RateLimited { retry_after_secs: u64 }, Internal }
}

fn handle(err: &api::ApiError) -> String {
    match err {
        api::ApiError::Timeout => String::from("أعد المحاولة لاحقًا"),
        api::ApiError::RateLimited { retry_after_secs } => format!("انتظر {retry_after_secs}ث"),
        // إلزامية للمستهلكين الخارجيين بفضل #[non_exhaustive]
        _ => String::from("خطأ جديد غير معروف"),
    }
}

assert_eq!(handle(&api::ApiError::Timeout), "أعد المحاولة لاحقًا");
let rate_msg = handle(&api::ApiError::RateLimited { retry_after_secs: 30 });
println!("{rate_msg} | {}", handle(&api::ApiError::Internal));
// انتظر 30ث | خطأ جديد غير معروف
```

---

## تمرير الأخطاء بالمعامل `?` مع `Result` و `Option`

بدل تكديس كتل `match` المتداخلة لفحص كل `Result` أو `Option`، يفكّ المعامل **`?`** قيمة `Ok(v)` (أو `Some(v)`) مباشرةً ويُكمل التنفيذ، أو يُرجع `Err(e)` (أو `None`) **مبكرًا من الدالة** إذا فشل التعبير.

في المثال التالي نعرّف تعداد خطأ ملموسًا `ConfigError` بحالتين ودالة وصف عادية داخل `impl ConfigError`. لاحظ كيف تحوّل `.ok_or(ConfigError::MissingDelimiter)?` قيمة `Option` إلى `Result` وتخرج مبكرًا عند غياب النقطتين `:`، وكيف نعيد `Err(ConfigError::BadPort)` عند فشل تحليل رقم المنفذ:

```rust
enum ConfigError { MissingDelimiter, BadPort }

impl ConfigError {
    fn describe(&self) -> &'static str {
        match self {
            Self::MissingDelimiter => "missing ':' delimiter",
            Self::BadPort => "invalid u16 port",
        }
    }
}

fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    match raw.parse::<u16>() {
        Ok(port) => Ok(port),
        Err(_) => Err(ConfigError::BadPort),
    }
}

fn parse_bind_addr(raw: &str) -> Result<(String, u16), ConfigError> {
    let (host, port_str) = raw.split_once(':').ok_or(ConfigError::MissingDelimiter)?;
    let port = parse_port(port_str)?;
    Ok((String::from(host), port))
}

match parse_bind_addr("localhost:8080") {
    Ok((host, port)) => {
        println!("parsed={host}:{port}");
        // parsed=localhost:8080
    }
    Err(e) => println!("err={}", e.describe()),
}
if let Err(e) = parse_bind_addr("no-port") {
    println!("err={}", e.describe());
    // err=missing ':' delimiter
}
```

- يعمل `?` أيضًا داخل دوال تُعيد `Option<T>` للخروج المبكر عند `None`.
- **جسر إلى الدرس التالي:** لاحظ أننا كتبنا دالة `parse_port` يدويًا لتحويل خطأ `parse::<u16>()` إلى `ConfigError::BadPort`. في [الدرس 2.2 (التعميم وقيود السمات)](02-generics-and-trait-bounds.md)، بعد تعلّم السمات (`Traits`) وسمة **`From`**، سيتولّى المعامل `?` هذا التحويل تلقائيًا دون دالة وسيطة!

---

## مقارنة: `match` مقابل `if let` مقابل `let...else` مقابل `matches!`

| الأداة | متى تختارها؟ | ميزة رئيسية |
| --- | --- | --- |
| **`match`** | عند معالجة كل حالات `enum` أو قيم متعددة | يفحص الشمولية وقت الترجمة |
| **`if let`** | عندما يهمّك نمط واحد فقط وتتجاهل الباقي | مختصر بدل ذراع `_ => ()` |
| **`let ... else`** | فك نمط إجباري أو خروج مبكر (`return`/`break`) | يبقي الكود مسطحًا دون تداخل |
| **`matches!(expr, pat)`** | اختبار منطقي سريع يعيد `bool` (يدعم Match Guards) | أنظف من `match` طويل داخل `assert!` والشروط |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ADTs أقوى من الوراثة في نمذجة النطاق؟** بدل وضع حقلين متعارضين `token: Option<String>` و `revoked_reason: Option<String>` داخل `struct` واحد، يفرض `enum` أن تكون القيمة في **حالة واحدة فقط** صالحة في كل لحظة، كما يستغل تحسين الفجوات (`Niche Optimization`) لتخزين الحالات الفارغة بـ 0 بايت إضافية.
- **متى يتوقف `enum` عن كونه الخيار المثالي؟** عندما تحتاج مجموعة حالات **مفتوحة** يستطيع مستخدم خارجي توسيعها بأنواعه الخاصة دون تعديل التعداد الأصلي؛ هنا ينتقل التصميم إلى السمات (`Traits` في [الدرس 2.2](02-generics-and-trait-bounds.md) وكائنات السمات في [الدرس 2.3](03-associated-types-and-trait-objects.md)).

## خطأ شائع

> **الخطأ:** وضع `_ => ...` كحالة افتراضية في كل `match` على `enum` داخلي خاص بمشروعك، أو نسيان `ref` عند تفكيك هيكل مملوك يحتوي حقول `String`.
> **التصحيح:** تجنّب `_` على تعدادات نطاقك الداخلي كي يكتشف المترجم الحالات المنسية فورًا (`E0004`)، واحصر `_` في تعدادات المكتبات الموسومة بـ `#[non_exhaustive]`؛ واستخدم `ref` أو طابق على `&pkt` لتجنّب النقل الجزئي (`E0382`).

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

عرّف تعدادًا `Command { Ping, Set { key: String, value: i32 }, Quit }` واكتب دالة `execute(cmd: &Command) -> String` تستخدم `match` لإرجاع وصف كل أمر، واستخدم `let Command::Set { value, .. } = &cmd else { return; };` لاستخراج القيمة وطباعتها.

<details>
<summary>الحل المقترح</summary>

```rust
enum Command { Ping, Set { key: String, value: i32 }, Quit }

fn execute(cmd: &Command) -> String {
    match cmd {
        Command::Ping => String::from("PONG"),
        Command::Set { key, value } => format!("SET {key}={value}"),
        Command::Quit => String::from("BYE"),
    }
}

let cmd = Command::Set { key: String::from("ttl"), value: 60 };
for c in [&Command::Ping, &cmd, &Command::Quit] {
    println!("{}", execute(c));
    // PONG
    // SET ttl=60
    // BYE
}
let Command::Set { value, .. } = &cmd else { return; };
println!("value={value}");
// value=60
```
</details>

---

- `struct` يجمع الحقول معًا (AND)، و `enum` يفرض حالة واحدة حصرية (OR) — معًا يبنيان نموذج نطاق دقيقًا بلا حالات متناقضة؛ وماكرو `format!` يبني نصوص `String` مملوكة بصيغة `println!` نفسها.
- تحسين الفجوات (`Niche Optimization`) يجعل `Option<NonZeroU64>` و `Option<&T>` بحجم 8 بايت فقط؛ والأنواع التكرارية المباشرة ترفضها Rust بـ `E0072` (وسنحلّها بالمؤشرات الذكية في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md)).
- استخدم `ref`/`ref mut` لمنع النقل الجزئي، و`@` لربط القيمة مع فحص نمطها، والمعامل `?` لتمرير أخطاء `Result`/`Option` بوضوح، و`#[non_exhaustive]` لتطور المكتبات دون كسر SemVer؛ وطبّقها في [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 5–6, 19)](https://doc.rust-lang.org/book/)، [The Rust Reference — Type Layout & Attributes](https://doc.rust-lang.org/reference/type-layout.html)، [Effective Rust](https://effective-rust.com/) | **السابق:** [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](../level-01-foundations/08-lifetime-variance.md) | **التالي:** [2.2 التعميم، قيود السمات، والعموميات الثابتة](02-generics-and-trait-bounds.md) | **الدليل:** [دليل المستوى](./README.md)
