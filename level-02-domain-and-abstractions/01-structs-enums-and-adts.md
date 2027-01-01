# 2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs & Pattern Matching)

في كثير من البرامج نحتاج إلى تمثيل شيئين أساسيين: بيانات تجتمع حقولها معًا دائمًا (مثل عنوان خادم ورقم منفذه)، أو حالة واحدة بالضبط من عدة احتمالات (مثل زائر أو مستخدم مسجّل أو حساب موقوف). في Rust، يبني الهيكل **`struct`** البيانات المجتمعة، ويبني التعداد **`enum`** الحالات المتبادلة، وتجبرك **`match`** على تغطية كل حالة دون نسيان.

**خريطة الدرس:** نبدأ ببناء الهياكل (`struct` المسمّاة والصفّية `Tuple Structs`) وماكرو **`format!`** ودوال `impl` (`&self` مقابل `self`)، ثم التعدادات (`enum`) والمطابقة الشاملة وحارسها (`Match Guard`) و **مثال عملي** جامع، ثم روابط الأنماط (`ref` / `@`) وتحديث الهياكل و `#[non_exhaustive]`، ثم تمرير الأخطاء بـ **`?`**، ونختم بقسم متقدم اختياري حول تخطيط الذاكرة وتحسين الفجوات.

## 1. بناء الهيكل (`struct`): الحقول المسمّاة والهياكل الصفّية (`Tuple Structs`)

**المشكلة في جملة:** كيف تجمع عدة بيانات متلازمة في كيان واحد بدل تمرير متغيرات متفرقة يسهل الخلط بينها؟

**تشبيه حسي واضح:** فكّر في الهيكل **`struct`** مثل بطاقة هوية رسمية تحتوي على حقول ثابتة يجب وجودها معًا في كل بطاقة: الاسم والرقم وتاريخ الانتهاء.

**كود قصير:** ننشئ هيكل `Endpoint` بحقول مسمّاة، وهيكلًا صفيًا `Port(u16)` لإعطاء رقم المنفذ نوعًا مستقلًا:

```rust
struct Endpoint {
    host: String,
    port: u16,
}
struct Port(u16);

let ep = Endpoint { host: String::from("127.0.0.1"), port: 443 };
let https = Port(443);
println!("{}:{} | port={}", ep.host, ep.port, https.0);
// 127.0.0.1:443 | port=443
```

يجمع الهيكل `Endpoint` الحقلين معًا (`Product Type` — الحقل الأول **و** الثاني) وتُقرأ حقوله بالنقطة (`ep.host` و`ep.port`)، بينما يمنح الهيكل الصفي `Port(u16)` رقم المنفذ نوعًا مستقلًا يمنع خلطه بأي `u16` عادي وتُقرأ قيمته بـ **`.0`**.

## 2. بناء النصوص المملوكة عبر ماكرو `format!`

**المشكلة في جملة:** يطبع `println!` النص إلى الشاشة فورًا ولا يُعيده؛ فكيف نبني `String` منسّقًا من عدة قيم لنخزّنه أو نعيده من دالة؟

**تشبيه حسي واضح:** يعمل **`format!`** بنفس صيغة `println!` تمامًا، لكنه بدل الطباعة على الشاشة يضع النص الناتج داخل ظرف `String` مملوك يُسلّمه لك لتستخدمه حيث تشاء.

```rust
let host = "127.0.0.1";
let port: u16 = 443;
let addr = format!("{host}:{port}");
println!("addr={addr}");
// addr=127.0.0.1:443
```

يدمج `format!("{host}:{port}")` النص والرقم داخل `String` جديدة مملوكة دون استهلاك `host` أو `port`، فتستطيع تخزين `addr` أو طباعتها أو إرجاعها من أي دالة لاحقًا.

## 3. بناء الدوال داخل `impl` (`Self`، `&self`، و `self`)

**المشكلة في جملة:** كيف تربط السلوك بالهيكل، ومتى تقرأ بياناته دون أن تستهلكه؟

**تشبيه حسي واضح:** **`&self`** مثل موظف يقرأ بطاقتك ويعيدها إليك، أما **`self`** فمثل تسليم البطاقة نهائيًا لإتلافها واستخراج شريحتها.

**كود قصير:** تربط كتلة **`impl`** الدوال بالهيكل وتستخدم `format!` التي تعلّمناها للتو لإرجاع وصف النص المنسّق:

```rust
struct Endpoint {
    host: String,
    port: u16,
}
impl Endpoint {
    fn new(host: &str, port: u16) -> Self {
        Self { host: String::from(host), port }
    }
    fn describe(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}
let ep = Endpoint::new("127.0.0.1", 443);
println!("{}", ep.describe());
// 127.0.0.1:443
```

تبني الدالة المرتبطة `Endpoint::new` قيمةً جديدةً بتحويل `host` إلى `String` مملوكة، بينما تستعير `describe(&self)` الحقول للقراءة فقط دون استهلاك الكائن وتعيد النص المنسّق.

أما إذا أردتَ نقل ملكية حقل من الكائن وإغلاقه نهائيًا، فاستخدم `self` بالقيمة كما في `into_host`:

```rust
struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    fn into_host(self) -> String {
        let _ = self.port;
        self.host
    }
}

let ep = Endpoint { host: String::from("127.0.0.1"), port: 443 };
println!("host={}", ep.into_host());
// host=127.0.0.1
```

تستهلك `into_host(self)` ملكية `Endpoint` بالقيمة لتُخرج `self.host` دون نسخ مع تجاهل `self.port` صراحةً، وبعد الاستدعاء يُبطَل `ep` نهائيًا وتُطبع النتيجة `host=127.0.0.1`.

## 4. التعدادات (`enum`)، المطابقة الشاملة، وحارس المطابقة (`Match Guard`)

**المشكلة في جملة:** كيف تمثّل قيمة تكون في حالة واحدة فقط من عدة حالات، لكل حالة منها بياناتها الخاصة؟

**تشبيه حسي واضح:** فكّر في التعداد **`enum`** مثل إشارة مرور أو تذكرة دخول: إما أنك زائر بلا تذكرة، أو حامل تذكرة برقم وصلاحية، أو حساب موقوف — يستحيل أن تكون حالتين معًا في اللحظة نفسها.

**كود قصير:** يجمع `enum` الحالات المتبادلة (`Sum Types` — حالة **أو** أخرى)، ويضيف حارس المطابقة (`if *scope == "admin"`) شرطًا إضافيًا:

```rust
enum AuthEvent {
    Anonymous,
    Token { user_id: u64, scope: &'static str },
    Revoked(u64),
}
fn audit(ev: &AuthEvent) -> String {
    match ev {
        AuthEvent::Anonymous => String::from("زائر"),
        AuthEvent::Token { user_id, scope } if *scope == "admin" => format!("مشرف #{user_id}"),
        AuthEvent::Token { user_id, scope } => format!("مستخدم #{user_id} ({scope})"),
        AuthEvent::Revoked(id) => format!("موقوف #{id}"),
    }
}
let _ = (audit(&AuthEvent::Anonymous), audit(&AuthEvent::Revoked(9)));
println!("{}", audit(&AuthEvent::Token { user_id: 7, scope: "admin" })); // مشرف #7
```

يحمل كل متغيّر في `AuthEvent` شكله الخاص (بلا بيانات، أو بحقول مسمّاة، أو صفيًا)، ويختبر `match` الأذرع بالترتيب مع الانتقال للذراع التالي عند فشل حارس `if *scope == "admin"`، بينما يجبرك المترجم على تغطية جميع الحالات دون نسيان.

### خطأ قريب (Near-Miss): نسيان حالة في `match`

جرّب حذف ذراع واحدة من `match` على `enum`، وانظر كيف يوقفك المترجم قبل تشغيل البرنامج:

```rust
// ❌ مثال يفشل ترجمته (E0004): نسيان تغطية إحدى حالات enum في match
enum State {
    Open,
    Closed,
    HalfOpen,
}
fn label(state: State) -> &'static str {
    match state {
        State::Open => "مفتوح",
        State::Closed => "مغلق", // خطأ ترجمة E0004: الحالة State::HalfOpen غير مغطاة!
    }
}
println!("{}", label(State::HalfOpen));
```

**لماذا يفشل؟** `match` في Rust **شامل إجباريًا (`Exhaustive`)**؛ عند إضافة حالة جديدة إلى `enum` لاحقًا، يكشف لك المترجم فورًا كل مكان نسيت تحديثه بالخطأ **`E0004`**.

## مثال عملي: دمج `Endpoint` و `AuthEvent` في سجل تدقيق واحد

**المشكلة في جملة:** في أنظمة الخوادم نحتاج إلى ربط بيانات نقطة الاتصال الثابتة (`Endpoint`) مع حالات المصادقة المتباينة (`AuthEvent`) في سجل تدقيق واحد دون حالات متناقضة.

**تشبيه حسي واضح:** تخيّل بطاقة دخول إلكترونية: النصف الأعلى (`struct`) يثبّت العنوان والمنفذ معًا، والنصف الأسفل (`enum`) يحمل ختمًا حصريًا واحدًا (زائر، أو رمز مستخدم/مشرف، أو موقوف) — وحدود هذا التشبيه أن المترجم يفحص اكتمال أذرع التعداد وقت الترجمة وليس عند قراءة البطاقة.

**كود قصير:** نجمع الهيكل `Endpoint` والتعداد `AuthEvent` والمطابقة وحارسها معًا لطباعة نقطة الاتصال مع أحداث المصادقة:

```rust
struct Endpoint(&'static str, u16);
enum AuthEvent {
    Anonymous,
    Token { id: u64, admin: bool },
    Revoked(u64),
}
let ep = Endpoint("127.0.0.1", 443);
let evs = [AuthEvent::Anonymous, AuthEvent::Token { id: 7, admin: true }, AuthEvent::Revoked(9)];
let label = match &evs[1] {
    AuthEvent::Anonymous => String::from("زائر"),
    AuthEvent::Token { id, admin } if *admin => format!("مشرف #{id}"),
    AuthEvent::Token { id, .. } => format!("مستخدم #{id}"),
    AuthEvent::Revoked(id) => format!("موقوف #{id}"),
};
println!("{}:{} -> {label}", ep.0, ep.1); // 127.0.0.1:443 -> مشرف #7
```

يجمع `Endpoint("127.0.0.1", 443)` العنوان والمنفذ في هيكل صفي وتخزّن `evs` الحالات الثلاث، فيطابق `match` الحدث `Token { id: 7, admin: true }` عبر حارس `if *admin` أولًا ويطبع `127.0.0.1:443 -> مشرف #7` مع تغطية شاملة لكل حالات `AuthEvent`.

---

## 5. روابط الأنماط المتقدمة: `ref` / `ref mut`، `@`، أنماط الشرائح، وتحديث الهياكل

**المشكلة في جملة:** عند مطابقة قيمة مملوكة (`match pkt`)، ينقل النمط الافتراضي ملكية الحقول التي لا تطبّق `Copy` (مثل `String`) إلى متغير الذراع — ما يُسبّب **نقلًا جزئيًا (`Partial Move`)** يمنع استخدام الهيكل الأصلي بعدها.

**تشبيه حسي واضح:** فكّر في `ref` كالنظر إلى محتوى صندوق عبر نافذة زجاجية دون إخراجه من مكانه، وفي `ref mut` كتعديل الملصق داخل الصندوق مع بقائه مملوكًا للمستودع نفسه؛ وحدود هذا التشبيه أن المترجم ما زال يفرض قاعدة الاستعارة (`&T` أو `&mut T` حصريًا) طوال مدة الذراع.

- **`ref` و `ref mut`:** بدل نقل الحقل، تنشئان مرجعًا (`&T` أو `&mut T`) إلى الحقل في مكانه مع إبقاء الملكية سليمة.
- **رابط `@` (`name @ pattern`):** يتحقق من نمط فرعي (مثل `400..=499`) ويربط القيمة المطابقة باسم متغير في الوقت نفسه:

```rust
struct Packet {
    id: u16,
    payload: String,
}
let mut pkt = Packet { id: 404, payload: String::from("not-found") };
match pkt {
    Packet { id: code @ 400..=499, ref payload } => println!("client {code}: {payload}"),
    Packet { id, ref payload } => println!("ok {id}: {payload}"),
}
match pkt {
    Packet { id: 404, ref mut payload } => payload.push_str("!"),
    _ => {}
}
println!("updated={}", pkt.payload);
// client 404: not-found
// updated=not-found!
```

يربط `code @ 400..=499` رمز الخطأ المطابق بـ `code` بينما تستعير `ref payload` النص دون نقله خارج `pkt`؛ وبفضل بقاء ملكية `pkt` سليمة بعد `match` الأولى، يتمكّن `match` الثاني من تعديلها في مكانها عبر `ref mut payload`.

وتتيح **أنماط الشرائح (`Slice Patterns`)** تفكيك الشرائح بلا فهرسة يدوية (`[]`، `[only]`، `[first, .., last]`)، بينما يبني **تحديث الهياكل (`..base`)** نسخة معدّلة بنقل بقية الحقول:

```rust
struct Packet {
    id: u16,
    payload: String,
}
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

تفكّك `summarize` الشريحة عبر أنماط الشرائح (`[]`، `[only]`، `[first, .., last]`) بلا فهرسة يدوية قد تذعر، بينما ينقل `..base` حقل `payload` من `base` إلى `redirected` مع استبدال `id` بالقيمة `301`.

### خطأ قريب: نقل جزئي (`Partial Move`) عند إهمال `ref`

تفكيك حقل غير `Copy` مثل `String` داخل `match` بالاسم المباشر ينقل ملكيته خارج الهيكل، مما يجعل استخدام الحقل الأصلي لاحقًا غير صالح:

```rust
// ❌ مثال يفشل ترجمته (E0382): النمط `payload` ينقل ملكية String خارج `pkt` (نقل جزئي)
struct Packet {
    id: u16,
    payload: String,
}

let pkt = Packet { id: 200, payload: String::from("ok") };
match pkt {
    Packet { id, payload } => println!("{id}: {payload}"),
}
println!("{}", pkt.payload); // خطأ ترجمة E0382: borrow of partially moved value: `pkt`
```

**لماذا يفشل؟** `String` لا يطبّق `Copy`؛ ففكّه بالنمط `Packet { payload, .. }` ينقل ملكيته إلى ذراع `match` ويُتلفه عند نهايته، لذا يرفض المترجم استخدام `pkt.payload` لاحقًا بـ **`E0382`**. استخدم `ref payload` أو طابق على `&pkt`.

---

## 6. تطوّر واجهات البرمجة بأمان مع `#[non_exhaustive]`

**المشكلة في جملة:** شمولية `match` سيف ذو حدّين في المكتبات العامة: إذا أضفتَ حالة جديدة إلى `pub enum ApiError` في إصدار ثانوي (`1.1.0`)، فستنكسر المشاريع المستهلكة التي تكتب `match err` بلا ذراع افتراضية.

**تشبيه حسي واضح:** السمة **`#[non_exhaustive]`** مثل لافتة «قد تُضاف خدمات جديدة مستقبلًا» على استمارة طلب؛ تُجبر العميل الخارجي على ترك خانة «أخرى» (`_ => ...`) — وحدود هذا التشبيه أنها لا تقيّدك داخل مكتبتك الخاصة، إذ يظل `match` شاملًا داخليًا ليذكّرك بكل حالة جديدة.

تُحلّ هذه المعضلة بوضع السمة على النوع العام:
- **على `enum` عام:** يُلزم المستهلكين خارج الحزمة بإضافة ذراع `_ => ...` في كل `match`، ما يتيح إضافة حالات جديدة لاحقًا دون كسر التوافق (سنشرح حدود الوحدات `mod` والرؤية `pub` تفصيليًا في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md)).
- **على `struct` عام:** يمنع المستهلك الخارجي من بناء الهيكل حرفيًا `Config { ... }` أو فكّه دون `..`، ما يسمح بإضافة حقول جديدة بأمان:

```rust
#[non_exhaustive]
enum ApiError {
    Timeout,
    RateLimited(u64),
    Internal,
}
fn handle(err: &ApiError) -> String {
    match err {
        ApiError::Timeout => String::from("أعد المحاولة"),
        ApiError::RateLimited(retry_secs) => format!("انتظر {retry_secs}ث"),
        _ => String::from("خطأ جديد"), // إلزامية خارج الحزمة بفضل #[non_exhaustive]
    }
}
let timeout_err = ApiError::Timeout;
let rate_limit_err = ApiError::RateLimited(30);
let internal_err = ApiError::Internal;
println!(
    "{} | {} | {}",
    handle(&timeout_err),
    handle(&rate_limit_err),
    handle(&internal_err),
);
// أعد المحاولة | انتظر 30ث | خطأ جديد
```

وسم `ApiError` بـ `#[non_exhaustive]` يُهيّئ الواجهة لإضافة حالات مستقبلية دون كسر مستهلكي الحزمة، فتطابق `handle` حالتَي `Timeout` و`RateLimited(30)` وتلتقط الذراع الافتراضية `_` الحالة الجديدة `Internal` بأمان.

---

## 7. `Option<T>` و`Result<T, E>`، أنماط الفكّ المختصرة، والمعامل `?`

**المشكلة في جملة:** كيف نمثّل غياب قيمة أو فشل عملية دون قيم `null` الخطرة أو انهيار البرنامج بـ `.unwrap()`، ودون تكديس كتل `match` متداخلة لكل خطوة؟

**تشبيه حسي واضح:** **`Option<T>`** تعداد قياسي يشبه صندوقًا مُحكمًا إما أن يحوي قيمة (`Some(v)`) أو يكون فارغًا صراحةً (`None`)، و **`Result<T, E>`** تعداد قياسي يشبه إيصال تسليم يحمل النجاح (`Ok(v)`) أو سبب الفشل (`Err(e)`).

أما المعامل **`?`** فيشبه صمّام فحص سريع على خط إنتاج: يمرّر القيمة الصالحة (`Ok(v)` أو `Some(v)`) للخطوة التالية أو يعيد الفشل (`Err(e)` أو `None`) فورًا إلى المستدعي — ويتوقف التشبيه عند أنه لا يعمل إلا داخل دالة تعيد `Result` أو `Option` متوافقًا.

للتعامل الآمن يوميًا بدل `.unwrap()`، تجمع Rust أدوات فكّ وتمرير واضحة:
- **`.unwrap_or(default)` و`.ok_or(err)`:** تفكّ الأولى القيمة أو تعيد بديلًا آمنًا عند `None`/`Err`، وتحوّل الثانية `Option<T>` إلى `Result<T, E>` بإرفاق سبب الفشل قبل `?`.
- **`if let` و`let ... else` و`while let`:** تلتقط `if let` حالة واحدة، وتعمل `let ... else` كحارس بوابة يُبقي المسار مستويًا أو يخرج مبكرًا (`return`/`break`)، بينما تكرّر `while let` السحب ما دام النمط مطابقًا حتى وصول `None`.

**كود قصير (`Result` و`.ok_or` والمعامل `?`):** يفكّ `?` القيمة الصالحة أو يخرج مبكرًا بالخطأ من `parse_bind_addr`:

```rust
enum ConfigError {
    MissingColon,
    BadPort,
}
fn parse_bind_addr(raw: &str) -> Result<(String, u16), ConfigError> {
    let (host, port_str) = raw.split_once(':').ok_or(ConfigError::MissingColon)?;
    let port = match port_str.parse::<u16>() {
        Ok(port) => port,
        Err(_) => return Err(ConfigError::BadPort),
    };
    Ok((String::from(host), port))
}
if let Ok((host, port)) = parse_bind_addr("localhost:8080") {
    println!("parsed={host}:{port}"); // parsed=localhost:8080
}
```

تحوّل `split_once(':').ok_or(ConfigError::MissingColon)?` غياب الفاصل إلى خطأ يخرج فورًا دون تداخل، ثم يحوّل `port_str.parse::<u16>()` المنفذ ويعيد `Ok((host, port))` ليلتقطها `if let Ok(...)` (وسيتولّى `?` تحويل الخطأ تلقائيًا عبر سمة `From` في [الدرس 2.2](02-generics-and-trait-bounds.md)).

**كود قصير (أنماط الفكّ المختصرة `let ... else` و`while let` مع `Option`):**

```rust
fn port_or_default(line: &str) -> u16 {
    let Some(raw) = line.strip_prefix("PORT=") else {
        return 8080;
    };
    raw.parse().unwrap_or(8080)
}
let weights = [10u8, 20];
let mut idx = 0usize;
let mut total = 0u8;
while let Some(&weight) = weights.get(idx) {
    total += weight;
    idx += 1;
}
println!("port={}, total={total}", port_or_default("PORT=443"));
// port=443, total=30
```

تفكّ `let Some(raw) = ... else { return 8080; };` البادئة على مستوى واحد دون تداخل `match` مع تفادي الذعر عبر `.unwrap_or(8080)`، بينما تكرّر `while let Some(&weight) = weights.get(idx)` الفهرسة الآمنة وتجمع `10 + 20 = 30` حتى تتوقف تلقائيًا عند `None`.

---

## مقارنة: `match` مقابل `if let` مقابل `let...else` مقابل `matches!`

يُلخّص الجدول التالي متى تختار كل أداة من أدوات مطابقة الأنماط في Rust تبعًا لعدد الحالات التي تهمّك:

| الأداة | متى تختارها؟ | ميزة رئيسية |
| --- | --- | --- |
| **`match`** | عند معالجة كل حالات `enum` أو قيم متعددة | يفحص الشمولية وقت الترجمة |
| **`if let`** | عندما يهمّك نمط واحد فقط وتتجاهل الباقي | مختصر بدل ذراع `_ => ()` |
| **`let ... else`** | فك نمط إجباري أو خروج مبكر (`return`/`break`) | يبقي الكود مسطحًا دون تداخل |
| **`matches!(expr, pat)`** | اختبار منطقي سريع يعيد `bool` (يدعم Match Guards) | أنظف من `match` طويل داخل `assert!` والشروط |

---

## قسم متقدم يمكن تخطيه: تخطيط الذاكرة، تحسين الفجوات (`Niche Optimization`)، وحشو الهياكل

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند الحاجة لفهم أحجام الأنواع في الذاكرة وربط لغة C عبر واجهة الدوال الأجنبية (**FFI** — *Foreign Function Interface*).

### 1. تحسين الفجوات وإلغاء الوسم (`Discriminant Elision`)

في الأصل يشغل `enum` حجم أكبر حالة + بايت للوسم (`Discriminant`) + الحشو (`Padding`) لمواءمة المحاذاة؛ لذا يشغل `Option<u64>` **16 بايت** على معمارية 64-بت لأن كل قيم `u64` صالحة.

لكن إذا امتلك النوع الداخلي **نمط بتات غير صالح (`Niche`)** — مثل الصفر في المراجع `&T` و `NonZeroU64` أو القيم `2..=255` في `bool` — يخزّن المترجم حالة `None` في تلك الفجوة بـ **0 بايت إضافية**، حتى عبر عدة مستويات مثل `Option<Option<bool>>` (`1` بايت):

```rust
println!(
    "u64={}B, nz64={}B, nzusize={}B, ref={}B, opt_bool={}B",
    std::mem::size_of::<Option<u64>>(),
    std::mem::size_of::<Option<std::num::NonZeroU64>>(),
    std::mem::size_of::<Option<std::num::NonZeroUsize>>(),
    std::mem::size_of::<Option<&u64>>(),
    std::mem::size_of::<Option<Option<bool>>>(),
);
// u64=16B, nz64=8B, nzusize=8B, ref=8B, opt_bool=1B
```

يحتاج `Option<u64>` إلى `16` بايتًا لعدم وجود نمط بتات محجوز في `u64`، بينما تستغل `Option<NonZeroU64>` و`Option<&u64>` قيمة الصفر لتخزين `None` في `8` بايتات فقط، ويكفي فائض القيم `2..=255` في `bool` لاحتواء التداخل المزدوج `Option<Option<bool>>` في بايت واحد.

### 2. حشو الهياكل (`#[repr(Rust)]` مقابل `#[repr(C)]`) و `#[repr(u8)]`

يعيد `rustc` تلقائيًا في **`#[repr(Rust)]`** ترتيب حقول الهياكل لتقليل الحشو (`16` بايت)، بينما يُبقي **`#[repr(C)]`** الترتيب كما كُتب لأغراض FFI (`24` بايت)، ويفرض **`#[repr(u8)]`** حجم بايت واحد بالضبط لرموز البروتوكول:

```rust
struct RustLayout {
    _a: u8,
    _b: u64,
    _c: u8,
}
#[repr(C)]
struct CLayout {
    _a: u8,
    _b: u64,
    _c: u8,
}

println!("Rust={}B vs C={}B", std::mem::size_of::<RustLayout>(), std::mem::size_of::<CLayout>());
// Rust=16B vs C=24B
```

يعيد المترجم ترتيب حقول `RustLayout` تلقائيًا لتقليص الحشو إلى `16` بايتًا، بينما يلتزم `#[repr(C)]` بترتيب الحقول النصّي لأغراض التوافق مع C فيرتفع حجم `CLayout` إلى `24` بايتًا.

وبالمثل، يثبّت `#[repr(u8)]` عرض التعداد بحجم بايت واحد مطابق تمامًا لبروتوكولات الشبكة:

```rust
#[repr(u8)]
enum WireStatus {
    Ok = 0,
    Denied = 1,
}

println!(
    "wire={}B, ok={}, denied={}",
    std::mem::size_of::<WireStatus>(),
    WireStatus::Ok as u8,
    WireStatus::Denied as u8,
);
// wire=1B, ok=0, denied=1
```

يُثبّت `#[repr(u8)]` عرض `WireStatus` عند بايت واحد تمامًا (`size_of::<WireStatus>() == 1`) ويربط القيم الصريحة `Ok = 0` و`Denied = 1` الجاهزة للتحويل المباشر بـ `as u8` عبر الشبكة.

### 3. التعداد التكراري المباشر (`E0072`) والحالات الضخمة

لأن كل `enum` يُحجز على المكدس بحجم أكبر حالة فيه، فإن احتواء `enum` لنفسه مباشرةً ينتج حجمًا لا نهائيًا وقت الترجمة فيرفضه `rustc` بـ **`E0072`** (ونحلّه بـ `Box` في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md)):

```rust
// ❌ نوع تكراري بحجم لا نهائي وقت الترجمة
enum BadExpr {
    Val(i32),
    Add(BadExpr, BadExpr), // خطأ ترجمة E0072: recursive type `BadExpr` has infinite size
}
let _ = BadExpr::Val(1);
```

**لماذا يفشل؟**
1. يحاول `rustc` حساب حجم `BadExpr` على المكدس، فيجد أن الحالة `Add(BadExpr, BadExpr)` تحتوي نسختين كاملتين من `BadExpr` نفسه بلا توقف.
2. يتوقف المترجم بالخطأ **`E0072`**؛ والحل هو تغليف الأبناء بـ `Box<BadExpr>` ليصبح حجم كل حقل مؤشرًا ثابتًا على الكومة (`8` بايتات).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ADTs أقوى من الوراثة في نمذجة النطاق؟** بدل وضع حقلين متعارضين `token: Option<String>` و `revoked_reason: Option<String>` داخل `struct` واحد، يفرض `enum` أن تكون القيمة في **حالة واحدة فقط** صالحة في كل لحظة، مع توفير الذاكرة عبر تحسين الفجوات.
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
enum Command {
    Ping,
    Set { key: String, value: i32 },
    Quit,
}
fn execute(cmd: &Command) -> String {
    match cmd {
        Command::Ping => String::from("PONG"),
        Command::Set { key, value } => format!("SET {key}={value}"),
        Command::Quit => String::from("BYE"),
    }
}
let cmd = Command::Set { key: String::from("ttl"), value: 60 };
let Command::Set { value, .. } = &cmd else { return; };
println!("{}|{value}|{}", execute(&Command::Ping), execute(&Command::Quit)); // PONG|60|BYE
```

تفكّك `execute` المرجع `&Command` عبر `match` الشامل دون نقل الملكية، ويستخرج `let Command::Set { value, .. } = &cmd else { return; };` الحقل `value` مباشرةً لطباعة `PONG|60|BYE` أو الخروج مبكرًا لأي أمر آخر.

</details>

---

- `struct` يجمع الحقول معًا (AND)، و `enum` يفرض حالة واحدة حصرية (OR) — معًا يبنيان نموذج نطاق دقيقًا بلا حالات متناقضة؛ وماكرو `format!` يبني نصوص `String` مملوكة بصيغة `println!` نفسها.
- استخدم `ref`/`ref mut` لمنع النقل الجزئي، و `@` لربط القيمة مع فحص نمطها، والمعامل `?` لتمرير أخطاء `Result`/`Option` بوضوح، و `#[non_exhaustive]` لتطور المكتبات دون كسر التوافق.
- تحسين الفجوات يجعل `Option<NonZeroU64>` و `Option<&T>` بحجم 8 بايت فقط؛ وطبّق هذه المفاهيم في [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 5–6, 19)](https://doc.rust-lang.org/book/)، [The Rust Reference — Type Layout & Attributes](https://doc.rust-lang.org/reference/type-layout.html)، [Effective Rust](https://effective-rust.com/) | **السابق:** [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](../level-01-foundations/08-lifetime-variance.md) | **التالي:** [2.2 التعميم، قيود السمات، والعموميات الثابتة](02-generics-and-trait-bounds.md) | **الدليل:** [دليل المستوى](./README.md)
