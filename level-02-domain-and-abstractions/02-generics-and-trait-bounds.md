# 2.2 التعميم، قيود السمات، والعموميات الثابتة (`Generics`, `where`, `impl Trait`, `const generics`)

كثيرًا ما تحتاج إلى كتابة دالة أو هيكل يعمل مع عدة أنواع مختلفة دون نسخ الكود وتكراره لكل نوع. تمنحك Rust **التعميم (`Generics`)** و **السمات (`Traits`)** لوصف السلوك المطلوب مرة واحدة، فيولّد المترجم نسخة سريعة ومخصّصة لكل نوع تستخدمه دون أي تكلفة إضافية وقت التشغيل.

**خريطة الدرس:** نبدأ بتعريف السمة (`trait`) والاشتقاق التلقائي وقيود السمات والتطبيقات الشاملة في **مثال عملي**، ثم **العموميات الثابتة (`const generics`)** و`where` و`impl Trait` (`+ use<..>` في Rust 2024)، ثم سمات المكتبة القياسية (`From`/`Default`/`Ord`)، ونختم بقسم متقدم اختياري حول التخصيص الأحادي و`?Sized`.

## 1. السمات والدوال الافتراضية وقيود `<T: ...>`

**المشكلة في جملة:** كيف تكتب دالة تقبل أي نوع يمتلك سلوكًا معينًا (مثل عرض عنوان) دون تكرار الدالة لكل هيكل؟

**تشبيه حسي واضح:** السمة (`trait`) مثل **مقبس كهربائي قياسي**: لا يهم إن كان الجهاز شاحنًا أم مصباحًا، ما دام يلتزم بشكل المقبس نفسه فسيعمل فورًا.

**كود قصير:** تحدّد السمة دالة مطلوبة (`title`) ودالة افتراضية (`badge`) يرثها كل نوع يطبّق السمة:

```rust
trait Summarize {
    fn title(&self) -> &str;
    fn badge(&self) -> String {
        format!("[{}]", self.title())
    }
}
struct Alert(&'static str);
impl Summarize for Alert {
    fn title(&self) -> &str {
        self.0
    }
}
println!("{}", Alert("disk_full").badge());
// [disk_full]
```

تعرّف `Summarize` عقدًا سلوكيًا يمنح `badge(&self)` تلقائيًا لكل نوع يطبّق `title(&self)` مثل `Alert`، ويتحقق المترجم من القيود مثل `<T: Summarize>` **عند تعريف الدالة نفسها** وفق السمات المعلنة فقط لا عند استدعائها كما في قوالب C++.

### خطأ قريب (Near-Miss): استخدام `{:?}` دون تقييد `T: Debug`

يفحص مترجم Rust جسم الدالة العامة عند تعريفها بناءً على القيود المعلَنة فقط؛ لذلك يرفض استخدام `{:?}` على نوع عام غير مقيّد بـ `Debug`:

```rust
// ❌ استخدام {:?} دون تقييد النوع العام بسمة Debug
fn inspect<T>(value: &T) {
    println!("{value:?}"); // E0277: `T` doesn't implement `Debug`
}
inspect(&42);
```

**لماذا يفشل؟** لأن `T` غير مقيّد بـ `Debug` يرفضه المترجم فورًا بالخطأ **`E0277`**. أضف `where T: std::fmt::Debug`.

## 2. الاشتقاق التلقائي (`#[derive(...)]`)، التطبيقات الشاملة (`Blanket Impls`)، وجملة `where`

بدل كتابة تنفيذات متكررة لسمات قياسية مثل الطباعة التشخيصية (`Debug`) أو النسخ (`Clone`/`Copy`) أو المساواة (`PartialEq`/`Eq`) لكل هيكل جديد، تمنحك Rust السمة **`#[derive(Debug, Clone, Copy, PartialEq, Eq)]`** لتوليدها تلقائيًا بشرط أن تحقّق جميع حقول الهيكل تلك السمة.

كما يُطبّق **التطبيق الشامل (`Blanket Impl`)** مثل `impl<T: Summarize + Debug> AuditLog for T` سمةً جديدةً تلقائيًا لكل نوع يحقق شروطًا محدّدة، وتنقل جملة **`where`** القيود المركّبة تحت رأس الدالة لإبقاء التوقيع مقروءًا.

## مثال عملي: نظام تدقيق عام بـ `Summarize` و `Blanket Impl` و `where`

**المشكلة في جملة:** عندما ينمو النظام إلى عشرات الأنواع، تصبح كتابة دالة تسجيل وتدقيق منفصلة لكل نوع عبئًا مكرّرًا يصعب صيانته.

**تشبيه حسي واضح:** التطبيق الشامل (`Blanket Impl`) مثل ترخيص تلقائي: أي نوع يحمل شارتَي `Summarize` و`Debug` يحصل فورًا على عضوية `AuditLog` دون تقديم طلب منفصل — وحدود هذا التشبيه أنه لا يتيح تخصيصًا مختلفًا لنوع فرعي واحد داخل Rust المستقرة بسبب منع تداخل التنفيذات.

**كود قصير:** نجمع الدوال الافتراضية والاشتقاق التلقائي مع التطبيق الشامل في مثال واحد قابل للتشغيل:

```rust
trait AuditLog {
    fn log_line(&self) -> String;
}
impl<T: std::fmt::Debug> AuditLog for T {
    fn log_line(&self) -> String {
        format!("audit :: {self:?}")
    }
}
#[derive(Debug)]
struct Alert(&'static str);
let alert = Alert("disk_full");
println!("{} | raw={}", alert.log_line(), alert.0);
// audit :: Alert("disk_full") | raw=disk_full
```

يمنح التنفيذ الشامل `impl<T: Debug> AuditLog for T` دالة `log_line()` تلقائيًا لكل نوع يحقق `Debug` دون تكرار كود، فيستدعيها `Alert("disk_full")` مباشرةً ويطبع `audit :: Alert("disk_full")`.

وعندما نحتاج تقييدًا مركّبًا (`Summarize + Debug`)، نحصل على مخرجات تجمع النص المنسّق مع تفاصيل التنقيح:

```rust
trait Summarize {
    fn title(&self) -> &str;
}
#[derive(Debug)]
struct Alert(&'static str);
impl Summarize for Alert {
    fn title(&self) -> &str {
        self.0
    }
}
fn print_audit<T: Summarize + std::fmt::Debug>(item: &T) {
    println!("[{}] :: {item:?}", item.title());
}
print_audit(&Alert("disk_full"));
// [disk_full] :: Alert("disk_full")
```

اشتقاق `Debug` مع تطبيق `Summarize` على `Alert` يستوفي القيد المركّب `T: Summarize + std::fmt::Debug`، فتجمع `print_audit` عنوان التنبيه مع تنسيق `{item:?}` لتطبع `[disk_full] :: Alert("disk_full")`.

---

## 3. العموميات الثابتة (`const generics` / `const N: usize`)

**المشكلة في جملة:** كيف تمنع جمع متجه ثنائي الأبعاد مع متجه ثلاثي الأبعاد وقت الترجمة دون فحص الطول وقت التشغيل؟

**تشبيه حسي واضح:** مثل قوالب الكعك المرقّمة حسب المقاس: قالب مقاس `2` وقالب مقاس `3` نوعان مختلفان لا يركّب أحدهما فوق الآخر أبدًا.

**كود قصير:** تدخل القيمة الثابتة `const N: usize` في هوية النوع نفسه، فيصبح `VecN<2>` نوعًا مختلفًا تمامًا عن `VecN<3>`:

```rust
struct VecN<const N: usize> {
    vals: [f64; N],
}
impl<const N: usize> VecN<N> {
    fn add(self, rhs: Self) -> Self {
        let mut vals = [0.0; N];
        for i in 0..N {
            vals[i] = self.vals[i] + rhs.vals[i];
        }
        Self { vals }
    }
}
let sum_vec = VecN::<2> { vals: [1.0, 2.0] }.add(VecN { vals: [3.0, 4.0] });
println!("sum={:?}", sum_vec.vals);
// sum=[4.0, 6.0]
```

يثبّت `VecN<const N: usize>` طول المصفوفة داخل هوية النوع بصفر تكلفة وقت التشغيل، وتشترط `add(self, rhs: Self)` تطابق `N` في الطرفين؛ وتذكّر أن التعبيرات الحسابية الاعتباطية على المعاملات الثابتة مثل `[f64; N + 1]` ما تزال غير مستقرة في Rust المستقرة (`nightly` فقط).

### خطأ قريب: جمع متجهين ببُعدين مختلفين (`E0308`)

لأن الثابت `N` جزء من هوية النوع نفسه، يُعدّ `VecN<2>` و `VecN<3>` نوعَين مختلفين تمامًا ويرفض المترجم جمعهما:

```rust
struct VecN<const N: usize> {
    vals: [f64; N],
}
impl<const N: usize> VecN<N> {
    fn add(self, _rhs: Self) -> Self {
        self
    }
}
// ❌ جمع متجه ثنائي الأبعاد مع متجه ثلاثي الأبعاد
let vec2 = VecN::<2> { vals: [1.0, 2.0] };
let vec3 = VecN::<3> { vals: [3.0, 4.0, 5.0] };
let _ = vec2.add(vec3); // خطأ ترجمة E0308: expected `VecN<2>`, found `VecN<3>`
```

**لماذا يفشل؟** لأن `const N` جزء من هوية النوع، فيرى المترجم `VecN<2>` و `VecN<3>` نوعين متنافرين (**`E0308`**) دون أي فحص وقت التشغيل.

---

## 4. القيود المركّبة (`where`) وعامل `Turbofish` (`::<T>`)

**المشكلة في جملة:** حين تتعدد قيود السمات على معاملات الدالة أو تمتد إلى أنواع مركّبة مثل `Option<U>: Debug`، يصبح رأس الدالة مكتظًا ويصعب استنتاج نوع الإرجاع دون مساعدة صريحة.

**تشبيه حسي واضح:** جملة **`where`** مثل هامش الشروط أسفل العقد لإبقاء العنوان نظيفًا، وعامل **`Turbofish` (`::<T>`)** مثل بطاقة تعريف تضعها بيدك على النتيجة حين لا تكفي المدخلات لاستنتاج نوعها — وحدود هذا التشبيه أن `+` بين السمات يعني تقاطع شروط لا وراثة أصناف.

- **الجمع بـ `+` (`<T: Display + Clone>`):** يعني «يجب أن يحقق النوع `T` سمتَي `Display` **و** `Clone` معًا».
- **جملة `where`:** تنقل القيود المركّبة تحت التوقيع لإبقاء رأس الدالة مقروءًا:

```rust
fn log_if_present<T, U>(first: &T, second: Option<U>)
where
    T: std::fmt::Display + Clone,
    Option<U>: std::fmt::Debug,
{
    println!("first={first} | second={second:?}");
}

log_if_present(&"node-1", Some(404u16));
// first=node-1 | second=Some(404)
```

تفرض جملة `where` تحقيق `T: Display + Clone` وتحقيق القيد المركّب `Option<U>: Debug` دون إثقال رأس الدالة، فيستنتج المترجم `T = &str` و`U = u16` تلقائيًا عند الاستدعاء.

أما عامل **`Turbofish` (`::<T>`)** فيُستخدم حين يظهر النوع العام في القيمة المعادة فقط ولا يستطيع المترجم استنتاجه من المعاملات:

```rust
let port = "8080".parse::<u16>().unwrap();
let empty = Vec::<u16>::default();
println!("port={port} | empty_len={}", empty.len());
// port=8080 | empty_len=0
```

يُزيل عامل `Turbofish` الغموض حين يظهر النوع في النتيجة فقط: يحدّد `parse::<u16>()` نوع التحليل المستهدف من `"8080"`، ويحدّد `Vec::<u16>::default()` نوع عناصر المتجه الفارغ.

---

## 5. `impl Trait`: معاملات (`APIT`) مقابل قيمة معادة (`RPIT`)

**المشكلة في جملة:** كتابة `impl Trait` في موضع المعامل وموضع الإرجاع تبدو متشابهة شكليًا، لكنها تغيّر تمامًا من يملك قرار اختيار النوع الملموس: المستدعي أم الدالة نفسها.

**تشبيه حسي واضح:** **`impl Trait` في موضع المعامل (`APIT` — *Argument-Position impl Trait*)** مثل مقبس يختار العميل الجهاز الذي يوصله به، أما **في موضع الإرجاع (`RPIT` — *Return-Position impl Trait*)** فمثل صندوق مغلق يختار المصنع محتواه الواحد ويعدك فقط بأنه يحقق العقد — وحدود هذا التشبيه أن الصندوق المغلق يحمل نوعًا ملموسًا واحدًا لا أنواعًا متعددة وقت التشغيل.

يوضّح الجدول التالي الفروق الحاسمة بين الموضعين:

| البُعد | موضع المعامل (`fn f(x: &impl Display)`) | موضع الإرجاع (`fn f() -> impl Display`) |
| --- | --- | --- |
| **من يختار النوع الملموس؟** | **المُستدعي (`Caller`)** — صياغة مختصرة لـ `fn f<T: Display>(x: &T)` | **الدالة نفسها (`Callee`)** — تعيد **نوعًا معتمًا (`Opaque Type`)** |
| **هل هو توزيع ديناميكي (`dyn`)؟** | **لا** — توزيع ساكن | **لا** — توزيع ساكن (نوع ملموس **واحد** فقط يعرفه المترجم) |
| **القيد الأهم** | لا يمكن للمستدعي تمرير `f::<u32>(...)` عبر `Turbofish` | يجب أن تعيد كل فروع الدالة (`if/else`) **نفس النوع الملموس الواحد** |

### خطأ قريب في `RPIT`: إرجاع نوعين ملموسين مختلفين

تشترط صيغة `-> impl Display` أن تعيد جميع فروع الدالة نوعًا ملموسًا واحدًا، وإلا فشل التطابق بين فروع `if`/`else`:

```rust
// ❌ RPIT ليس dyn Trait؛ يجب أن يكون هناك نوع ملموس واحد فقط!
fn pick(flag: bool) -> impl std::fmt::Display {
    if flag { 42i32 } else { "text" } // E0308: mismatched types (`i32` vs `&str`)
}
println!("{}", pick(true));
```

**لماذا يفشل؟** `-> impl Display` تعني «أعيد نوعًا ملموسًا **واحدًا** يحقق `Display`». لإرجاع أنواع مختلفة وقت التشغيل، استخدم `enum`، أو كائنات السمات (`&dyn Display` في [الدرس 2.3](03-associated-types-and-trait-objects.md) و `Box<dyn Display>` في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md)).

### قواعد Rust 2024: التقاط الأعمار الدقيق (`+ use<..>`) في `RPIT`

**التشبيه:** صيغة `+ use<T>` تشبه **تصريح جمركي صريح يذكر بالاسم الأمتعة التي تحملها القيمة المُعادة فقط**؛ بدونه يفترض المترجم في Rust 2024 أن النتيجة ما زالت مرتبطة بكل مرجع في التوقيع — وحدود التشبيه أنك ملزم بذكر كل معامل نوع أو عمر تستخدمه القيمة المُعادة فعلًا.

في **Rust 2024** تلتقط صيغة `-> impl Trait` جميع معاملات النوع والعمر في توقيع الدالة افتراضيًا؛ فإذا أعدت قيمة مملوكة لا تعتمد فعليًا على مرجع `_ctx: &str`، أخبر المترجم صراحةً عبر **`+ use<T>`** ليسمح بتعديل `ctx` فورًا:

```rust
fn make_owned_label<T: std::fmt::Display>(value: T, _ctx: &str) -> impl std::fmt::Display + use<T> {
    value
}

let mut ctx = String::from("request-1");
let label = make_owned_label(8080u16, &ctx);
ctx.push_str("-done"); // مسموح لأن `label` لا يلتقط عمر `&ctx` بفضل `+ use<T>`
println!("{ctx} -> {label}");
// request-1-done -> 8080
```

يصرّح `+ use<T>` بأن النوع المعتم المُعاد يعتمد على `T` فقط ولا يلتقط عمر المرجع `_ctx`، فيتحرّر استعارة `&ctx` فور عودة الدالة ويسمح المترجم بتعديل `ctx.push_str("-done")`.

---

## 6. سمات المكتبة القياسية المحورية (`From`/`Into` مع `?`, `Default`, `Ord`/`PartialOrd`)

**المشكلة في جملة:** اختراع أسماء دوال مخصّصة للتحويل والقيم الابتدائية والمقارنة في كل هيكل يعزل نوعك عن أدوات المكتبة القياسية مثل `?` و`.sort()`.

**تشبيه حسي واضح:** هذه السمات القياسية مثل اللغة المشتركة للمطارات الدولية: بمجرد أن يطبّق نوعك `From` و`Default` و`Ord` يفهمه المعامل `?` وخوارزميات الفرز فورًا — وحدود هذا التشبيه أن تطبيق `Default` يضرّ بالأمان إذا كانت القيمة الصفرية تمثّل حالة غير صالحة في مجالك.

توفّر المكتبة القياسية ثلاث عائلات محورية من السمات تتكرر في كل واجهة برمجية نظيفة:

| السمة القياسية | العقد الأساسي | متى تطبّقها ومتى تتجنبها؟ |
| --- | --- | --- |
| **`From<T>` / `Into<U>`** | تحويل مضمون النجاح: طبّق **`From<T>` فقط** فيمنحك التطبيق الشامل `Into<U>` تلقائيًا | اقبل `impl Into<T>` لمرونة المستدعي، واستغل استدعاء `?` التلقائي لـ `From::from` في تحويل الأخطاء |
| **`Default`** | قيمة ابتدائية منطقية عبر `T::default()` | طبّقها للإعدادات والعدادات الآمنة؛ تجنّبها على أنواع قد ينتج صفرها حالة غير صالحة |
| **`PartialOrd` / `Ord`** | ترتيب جزئي (`Option<Ordering>`) وترتيب كلي (`Ordering`) | إلزامية لمفاتيح `BTreeMap` و `.sort()`؛ يجب أن تطابق `partial_cmp` قيمة `Some(self.cmp(other))` |

في مثال `parse_bind_addr` من [الدرس 2.1](01-structs-enums-and-adts.md)، يستدعي المعامل **`?`** الآن دالة `From::from` تلقائيًا لتحويل `ParseIntError` إلى `ConfigError::BadPort`:

```rust
enum ConfigError {
    MissingDelimiter,
    BadPort(std::num::ParseIntError),
}
impl From<std::num::ParseIntError> for ConfigError {
    fn from(err: std::num::ParseIntError) -> Self {
        Self::BadPort(err)
    }
}
fn parse_bind_addr(raw: &str) -> Result<(&str, u16), ConfigError> {
    let (host, port) = raw.split_once(':').ok_or(ConfigError::MissingDelimiter)?;
    Ok((host, port.parse()?))
}
println!("{:?}", parse_bind_addr("localhost:8080").ok()); // Some(("localhost", 8080))
let _ = matches!(
    parse_bind_addr("a:x"),
    Err(ConfigError::BadPort(err)) if err.kind() == err.kind()
);
```

تنفيذ `From<ParseIntError> for ConfigError` يُتيح للمعامل `?` في `port.parse()?` تغليف خطأ التحليل تلقائيًا داخل `ConfigError::BadPort` عند الفشل، وإعادة `("localhost", 8080)` عند النجاح.

**النموذج الذهني لحصص الذاكرة (`Quota`):** عندما تبني نوعًا نطاقيًا مثل `Quota(u64)`، يمنحك تنفيذ `Default` قيمةً افتراضيةً موثوقة (`4096`)، ويسمح `From<u64>` بقبول أرقام خام تلقائيًا عبر `impl Into<Quota>`:

```rust
#[derive(Debug, Clone, Copy)]
struct Quota(u64);
impl Default for Quota {
    fn default() -> Self {
        Self(4096)
    }
}
impl From<u64> for Quota {
    fn from(bytes: u64) -> Self {
        Self(bytes)
    }
}
let total = Quota::default().0.saturating_add(Quota::from(2048u64).0);
println!("Quota({total})");
// Quota(6144)
```

يوفّر `Quota::default()` قيمة الأساس `4096` بينما يحوّل `From<u64>` أي رقم خام إلى `Quota` تلقائيًا، وبجمعهما عبر `saturating_add` نحصل على `Quota(6144)` دون خطر الفيضان.

ثانيًا، لإتاحة الترتيب عبر `sort()` والمقارنة، نطبّق سمتي **`Ord`** و **`PartialOrd`** بحيث تقارن `Quota` القيم الداخلية تصاعديًا:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Quota(u64);
impl Ord for Quota {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
impl PartialOrd for Quota {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
let min_q = Quota(6144).min(Quota(1024));
println!("min={min_q:?}");
// min=Quota(1024)
```

تفويض `partial_cmp` إلى `Some(self.cmp(other))` يضمن اتساق الترتيب الجزئي والكلي دون تناقض، فيتيح استدعاء `.min(...)` و`.sort()` مباشرةً وإعادة الحصة الأصغر `Quota(1024)`.

---

## مقارنة: صيغ قيود السمات والتطبيق الشامل

يُلخّص الجدول التالي صيغ التعميم وقيود السمات الست التي تعلّمتها لمساعدتك في اختيار الصيغة الأنسب لكل واجهة:

| الأداة | الصيغة | متى تستخدمها؟ |
| --- | --- | --- |
| قيد مضمّن | `fn f<T: Clone + Debug>(x: &T)` | قيد قصير أو ربط معاملين بنفس النوع `T` مع إتاحة `Turbofish` |
| `impl Trait` (معامل) | `fn f(x: &impl Clone)` | معاملات بسيطة لا تحتاج تسمية صريحة لـ `T` |
| `impl Trait` (إرجاع) | `fn f() -> impl Display` | إخفاء نوع ملموس وحيد خلف عقد سمة بتوزيع ساكن |
| جملة `where` | `fn f<T>(x: &T) where T: A + B` | قيود متعددة أو مركّبة (`Option<T>: Debug`) لوضوح التوقيع |
| عمومية ثابتة | `struct VecN<const N: usize>` | تثبيت طول أو بُعد مصفوفة داخل هوية النوع وقت الترجمة |
| تطبيق شامل | `impl<T: A> B for T` | منح سمة `B` تلقائيًا لكل نوع يحقق `A` (مثل `ToString`) |

---

## قسم متقدم يمكن تخطيه: التخصيص الأحادي، قاعدة اليتيم، السمات الفائقة، و `?Sized`

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند تصميم مكتبات عامة أو تحسين حجم الملف التنفيذي.

### أ) التخصيص الأحادي (`Monomorphization`) وتجنّب تضخم الثنائي

يولّد المترجم نسخة منفصلة من كل دالة عامة لكل نوع ملموس تستدعيها به (توزيع ساكن بصفر تكلفة). لتفادي تضخم حجم الملف التنفيذي (`Code Bloat`) في الدوال الضخمة، اجعل الدالة العامة **قشرة رقيقة** تستدعي دالة داخلية غير عامة تُترجم مرة واحدة فقط:

```rust
fn count_nonzero_inner(data: &[u8]) -> usize {
    let mut count = 0;
    for &byte in data {
        if byte != 0 {
            count += 1;
        }
    }
    count
}
fn count_nonzero<T: AsRef<[u8]>>(input: T) -> usize {
    count_nonzero_inner(input.as_ref())
}
println!("str={} | vec={}", count_nonzero("rust\0"), count_nonzero(vec![1u8, 0, 2]));
// str=4 | vec=2
```

تُترجم الدالة الداخلية غير العامة `count_nonzero_inner(&[u8])` مرةً واحدةً فقط مهما تعددت أنواع المدخلات، وتكتفي القشرة العامة `count_nonzero<T: AsRef<[u8]>>` بالتحويل عبر `.as_ref()` والتفويض لمنع تضخم الثنائي.

### ب) قاعدة اليتيم (`Orphan Rule`) ونمط `Newtype`

لضمان التماسك (`Coherence`)، لا يمكنك كتابة `impl Trait for Type` إلا إذا كانت السمة أو النوع (أو كلاهما) معرّفة داخل حزمتك الحالية. لتطبيق سمة خارجية مثل `Display` على نوع خارجي مثل `Vec<String>`، غلّفه بنمط **`Newtype`**:

```rust
struct DisplayList(Vec<String>);
impl std::fmt::Display for DisplayList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}]", self.0.join(", "))
    }
}

let tags = DisplayList(vec!["auth".into(), "tls".into()]);
println!("tags={tags}");
// tags=[auth, tls]
```

تغليف النوع الأجنبي `Vec<String>` داخل الهيكل المحلي `DisplayList` يتيح تطبيق السمة الخارجية `fmt::Display` دون انتهاك قاعدة اليتيم، فيطبع `[auth, tls]` بصفر كلفة حجمية إضافية.

### ج) السمات الفائقة (`Supertraits`) والثوابت المرتبطة و `?Sized`

- **السمة الفائقة (`trait Printable: Display + Debug`):** تشترط تطبيق `Display` و `Debug` مسبقًا لتتمكن دوال `Printable` الافتراضية من استخدام `{}` و `{:?}` على `self`.
- **الثوابت المرتبطة و `?Sized`:** تربط `const MAX_FRAME: usize` ثابتًا بكل تنفيذ، بينما يفتح `T: ?Sized` الباب للأنواع غير معلومة الحجم (`str` و `[u8]`) خلف مرجع `&T`:

```rust
trait Protocol {
    const MAX_FRAME: usize = 1024;
    fn id(&self) -> u8;
}
struct FastProto;
impl Protocol for FastProto {
    const MAX_FRAME: usize = 4096;
    fn id(&self) -> u8 {
        1
    }
}
println!("id={} max={}", FastProto.id(), FastProto::MAX_FRAME);
// id=1 max=4096
```

يربط الثابت `MAX_FRAME` قيمةً افتراضيةً (`1024`) بسمة `Protocol`، ويتجاوزها `FastProto` إلى `4096` فتُقرأ مباشرةً عبر `FastProto::MAX_FRAME` دون تخصيص أي كائن إضافي.

أما القيد **`T: ?Sized`** فيسمح بقبول أنواع غير معلومة الحجم وقت الترجمة (مثل `str` و `[u8]`) خلف مرجع `&T`:

```rust
fn byte_size_of_val<T: ?Sized>(val: &T) -> usize {
    std::mem::size_of_val(val)
}
println!("bytes={}", byte_size_of_val("rust"));
// bytes=4
```

يفتح القيد `T: ?Sized` في `byte_size_of_val` قبول أنواع غير معلومة الحجم وقت الترجمة مثل `str` خلف مرجع `&T`، فتحسب `std::mem::size_of_val(val)` حجم `"rust"` وقت التشغيل وتطبع `bytes=4`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **التخصيص الأحادي:** يزيل أي استدعاء غير مباشر ويمكّن الدمج الداخلي (`Inlining`)، لكنه يزيد حجم الملف التنفيذي وزمن الترجمة مع كثرة الأنواع الملموسة — عالج الدوال الضخمة بفصل قشرة عامة صغيرة تستدعي دالة داخلية غير عامة.
- **حدود `const generics` والتعميم الساكن:** عندما يتحدد الطول **ديناميكيًا وقت التشغيل** (مثل حزمة قادمة من الشبكة) أو تحتاج مجموعة غير متجانسة من أنواع مختلفة وقت التشغيل، يتوقف التعميم الساكن وتنتقل إلى `&[T]` / `Vec<T>` أو `dyn Trait` في الدرس التالي.

## خطأ شائع

> **الخطأ:** كتابة `impl<T: Summarize> AuditLog for T` ثم إضافة `impl AuditLog for Alert` لتخصيص `Alert`، أو الظن أن `-> impl Trait` يسمح بإرجاع نوعين مختلفين في `if/else`.
> **التصحيح:** Rust المستقرة لا تدعم التخصيص المتداخل فترفضه بـ `E0119` (استخدم **دالة افتراضية** داخل السمة للتخصيص الاختياري)؛ و `-> impl Trait` يعيد نوعًا ملموسًا **واحدًا** فقط (لا `dyn Trait`).

## توقّع النتيجة

ما الذي سيطبعه البرنامج التالي؟

```rust
trait Tag {
    fn label(&self) -> &'static str {
        "default"
    }
}
struct Plain;
struct Custom;
impl Tag for Plain {}
impl Tag for Custom {
    fn label(&self) -> &'static str {
        "custom"
    }
}
println!("{} | {}", Plain.label(), Custom.label());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`default | custom`**؛ `Plain` ورث الدالة الافتراضية، بينما أعاد `Custom` تعريفها فأُخذت نسخته عند التخصيص الأحادي.
</details>

## تحدي

عرّف سمة `Scorable` بدالة `fn raw(&self) -> u32` ودالة افتراضية `fn passed(&self) -> bool { self.raw() >= 50 }`، ثم تطبيقًا شاملًا لسمة `Report` (`fn summary(&self) -> String`) لكل `T: Scorable`، ودالة `print_report<T>(x: &T) where T: Report` واختبرها على `Exam(75)`.

<details>
<summary>الحل المقترح</summary>

نجمع تعريف `Scorable` مع الدالة الافتراضية `passed`، ثم نعرّف `Report` مع التنفيذ الشامل `impl<T: Scorable> Report for T` بحيث يحصل `Exam(75)` على `summary()` تلقائيًا دون كتابة `impl Report for Exam`:

```rust
trait Scorable {
    fn raw(&self) -> u32;
    fn passed(&self) -> bool {
        self.raw() >= 50
    }
}

trait Report {
    fn summary(&self) -> String;
}

impl<T: Scorable> Report for T {
    fn summary(&self) -> String {
        format!("score={} pass={}", self.raw(), self.passed())
    }
}

struct Exam(u32);

impl Scorable for Exam {
    fn raw(&self) -> u32 {
        self.0
    }
}

fn print_report<T>(item: &T)
where
    T: Report,
{
    println!("{}", item.summary());
}

let exam = Exam(75);
print_report(&exam);
// score=75 pass=true
```

يكتفي `Exam` بتطبيق `raw(&self)` ليرث `passed(&self)` افتراضيًا، ويمنحه التنفيذ الشامل `impl<T: Scorable> Report for T` دالة `summary()` تلقائيًا، فيطبع `print_report(&exam)` النتيجة `score=75 pass=true`.

</details>

---

- التعميم والسمات يمنحانك تجريدًا صفري التكلفة؛ استخدم `where` عند تعدد القيود، و `::<T>` عند غموض الاستنتاج، وقشرة عامة رقيقة لتجنّب تضخم الثنائي.
- `const generics` (`const N: usize`) تُدخل الطول في هوية النوع لمنع خلط الأبعاد وقت الترجمة (`E0308`)، و `impl Trait` في الإرجاع يعيد نوعًا معتمًا **وحيدًا** (مع `+ use<..>` في Rust 2024 لضبط الأعمار الملتقطة).
- `Blanket Impls` توسّع عائلات كاملة من الأنواع (مثل منح `Into` تلقائيًا من `From`)؛ وطبّق السمات والقيود عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 10)](https://doc.rust-lang.org/book/)، [The Rust Reference — Const Generics](https://doc.rust-lang.org/reference/items/generics.html#const-generics)، [The Rust Reference — Impl Trait & Precise Capturing](https://doc.rust-lang.org/reference/types/impl-trait.html)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](01-structs-enums-and-adts.md) | **التالي:** [2.3 الأنواع المرتبطة وكائنات السمات](03-associated-types-and-trait-objects.md) | **الدليل:** [دليل المستوى](./README.md)
