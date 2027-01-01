# 3.2 هندسة الأخطاء ومعماريتها (`Result`, `thiserror`, `anyhow`)

في Rust لا توجد استثناءات خفية (`Exceptions`)؛ كل فشل قابل للاسترداد يُمثَّل صراحةً بنوع **`Result<T, E>`** ويُمرَّر للأعلى بعامل التمرير **`?`**. والقاعدة المعمارية الذهبية هي: **أخطاء مُنمَّطة هرميًا (`enum` + `thiserror`) للمكتبات، وسياق مرن (`anyhow`) للتطبيقات النهائية** — أمّا احتواء الذعر (`catch_unwind`) وأدوات التشخيص فنُفرد لها [الدرس 3.2ب](02b-panic-containment-and-diagnostics.md).

**خريطة الدرس:** نبني نوع خطأ مكتبة خطوةً بخطوة (`enum` + `Display` ثم `Error::source()` ثم `From` مع `?`)، ونفهم قيد `+ 'static`، ثم نفصل `thiserror` للمكتبات عن `anyhow` للتطبيقات، ونختم بقسم متقدم اختياري يفكّك تواقيع `Display` و `Error::source()`.

## 1. تعريف نوع خطأ مخصّص ورسالة `Display`

**المشكلة في جملة:** إعادة نص خام مثل `Result<u16, String>` تجبر المستدعي على تحليل النصوص وتمنعه من اتخاذ قرار برمجي دقيق عند كل حالة خطأ.

**تشبيه حسي واضح:** فكّر في `enum` الأخطاء كـ **رموز إنذار مرقّمة في لوحة تحكم طائرة** (نفاد وقود، عطل مستشعر)، بينما تترجم السمة **`Display`** كل رمز إلى جملة مفهومة يقرأها الطيار.

**كود قصير:** نعرّف تعداد خطأ بحالتين ونطبّق عليه `fmt::Display`:

```rust
enum ConfigError {
    EmptyInput,
    OutOfRange(u16),
}
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "فارغ"),
            Self::OutOfRange(port) => write!(f, "خارج النطاق: {port}"),
        }
    }
}
let msg = ConfigError::EmptyInput.to_string();
println!("{msg}/{}", ConfigError::OutOfRange(80));
// فارغ/خارج النطاق: 80
```

تمثيل الفشل عبر تعداد `enum` يتيح للمستدعي التمييز البرمجي الدقيق بين الحالات بدل تحليل نصوص عشوائية، وتنفيذ `fmt::Display` عبر `write!(f, ...)` يكتب الرسالة مباشرةً دون تخصيص `String` مؤقت ويمنحك `.to_string()` وتنسيق `{err}` تلقائيًا.

---

## 2. تغليف السبب الداخلي عبر `Error::source()` و `downcast_ref`

**المشكلة في جملة:** عندما يفشل تحليل رقم المنفذ بسبب `ParseIntError`، كيف نحتفظ بهذا السبب الداخلي لأدوات التسجيل دون طباعة رسالته مرتين؟

**تشبيه حسي واضح:** الأمر يشبه **تقرير حادث متسلسل الحلقات**: كل طبقة تكتب وصفها فقط («فشل تحليل المهلة»)، وتُشير ببطاقة مرجعية (`source()`) إلى التقرير الأدنى («حرف غير رقمي») بدل نسخه داخل نصها.

**كود قصير:** يغلّف `TimeoutError` خطأ `ParseIntError` ويعيده عبر `Error::source()`:

```rust
use std::{error::Error, fmt, num::ParseIntError};
#[derive(Debug)]
struct TimeoutError(ParseIntError);
impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "فشل تحليل المهلة")
    }
}
impl Error for TimeoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}
let err = TimeoutError("abc".parse::<u32>().unwrap_err());
println!("ok={}", err.source().unwrap().downcast_ref::<ParseIntError>().is_some()); // ok=true
```

يكتب `Display` وصف الطبقة الحالية فقط (منعًا لتكرار رسالة السبب عبر الطبقات)، بينما تُعيد `Error::source()` السبب الداخلي كـ `&(dyn Error + 'static)` ليتمكّن التشخيص من استرجاع `ParseIntError` بأمان عبر `downcast_ref::<ParseIntError>()`.

---

## مثال عملي: التحويل التلقائي بـ `From` وعامل التمرير `?`

**المشكلة في جملة:** تحويل كل خطأ داخلي يدويًا عبر `.map_err(...)` يملأ منطق الأعمال بتفاصيل مكررة.

**تشبيه حسي واضح:** السمة **`From`** تعمل كـ **محوّل مقابس قياسي** مركّب مسبقًا؛ ما إن توصّل عامل التمرير **`?`** حتى يحوّل الخطأ الأدنى إلى خطأ مكتبتك ويعيد `Err(...)` مبكرًا تلقائيًا.

**كود قصير:** تنفيذ `From<ParseIntError>` يتيح استخدام `?` مباشرةً على `trimmed.parse()?`:

```rust
#[derive(Debug, PartialEq)]
enum BindPortError {
    EmptyInput,
    InvalidPort(std::num::ParseIntError),
    OutOfRange(u16),
}
impl From<std::num::ParseIntError> for BindPortError {
    fn from(err: std::num::ParseIntError) -> Self {
        Self::InvalidPort(err)
    }
}
let err: BindPortError = "abc".parse::<u16>().unwrap_err().into();
let ok = matches!(err, BindPortError::InvalidPort(_));
let out = BindPortError::OutOfRange(80);
println!("{ok} | {out:?} | {:?}", BindPortError::EmptyInput); // true | OutOfRange(80) | EmptyInput
```

تنفيذ `From<ParseIntError>` يربط خطأ التحليل تلقائيًا بحالة `BindPortError::InvalidPort`، فيعمل التحويل عبر `.into()` (وعبر `?` تلقائيًا) دون تكرار `.map_err(...)` عند كل استدعاء.

والآن نستخدم هذا التحويل التلقائي داخل `parse_bind_port` مع معامل `?` للتحويل الرقمي وفحص نطاق المنفذ بوضوح:

```rust
#[derive(Debug, PartialEq)]
enum PortErr {
    InvalidPort(std::num::ParseIntError),
    OutOfRange(u16),
}
impl From<std::num::ParseIntError> for PortErr {
    fn from(err: std::num::ParseIntError) -> Self {
        Self::InvalidPort(err)
    }
}
fn parse_bind_port(raw: &str) -> Result<u16, PortErr> {
    let port: u16 = raw.trim().parse()?;
    (port >= 1024).then_some(port).ok_or(PortErr::OutOfRange(port))
}
println!("{:?} | {:?}", parse_bind_port("8080"), parse_bind_port("80"));
// Ok(8080) | Err(OutOfRange(80))
```

عند فشل `raw.trim().parse()?` يستدعي `?` دالة `From::from` تلقائيًا ليعيد `Err(PortErr::InvalidPort(...))` فورًا، وعند النجاح يفحص السطر التالي شرط النطاق `port >= 1024` ويعيد `Ok(port)` أو `Err(PortErr::OutOfRange(port))`.

---

## 3. قيد الملكية `+ 'static` (خطأ قريب: خطأ مستعار)

**المشكلة في جملة:** لماذا يرفض المترجم إرجاع خطأ يحتوي على مرجع مستعار `&'a str` من داخل `Error::source()`؟

**تشبيه حسي واضح:** استرجاع النوع الأصلي عبر `downcast_ref` يشبه **مطابقة رقم بطاقة هوية فريدة (`TypeId`)**؛ ولأن المترجم يُسقط الأعمار عند توليد `TypeId`، تشترط `source()` أن يكون الخطأ مالكًا لبياناته (`'static`).

**كود قصير:** إرجاع خطأ يحمل مرجعًا مستعارًا من `source()` يفشل وقت الترجمة:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ خطأ مدة صلاحية: `Error::source` تتطلب `&(dyn Error + 'static)` وليس مرجعًا مؤقتًا `'a`
use std::{error::Error, fmt};
#[derive(Debug)]
struct Wrapper<'a>(&'a dyn Error);
impl fmt::Display for Wrapper<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "غلاف خطأ")
    }
}
impl Error for Wrapper<'_> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0) // ❌ lifetime error: `self.0` ليس `'static`
    }
}
```

**لماذا يفشل؟** لأن `self.0` يحمل عمرًا مستعارًا لا يفي بقيد `'static` في `Error::source()`. اجعل أنواع الأخطاء دائمًا مالكة لبياناتها (`String` أو `Cow<'static, str>` أو أخطاء قياسية `'static`)، وتذكّر أن `anyhow::Error` يشترط أيضًا `Send + Sync + 'static` فلا يقبل `Rc<T>` أو `RefCell<T>`.

---

## 4. `thiserror` للمكتبات مقابل `anyhow` للتطبيقات

### أ) داخل المكتبة (`thiserror`): توليد تلقائي بلا كود متكرر

**المشكلة في جملة:** كتابة `Display` و `Error::source()` و `From` يدويًا لكل تعداد أخطاء في مكتبة كبيرة تستهلك عشرات الأسطر المتكررة.

**تشبيه حسي واضح:** حزمة **`thiserror`** تعمل كـ **طابعة قوالب وقت الترجمة**: تكتب نية كل حالة (`#[error("...")]` و `#[from]`) فتولّد التطبيقات القياسية بصفر تكلفة تشغيلية.

**كود قصير:** نعرّف تعداد خطأ مكتبة باستخدام `thiserror::Error`:

```rust
// [خارجي: يتطلب حزمة thiserror]
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("الإعداد فارغ")]
    EmptyInput,
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] std::num::ParseIntError),
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),
}
```

تولّد `#[derive(thiserror::Error)]` تطبيقات `Display` و`std::error::Error` تلقائيًا، وتربط `#[from]` كلًا من `From<InnerErr>` و`Error::source()` دون تكرار `{0}` في رسالة `#[error]`، بينما تفوّض `#[error(transparent)]` العرض والسبب مباشرةً إلى الخطأ الداخلي.

والآن نستخدم `ConfigError` داخل دالة `parse_port` التي تفحص فراغ المدخل بشرط `if` صريح ثم تحوّل خطأ `parse()` تلقائيًا عبر `?`:

```rust
// [خارجي: يتطلب حزمة thiserror]
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("الإعداد فارغ")]
    EmptyInput,
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] std::num::ParseIntError),
}
pub fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptyInput);
    }
    Ok(trimmed.parse()?)
}
```

فحص `trimmed.is_empty()` أولًا يميّز المدخل الفارغ صراحةً بـ `ConfigError::EmptyInput` قبل استدعاء `trimmed.parse()?` الذي يحوّل `ParseIntError` تلقائيًا إلى `ConfigError::InvalidPort` بفضل سمة `#[from]`.

### ب) داخل التطبيق (`anyhow`): تجميع الأخطاء وإرفاق السياق

**المشكلة في جملة:** في أداة سطر أوامر (`CLI`) أو خدمة نهائية تتعدد مصادر الفشل ونريد تسجيل سلسلة السبب بالسياق بدل بناء `enum` ضخم لكل خطأ.

**تشبيه حسي واضح:** النوع **`anyhow::Result<T>`** يشبه **مظروف حوادث موحّد** يستقبل أي خطأ قياسي ويسمح لكل دالة بإلصاق ورقة سياق (`.with_context(|| ...)`) فوقه.

**كود قصير:** نستخدم `anyhow::Context` مع دالة مغلقة كسولة `.with_context(|| ...)`:

```rust
// [خارجي: يتطلب حزمة anyhow]
use anyhow::Context;

fn parse_cli_port(raw: &str) -> Result<u16, std::num::ParseIntError> {
    raw.trim().parse()
}

fn run_app(raw: &str) -> anyhow::Result<()> {
    let port = parse_cli_port(raw).with_context(|| format!("فشل قراءة المنفذ '{raw}'"))?;
    println!("تشغيل الخادم على {port}");
    // تشغيل الخادم على 8080
    Ok(())
}
```

استخدام الدالة المغلقة الكسولة `.with_context(|| format!(...))` بدل `.context(format!(...))` يمنع تخصيص `String` في المسار الناجح ولا يبني السياق إلا عند حدوث الخطأ فعلًا، ثم يغلّف `?` خطأ `ParseIntError` داخل `anyhow::Error`.

راجع التطبيق العملي (`ConfigError` و`ServiceConfig` و`parse_port`) في [`examples/level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) و[`examples/level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs) ومختبر [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs).

### خطأ قريب: استخدام `?` داخل دالة تُرجع `()`

عامل الانتشار المبكّر `?` يشترط أن يكون نوع إرجاع الدالة المحيطة متوافقًا مع `Result` أو `Option`:

```rust
// ❌ استخدام `?` داخل دالة تُرجع `()` وليس `Result` أو `Option`
fn load_timeout_ms() {
    let _ms: u32 = "2500".parse()?; // خطأ ترجمة E0277: عامل `?` لا يعمل في دالة تعيد `()`!
}
load_timeout_ms();
```

**لماذا يفشل؟** عامل **`?`** يعيد مبكرًا قيمة `Err(e.into())`؛ لذا يجب أن يكون نوع إرجاع الدالة `Result<_, E>` أو `Option<_>`.

---

## مقارنة: مكتبة (`thiserror`) مقابل تطبيق (`anyhow`) مقابل `panic!`

يوضّح الجدول التالي الفارق العملي بين أدوات التعامل مع الفشل ومتى نختار كل أداة:

| الأداة / النمط | متى تستخدمه؟ | السبب الهندسي |
| --- | --- | --- |
| **`enum` + `thiserror`** | **المكتبات (Libraries)** والحدود الداخلية | المستدعي يستطيع عمل `match` على نوع الخطأ واتخاذ قرار دقيق |
| **`anyhow::Result<T>`** | **التطبيقات النهائية (Binaries / CLIs / Services)** | لا حاجة لمطابقة كل نوع؛ يكفي تسجيل السلسلة الكاملة بـ `.with_context(...)` |
| **`panic!` / `expect`** | **فقط** عند خرق ثابت داخلي (Bug مستحيل منطقيًا) | لا تستخدمه مع مدخلات خارجية أبدًا |

---

## قسم متقدم يمكن تخطيه: تشريح توقيعَي `Display` و `Error::source()`

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند مراجعة التواقيع التفصيلية للسمات القياسية.

| الجزء في التوقيع | المعنى الدقيق | لماذا كُتب بهذه الصورة تحديدًا؟ |
| --- | --- | --- |
| **`f: &mut fmt::Formatter<'_>`** | مرجع قابل للتعديل لمُنسّق الإخراج بعمر مجهول | `'_` تُظهر وجود عمر مستعار وتترك للمترجم استنتاجه |
| **`Option<&(dyn Error + 'static)>`** | جذر بلا سبب (`None`) أو غلاف لسبب أعمق (`Some`) | يسمح بالسير على سلسلة الأخطاء حتى السبب الأصلي مع دعم `downcast_ref` عبر `TypeId` |

- **حجم نوع الخطأ وبيئة `no_std` (دون المكتبة القياسية):** حجم `Result<T, E>` يساوي `max(size_of::<T>(), size_of::<E>())` + الوسم؛ إذا تجاوز `E` نحو 128 بايت في مسار ساخن غلّفه داخل `Box<LargeError>`. ومنذ Rust 1.81 استقرّت `core::error::Error` للعمل في بيئات `no_std`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نُميّز بين خطأ المكتبة وخطأ التطبيق؟** لو أرجعت مكتبتك `anyhow::Error` لفقد المستدعي القدرة على التمييز البرمجي بين `RateLimited` و `InvalidToken`.
- **منع تسريب الأخطاء (`Error Leakage`):** افصل دائمًا بين **الخطأ التشخيصي الداخلي** (سلسلة `source()` الكاملة تُسجَّل داخليًا) وبين **رسالة الخطأ للعميل** (رمز حالة ورسالة عامة مُعقَّمة).

## خطأ شائع

> **الخطأ:** استخدام `.unwrap()` في كود الإنتاج لقراءة ملفات أو تحليل مدخلات مستخدم أو شبكة.
> **التصحيح:** أي إدخال خارجي سيفشل حتمًا وسيُسقط خدمتك؛ مرّر الخطأ بـ `?` أو عالجه بـ `match`/`unwrap_or_else`، واحصر `.expect("سبب استحالة الفشل")` في الثوابت المضمونة فقط.

## توقّع النتيجة

ما ناتج تنفيذ الدالة `divide_and_double` مع المدخلات `(10, 0)`؟

```rust
fn safe_div(numerator: i32, denominator: i32) -> Result<i32, &'static str> {
    if denominator == 0 {
        Err("قسمة على صفر")
    } else {
        Ok(numerator / denominator)
    }
}
fn divide_and_double(numerator: i32, denominator: i32) -> Result<i32, &'static str> {
    let quotient = safe_div(numerator, denominator)?;
    Ok(quotient * 2)
}
println!("{:?}", divide_and_double(10, 0));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Err("قسمة على صفر")`**؛ لأن `?` أوقف تنفيذ `divide_and_double` فورًا عند السطر الأول وأرجع قيمة الخطأ `Err` دون الوصول إلى `quotient * 2`.

</details>

## تحدي

عرّف `enum AuthError { EmptyToken, TooShort(usize) }` يطبّق `Display` و `std::error::Error`، ثم اكتب دالة `validate_token(token: &str) -> Result<&str, AuthError>` ترفض النص الفارغ بـ `EmptyToken` والنص الأقصر من 8 أحرف بـ `TooShort(len)`، وتُرجع `Ok(token)` خلاف ذلك.

<details>
<summary>الحل المقترح</summary>

نوحّد تعريف `AuthError` وتطبيقَي `Display` و`std::error::Error` مع دالة التحقق `validate_token` في كتلة واحدة متماسكة ونختبر الحالات الثلاث:

```rust
#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    EmptyToken,
    TooShort(usize),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyToken => write!(f, "الرمز فارغ"),
            Self::TooShort(len) => write!(f, "الرمز قصير جدًا: طوله {len} أقل من 8"),
        }
    }
}

impl std::error::Error for AuthError {}

pub fn validate_token(token: &str) -> Result<&str, AuthError> {
    match token.len() {
        0 => Err(AuthError::EmptyToken),
        len if len < 8 => Err(AuthError::TooShort(len)),
        _ => Ok(token),
    }
}

println!(
    "empty={:?} | short={:?} | ok={:?}",
    validate_token(""),
    validate_token("abc123"),
    validate_token("token-123456"),
);
// empty=Err(EmptyToken) | short=Err(TooShort(6)) | ok=Ok("token-123456")
```

تنفيذ `Display` و`std::error::Error` لـ `AuthError` يدمجه مباشرةً مع `?` ومنظومة الأخطاء القياسية، بينما تميّز `validate_token` بين الفراغ والطول الناقص وتعيد `Ok(token)` كمرجع مستعار بلا أي تخصيص جديد على الكومة.

</details>

---

- في المكتبات: صمّم هرمية أخطاء مُنمَّطة ومالكة لبياناتها (`'static`) بـ `enum` + `thiserror` مع تطبيق `Error::source()` و `From` دون تكرار رسالة السبب في `Display`.
- في التطبيقات: استخدم `anyhow::Result` مع `.with_context(...)`، وافصل السجل التشخيصي الداخلي عن رسالة العميل المُعقَّمة.
- غلّف أنواع الأخطاء الضخمة داخل `Box<LargeError>`، وانتقل إلى [3.2ب](02b-panic-containment-and-diagnostics.md) لاحتواء الذعر وأدوات التشخيص.

**المصادر:** [The Rust Programming Language (Ch. 9)](https://doc.rust-lang.org/book/)، [The Rust Reference (Trait object lifetime bounds)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 4)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 4)](https://rust-for-rustaceans.com/) | **السابق:** [3.1 Cargo ومساحات العمل (`Workspaces`)](01-cargo-and-workspaces.md) | **التالي:** [3.2ب احتواء الذعر وأدوات التشخيص](02b-panic-containment-and-diagnostics.md) | **الدليل:** [دليل المستوى](./README.md)
