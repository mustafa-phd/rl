# 3.2 هندسة الأخطاء ومعماريتها (`Result`, `thiserror`, `anyhow`)

في Rust لا توجد استثناءات خفية (Exceptions)؛ كل فشل قابل للاسترداد يُمثَّل صراحةً بـ **`Result<T, E>`** ويُمرَّر للأعلى بعامل **`?`**. والقاعدة المعمارية الذهبية هي: **أخطاء مُنمَّطة هرميًا (`enum` + `thiserror`) للمكتبات، وسياق مرن (`anyhow`) للتطبيقات النهائية** — أمّا احتواء الذعر (`catch_unwind`) وأدوات التشخيص الإنتاجية فنُفرد لها [الدرس 3.2ب](02b-panic-containment-and-diagnostics.md).

**خريطة الدرس:** نبدأ بتشريح لبنات نوع الخطأ القياسي (`Display` و `Error::source()` مع `+ 'static` و `From` مع `?`)، ثم نبني هرمية أخطاء مكتبة متكاملة، ثم نفصل `thiserror` للمكتبات عن `anyhow` للتطبيقات، ونختم بحدود التصميم والخطأ الشائع.

## لبنات بناء الأخطاء من المبادئ الأولى: `Formatter<'_>` و `Option<&(dyn Error + 'static)>`

لبناء نوع خطأ قياسي في Rust، نطبّق ثلاث سمات مترابطة: **`Display`** لرسالة المستخدم، و **`std::error::Error`** لتعريض السبب الداخلي عبر `source()`، و **`From`** لتمكين التحويل التلقائي بعامل **`?`**. تفكيك التوقيعين يزيل أي التباس:

| الجزء في التوقيع | المعنى الدقيق من المبادئ الأولى | لماذا كُتب بهذه الصورة تحديدًا؟ |
| --- | --- | --- |
| **`f: &mut fmt::Formatter<'_>`** | مرجع قابل للتعديل لمُنسّق الإخراج يحمل عمرًا مجهولًا (`'_`) | `Formatter<'a>` يملك معامل عمر؛ كتابة `'_` تُظهر وجود عمر مستعار وتترك للمترجم استنتاجه |
| **`Option<...>`** | الخطأ قد يكون **جذرًا** بلا سبب داخلي (`None`) أو **غلافًا** لخطأ أعمق (`Some(cause)`) | يتيح السير على سلسلة الأخطاء خطوةً بخطوة حتى السبب الأصلي |
| **`&(...)`** | مرجع مستعار مشترك لسبب الخطأ يعيش بقدر عمر `&self` | يمنع نقل ملكية الخطأ الداخلي أو نسخه عند الفحص أو التسجيل |
| **`dyn std::error::Error`** | **كائن سمة (Trait Object)** بتوزيع ديناميكي | لأن كل متغير في `enum` قد يغلّف نوع خطأ مختلفًا (`ParseIntError`، `io::Error`، إلخ) |
| **`+ 'static`** | قيد عمر كائن السمة: النوع خلف `dyn Error` لا يحتوي مراجع مؤقتة | لأن دالة `downcast_ref::<T>()` تعتمد على `Any::TypeId` التي لا تصح إلا للأنواع `'static` |

### 1. تطبيق `Display`: رسالة بشرية واضحة

نبدأ بأصغر خطوة: نوع خطأ يطبّق `Debug` و `Display` لكتابة رسالة واضحة عبر `write!(f, ...)`:

```rust
use std::fmt;

#[derive(Debug)]
struct EmptyInput;
impl fmt::Display for EmptyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "الإعداد فارغ")
    }
}
assert_eq!(EmptyInput.to_string(), "الإعداد فارغ");
```

### 2. تطبيق `Error::source()` وفحص السبب عبر `downcast_ref`

عندما يغلّف خطؤك خطأً أدنى، تُعيد `Error::source()` مرجعًا من نوع `Option<&(dyn Error + 'static)>` يتيح السير على سلسلة الأسباب واسترجاع النوع الأصلي بأمان بفضل قيد `+ 'static`:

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
let cause = err.source().expect("يوجد سبب داخلي");
assert!(cause.downcast_ref::<ParseIntError>().is_some());
println!("{err} -> {cause}");
// فشل تحليل المهلة -> invalid digit found in string
```

## مثال عملي: هرمية أخطاء مكتبة مع `From` وعامل التمرير `?`

عندما يجمع تعداد أخطاء المكتبة أكثر من سبب فشل، لا يكفي تطبيق `Display` و `Error::source()` وحدها لتبسيط كود الدوال.

بمجرد تطبيق السمة **`From<ParseIntError>`** على نوع خطأ المكتبة، يستطيع عامل **`?`** تحويل أخطاء الطبقة الدنيا تلقائيًا إلى المتغيّر المناسب دون تكرار `map_err` في كل سطر.

لاحظ كيف يلتزم المثال التالي بقاعدة عدم تكرار رسالة الخطأ الداخلي داخل `Display` لأن `source()` يعرّضه بالفعل:

```rust
use std::{fmt, num::ParseIntError};

#[derive(Debug)]
enum ConfigError { EmptyInput, InvalidPort(ParseIntError), OutOfRange(u16) }

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "الإعداد فارغ"),
            Self::InvalidPort(_) => write!(f, "منفذ غير رقمي"),
            Self::OutOfRange(p) => write!(f, "المنفذ {p} خارج النطاق (1024..=65535)"),
        }
    }
}
impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self { Self::InvalidPort(e) => Some(e), _ => None }
    }
}
impl From<ParseIntError> for ConfigError {
    fn from(e: ParseIntError) -> Self { Self::InvalidPort(e) }
}

let err: ConfigError = "abc".parse::<u16>().unwrap_err().into();
assert_eq!(ConfigError::EmptyInput.to_string(), "الإعداد فارغ");
assert_eq!(ConfigError::OutOfRange(80).to_string(), "المنفذ 80 خارج النطاق (1024..=65535)");
assert!(std::error::Error::source(&err).is_some());
println!("{err}");
// منفذ غير رقمي
```

والآن تستفيد دالة `parse_port` من تطبيق `From<ParseIntError>` مباشرةً عبر عامل `?`:

```rust
use std::num::ParseIntError;

#[derive(Debug, PartialEq)]
enum BindPortError { EmptyInput, InvalidPort(ParseIntError), OutOfRange(u16) }

impl From<ParseIntError> for BindPortError {
    fn from(e: ParseIntError) -> Self { Self::InvalidPort(e) }
}

fn parse_port(raw: &str) -> Result<u16, BindPortError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BindPortError::EmptyInput);
    }
    let port: u16 = trimmed.parse()?; // يستدعي From<ParseIntError> تلقائيًا
    if port < 1024 {
        return Err(BindPortError::OutOfRange(port));
    }
    Ok(port)
}

assert_eq!(parse_port("8080"), Ok(8080));
assert_eq!(parse_port("80"), Err(BindPortError::OutOfRange(80)));
println!("port_8080={}", parse_port("8080").unwrap());
// port_8080=8080
```

### خطأ قريب (Near-Miss): خطأ مستعار يخالف قيد `+ 'static`

يفشل المثال التالي في الترجمة لأن الخطأ الداخلي يستعير مرجعًا مؤقتًا `&'a str` لا يحقق قيد `+ 'static` المطلوب في `Error::source()`:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ خطأ قريب: خطأ يحمل مرجعًا مستعارًا `&'a str` لا يحقق `+ 'static` فلا يمكن إرجاعه من `source()`
use std::error::Error;
use std::fmt;

#[derive(Debug)]
struct BorrowedErr<'a>(&'a str);
impl fmt::Display for BorrowedErr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}
impl Error for BorrowedErr<'_> {}

#[derive(Debug)]
struct Wrapper<'a>(BorrowedErr<'a>);
impl fmt::Display for Wrapper<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "غلاف خطأ") }
}
impl<'a> Error for Wrapper<'a> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0) // خطأ ترجمة: lifetime may not live long enough (`'a` must outlive `'static`)
    }
}
```

**القاعدة الهندسية (أخطاء مالكة لبياناتها):** اجعل أنواع الأخطاء دائمًا مالكة لبياناتها (`'static` مثل `String` أو `Cow<'static, str>` أو أخطاء قياسية)، وتذكّر أن `anyhow::Error` يتطلب أيضًا القيد `Error + Send + Sync + 'static`؛ لذا أي خطأ يحوي نوعًا أحادي الخيط مثل `Rc<T>` أو `RefCell<T>` يفشل تحويله إلى `anyhow::Error`.

```text
  ParseIntError (سبب جذري، 'static)
        │  عبر عامل `?` -> From<ParseIntError>::from
        ▼
  ConfigError::InvalidPort(e)   [مكتبة: enum + Display + Error::source() = Some(e)]
        │  عبر عامل `?` + .with_context(...)
        ▼
  anyhow::Error                 [تطبيق: سلسلة سياق بشرية غنية]
        │  err.source() -> downcast_ref::<ParseIntError>()
        ▼  (يتطلب +'static لأن TypeId لا يحمل الأعمار)
```

---

## `thiserror` للمكتبات مقابل `anyhow` للتطبيقات

### 1. داخل المكتبة (`thiserror`): توليد تلقائي بلا تكرار

تختصر حزمة **`thiserror`** تطبيقات `Display` و `Error::source` و `From` اليدوية عبر سمات تصريحية فوق التعداد:
- **`#[derive(thiserror::Error)]` و `#[error("...")]`:** تولّد `Display` و `std::error::Error` لكل متغيّر.
- **`#[from]` و `#[source]`:** تولّد `From<InnerErr>` وتربط `Error::source()` تلقائيًا (دون تكرار `{0}` داخل `#[error("...")]` حتى لا تُطبع رسالة السبب مرتين).
- **`#[error(transparent)]`:** تفوّض `Display` و `source()` مباشرةً إلى الخطأ المغلَّف للأغلفة الشفافة.

```rust
// [خارجي: يتطلب حزمة thiserror]
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("الإعداد فارغ")]
    EmptyInput,
    // قاعدة عدم التكرار: لا تكتب `{0}` في #[error(...)] عندما يُعرَّض السبب عبر #[from]
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] std::num::ParseIntError),
    // #[error(transparent)] يفوّض Display و source() مباشرةً للخطأ المغلَّف
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptyInput);
    }
    Ok(trimmed.parse()?)
}
```

### 2. داخل التطبيق (`anyhow`): تجميع الأخطاء وإرفاق السياق

عند حدود التطبيق النهائي (`CLI` أو خدمة)، لا تحتاج إلى `match` على كل نوع خطأ فرعي؛ بل تجمع **`anyhow::Result<T>`** أي خطأ قياسي وتضيف سياقًا بشريًا واضحًا عبر **`.with_context(|| ...)`**:

```rust
// [خارجي: يتطلب حزمة anyhow]
use anyhow::Context;

fn parse_port(raw: &str) -> Result<u16, std::num::ParseIntError> {
    raw.trim().parse()
}

fn run_app(raw: &str) -> anyhow::Result<()> {
    let port = parse_port(raw).with_context(|| format!("فشل قراءة المنفذ '{raw}'"))?;
    println!("تشغيل الخادم على {port}");
    Ok(())
}
```

- **لماذا لا نكرّر `{0}` في `#[error("...")]` مع `source()`؟** كتابة `#[error("منفذ غير رقمي: {0}")]` مع `#[from]` تجعل أدوات عرض السلسلة (`{:#}` أو `{:?}` في `anyhow`) تطبع الغلاف ثم تمشي على `source()` فتكرّر رسالة `ParseIntError` **مرتين**! اكتب وصف الطبقة الحالية فقط، أو استخدم `#[error(transparent)]`.

> **تطبيق عملي قابل للتشغيل:** جرّب أخطاء المكتبة بـ `thiserror` في [`level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) وسلسلة سياق `anyhow` في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-cli
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `RetryBudgetError` (`Display` و `Error::source()` و `From<ParseIntError>`) ودالة `parse_retry_delay_ms` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss): استخدام `?` داخل دالة تُرجع `()`

عامل الانتشار المبكّر `?` يشترط أن يكون نوع إرجاع الدالة المحيطة متوافقًا مع `Result` أو `Option` حتى يتمكن من إعادة الخطأ للمستدعي:

```rust
// ❌ استخدام `?` داخل دالة تُرجع `()` وليس `Result` أو `Option`
fn load_timeout_ms() {
    let _ms: u32 = "2500".parse()?; // خطأ ترجمة E0277: عامل `?` لا يعمل في دالة تعيد `()`!
}

load_timeout_ms();
```

**لماذا يفشل؟** عامل **`?`** يعيد مبكرًا قيمة `Err(e.into())` من الدالة المحيطة؛ ولذلك يجب أن يكون نوع إرجاع الدالة `Result<_, E>` (أو `Option<_>`) ومتوافقًا عبر `From`.

## مقارنة: مكتبة (`thiserror`) مقابل تطبيق (`anyhow`) مقابل `panic!`

| الأداة / النمط | متى تستخدمه؟ | السبب الهندسي |
| --- | --- | --- |
| **`enum` + `thiserror`** | **المكتبات (Libraries)** والحدود الداخلية | المستدعي يستطيع عمل `match` على نوع الخطأ واتخاذ قرار (إعادة محاولة، رسالة مخصصة) |
| **`anyhow::Result<T>`** | **التطبيقات النهائية (Binaries / CLIs / Services)** | لا حاجة لمطابقة كل نوع خطأ؛ يكفي تسجيل السلسلة الكاملة بالسياق `.context(...)` |
| **`panic!` / `expect`** | **فقط** عند خرق ثابت داخلي (Bug مستحيل منطقيًا) | مع `panic = "unwind"` يفكّ المكدّس ويشغّل `Drop`، ومع `panic = "abort"` يُنهي العملية فورًا؛ لا تستخدمه أبدًا مع مدخلات خارجية |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نُميّز بين خطأ المكتبة وخطأ التطبيق؟** لو أرجعت مكتبتك `anyhow::Error`، فستفقد المستدعي القدرة على التمييز البرمجي بين `RateLimited` و `InvalidToken` إلا بتحليل نص الرسالة الهش.
- **حجم نوع الخطأ:** تذكّر أن `Result<T, E>` حجمه يساوي `max(size_of::<T>(), size_of::<E>())` + الوسم؛ إذا كان `E` ضخمًا جدًا (> 128 بايت) في مسار ساخن، غلّفه داخل `Box<LargeError>` لئلا يبطّئ المسار الناجح `Ok(T)`.
- **منع تسريب الأخطاء (`Error Leakage`):** في خدمات الإنتاج، افصل دائمًا بين **الخطأ التشخيصي الداخلي** (سلسلة `source()` الكاملة، استعلامات SQL، مسارات الملفات — تُسجَّل داخليًا) وبين **رسالة الخطأ الموجهة للعميل** (رمز حالة ورسالة عامة مُعقَّمة). لا تُرجع `{:?}` أو سلسلة `anyhow::Error` الخام في استجابة خارجية أبدًا.
- **بيئات `no_std` (`core::error::Error`):** منذ **Rust 1.81.0** استقرّت السمة **`core::error::Error`** داخل `core` (و `thiserror` v2 يدعمها عبر `default-features = false`)، مما يتيح بناء سلاسل `source()` كاملة بلا اعتماد على `std`.

## خطأ شائع

> **الخطأ:** استخدام `.unwrap()` في كود الإنتاج لقراءة ملفات أو تحليل مدخلات مستخدم أو شبكة.
> **التصحيح:** أي إدخال خارجي سيفشل حتمًا في الإنتاج وسيُسقط خدمتك (DoS)؛ مرّر الخطأ بـ `?` أو عالجه بـ `match`/`unwrap_or_else`، واحصر `.expect("سبب استحالة الفشل")` في الثوابت المضمونة فقط.

## توقّع النتيجة

ما ناتج تنفيذ الدالة `divide_and_double` مع المدخلات `(10, 0)`؟

```rust
fn safe_div(a: i32, b: i32) -> Result<i32, &'static str> {
    if b == 0 { Err("قسمة على صفر") } else { Ok(a / b) }
}

fn divide_and_double(a: i32, b: i32) -> Result<i32, &'static str> {
    let q = safe_div(a, b)?;
    Ok(q * 2)
}

println!("{:?}", divide_and_double(10, 0));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`Err("قسمة على صفر")`**؛ لأن `?` أوقف تنفيذ `divide_and_double` فورًا عند السطر الأول وأرجع الـ `Err` دون الوصول إلى `q * 2`.

</details>

## تحدي

عرّف `enum AuthError { EmptyToken, TooShort(usize) }` يطبّق `Display` و `std::error::Error`، ثم اكتب دالة `validate_token(t: &str) -> Result<&str, AuthError>` ترفض النص الفارغ بـ `EmptyToken` والنص الأقصر من 8 أحرف بـ `TooShort(len)`، وتُرجع `Ok(t)` خلاف ذلك.

<details>
<summary>الحل المقترح</summary>

```rust
use std::fmt;

#[derive(Debug, PartialEq)]
enum AuthError { EmptyToken, TooShort(usize) }

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyToken => write!(f, "الرمز فارغ"),
            Self::TooShort(n) => write!(f, "الرمز قصير جدًا ({n} أحرف)"),
        }
    }
}
impl std::error::Error for AuthError {}

fn validate_token(t: &str) -> Result<&str, AuthError> {
    if t.is_empty() {
        return Err(AuthError::EmptyToken);
    }
    if t.len() < 8 {
        return Err(AuthError::TooShort(t.len()));
    }
    Ok(t)
}

assert_eq!(validate_token(""), Err(AuthError::EmptyToken));
assert_eq!(validate_token("abc"), Err(AuthError::TooShort(3)));
assert_eq!(validate_token("token1234"), Ok("token1234"));
println!("auth errors ok");
// auth errors ok
```

</details>

---

- في المكتبات: صمّم هرمية أخطاء مُنمَّطة ومالكة لبياناتها (`'static`) بـ `enum` + `thiserror` مع تطبيق `Error::source()` و `From` دون تكرار رسالة السبب في `Display`.
- في التطبيقات: استخدم `anyhow::Result` مع `.with_context(...)`، وافصل السجل التشخيصي الداخلي عن رسالة العميل المُعقَّمة.
- غلّف أنواع الأخطاء الضخمة داخل `Box<LargeError>` لحماية حجم `Result<T, E>` على المسار الساخن، وانتقل إلى [3.2ب](02b-panic-containment-and-diagnostics.md) لاحتواء الذعر وأدوات التشخيص.

**المصادر:** [The Rust Programming Language (Ch. 9)](https://doc.rust-lang.org/book/)، [The Rust Reference (Trait object lifetime bounds)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 4)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 4)](https://rust-for-rustaceans.com/) | **السابق:** [3.1 Cargo ومساحات العمل (`Workspaces`)](01-cargo-and-workspaces.md) | **التالي:** [3.2ب احتواء الذعر وأدوات التشخيص](02b-panic-containment-and-diagnostics.md) | **الدليل:** [دليل المستوى](./README.md)
