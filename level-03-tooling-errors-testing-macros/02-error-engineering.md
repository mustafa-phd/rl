# 3.2 هندسة الأخطاء ومعماريتها (`Result`, `thiserror`, `anyhow`)

في Rust لا توجد استثناءات خفية (Exceptions)؛ كل فشل قابل للاسترداد يُمثَّل صراحةً بـ **`Result<T, E>`** ويُمرَّر للأعلى بعامل **`?`**، والقاعدة المعمارية الذهبية هي: **أخطاء مُنمَّطة هرميًا (`enum` + `thiserror`) للمكتبات، وسياق مرن (`anyhow`) للتطبيقات النهائية**.

## مثال عملي: هرمية أخطاء مكتبة نقية بـ `std::error::Error` و `From`

```rust
use std::fmt;
use std::num::ParseIntError;

// هرمية أخطاء مكتبة: كل حالة فشل محددة وقابلة للمطابقة (match) برمجيًا
#[derive(Debug)]
enum ConfigError {
    EmptyInput,
    InvalidPort(ParseIntError),
    OutOfRange(u16),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "الإعداد فارغ"),
            // لا تكرّر `{e}` هنا لأن `Error::source()` يعرّض السبب الداخلي بالفعل!
            Self::InvalidPort(_) => write!(f, "منفذ غير رقمي"),
            Self::OutOfRange(p) => write!(f, "المنفذ {p} خارج النطاق المسموح (1024..=65535)"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPort(e) => Some(e), // يحافظ على سلسلة الأسباب (Error Chain)
            _ => None,
        }
    }
}

// تحويل تلقائي يتيح استخدام `?` مباشرةً فوق ParseIntError
impl From<ParseIntError> for ConfigError {
    fn from(e: ParseIntError) -> Self { Self::InvalidPort(e) }
}

fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Err(ConfigError::EmptyInput); }
    let port: u16 = trimmed.parse()?; // يستدعي From<ParseIntError> تلقائيًا
    if port < 1024 { return Err(ConfigError::OutOfRange(port)); }
    Ok(port)
}

fn main() {
    assert_eq!(parse_port("8080").unwrap(), 8080);
    println!("خطأ متوقع: {}", parse_port("80").unwrap_err());
}
```

### تفكيك الصياغة من المبادئ الأولى: `Formatter<'_>` و `Option<&(dyn Error + 'static)>`

التوقيعان في `Display::fmt` و `Error::source` يجمعان رموزًا خاصة بـ Rust قد تبدو غامضة للوهلة الأولى؛ تفكيك كل رمز يزيل الالتباس نهائيًا:

| الجزء في التوقيع | المعنى الدقيق من المبادئ الأولى | لماذا كُتب بهذه الصورة تحديدًا؟ |
| --- | --- | --- |
| **`f: &mut fmt::Formatter<'_>`** | مرجع قابل للتعديل لمُنسّق الإخراج يحمل **عمرًا مجهولًا (`'_`)** مرتبطًا بمخزن الكتابة الداخلي | `Formatter<'a>` يملك معامل عمر؛ كتابة **`'_` (Anonymous / Elided Lifetime)** تخبر القارئ صراحةً بوجود عمر مستعار وتطلب من المترجم استنتاجه تلقائيًا بدل إخفائه (`elided_lifetimes_in_paths`) |
| **`Option<...>`** | الخطأ قد يكون **جذرًا** بلا سبب داخلي (`None`) أو **غلافًا** لخطأ أعمق (`Some(cause)`) | يتيح السير على سلسلة الأخطاء خطوةً بخطوة حتى السبب الأصلي |
| **`&(...)`** | مرجع مستعار مشترك لسبب الخطأ يعيش بقدر عمر `&self` | يمنع نقل ملكية الخطأ الداخلي أو نسخه عند الفحص أو التسجيل |
| **`dyn std::error::Error`** | **كائن سمة (Trait Object)** بتوزيع ديناميكي (Dynamic Dispatch) | لأن كل متغير في `enum` قد يغلّف نوع خطأ مختلفًا (`ParseIntError`، `io::Error`، إلخ)، فلا يمكن إرجاع نوع ملموس واحد |
| **`+ 'static`** | قيد عمر كائن السمة: النوع الملموس خلف `dyn Error` **لا يحتوي على مراجع مستعارة مؤقتة** | لسببين حاسمين: (1) الافتراضي في Rust لـ `&'a dyn Trait` هو `&'a (dyn Trait + 'a)`، وهو أضيق من `'static`؛ (2) دالة **`downcast_ref::<T>()`** تعتمد على `Any::TypeId` التي **لا تصح صوتيًا إلا للأنواع `'static`** لأن `TypeId` لا يتضمن الأعمار |

#### تتبّع سلسلة `Error::source()` وفحص النوع عبر `downcast_ref`

```rust
use std::error::Error;
use std::fmt;
use std::num::ParseIntError;

#[derive(Debug)]
struct PortError(ParseIntError);

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "فشل تحليل رقم المنفذ")
    }
}

impl Error for PortError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0) // ParseIntError يحقق 'static فيسمح بـ downcast_ref لاحقًا
    }
}

fn main() {
    let err = PortError("abc".parse::<u16>().unwrap_err());
    // السير على سلسلة الأسباب + استرجاع النوع الأصلي بأمان بفضل قيد `+ 'static`
    let cause = err.source().expect("يجب وجود سبب داخلي");
    assert!(cause.downcast_ref::<ParseIntError>().is_some());
    println!("{err} -> السبب الجذري: {cause}");
}
```

```rust
// ❌ خطأ قريب إضافي: خطأ يحمل مرجعًا مستعارًا `&'a str` لا يحقق `+ 'static` فلا يمكن إرجاعه من `source()`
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

fn main() {}
```

**القاعدة الهندسية (`Send + Sync + 'static`):** اجعل أنواع الأخطاء دائمًا **مالكة لبياناتها وآمنة عبر الخيوط (`Send + Sync + 'static`)** — مثل `String` أو `Cow<'static, str>` أو أخطاء قياسية. تطلّب `anyhow::Error` القيد الكامل **`Error + Send + Sync + 'static`** (وليس `'static` وحدها)؛ لذا أي خطأ يحوي نوعًا غير آمن للخيوط مثل `Rc<T>` أو `RefCell<T>` **يفشل تحويله** إلى `anyhow::Error` عبر `?` أو `From`.

### المقابل العملي في المشاريع الإنتاجية (`thiserror` للمكتبة و `anyhow` للتطبيق)

```rust
// [خارجي: يتطلب حزمتي thiserror و anyhow]
// 1) داخل المكتبة (core-lib): thiserror يولّد Display و Error و From تلقائيًا بلا كود مكرر
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("الإعداد فارغ")]
    EmptyInput,
    // قاعدة عدم التكرار: لا تكتب `{0}` في #[error(...)] عندما يُعرَّض السبب عبر #[from]/#[source]
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] std::num::ParseIntError),
    // #[error(transparent)] يفوّض Display و source() مباشرةً للخطأ المغلَّف دون طبقة نصية زائدة
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

// 2) داخل التطبيق (cli-app): anyhow يجمع أي Error + Send + Sync + 'static ويضيف سياقًا بشريًا عبر .context()
use anyhow::Context;

fn run_app(raw: &str) -> anyhow::Result<()> {
    let port = parse_port(raw).with_context(|| format!("فشل قراءة المنفذ '{raw}'"))?;
    println!("تشغيل الخادم على {port}");
    Ok(())
}
```

- **لماذا لا نكرّر `{0}` في `#[error("...")]` مع `source()`؟** عندما تكتب `#[error("منفذ غير رقمي: {0}")]` مع `#[from]` أو `#[source]`، فإن أدوات عرض السلسلة (مثل `{:#}` أو `{:?}` في `anyhow` أو سجلات `tracing`) تطبع رسالة الغلاف ثم تمشي على `source()` فتُطبع رسالة `ParseIntError` **مرتين**! اكتب وصف الطبقة الحالية فقط (`#[error("منفذ غير رقمي")]`)، أو استخدم **`#[error(transparent)]`** لتفويض `Display` و `source()` مباشرةً إلى الخطأ الداخلي (مفيد للأغلفة الشفافة أو أخطاء البنية التحتية غير المتوقعة).

> **تطبيق عملي قابل للتشغيل:** جرّب أخطاء المكتبة بـ `thiserror` في [`level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) وسلسلة سياق `anyhow` في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-cli
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `ConfigError` (`Display` و `Error::source()` و `From<ParseIntError>`) ودالة `parse_port` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss)

```rust
// ❌ استخدام `?` داخل دالة تُرجع `()` وليس `Result` أو `Option`
fn load_port() {
    let _p: u16 = "8080".parse()?; // خطأ ترجمة E0277: عامل `?` لا يعمل في دالة تعيد `()`!
}

fn main() {
    load_port();
}
```

**لماذا يفشل؟** عامل **`?`** يعيد مبكرًا قيمة `Err(e.into())` من الدالة المحيطة؛ ولذلك يجب أن يكون نوع إرجاع الدالة `Result<_, E>` (أو `Option<_>`) ومتوافقًا عبر `From`.

## مقارنة: مكتبة (`thiserror`) مقابل تطبيق (`anyhow`) مقابل `panic!`

| الأداة / النمط | متى تستخدمه؟ | السبب الهندسي |
| --- | --- | --- |
| **`enum` + `thiserror`** | **المكتبات (Libraries)** والحدود الداخلية | المستدعي يستطيع عمل `match` على نوع الخطأ واتخاذ قرار (إعادة محاولة، رسالة مخصصة) |
| **`anyhow::Result<T>`** | **التطبيقات النهائية (Binaries / CLIs / Services)** | لا حاجة لمطابقة كل نوع خطأ؛ يكفي تسجيل السلسلة الكاملة بالسياق `.context(...)` |
| **`panic!` / `expect`** | **فقط** عند خرق ثابت داخلي (Bug مستحيل منطقيًا) | مع `panic = "unwind"` يُنهي **الخيط الحالي فقط** (ويشغّل `Drop`)، ومع `panic = "abort"` يُنهي **العملية بأكملها فورًا**؛ لا تستخدمه أبدًا مع مدخلات مستخدم أو شبكة! |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نُميّز بين خطأ المكتبة وخطأ التطبيق؟** لو أرجعت مكتبتك `anyhow::Error`، فستفقد المستدعي القدرة على التمييز البرمجي بين `RateLimited` و `InvalidToken` إلا بتحليل نص الرسالة الهش.
- **حجم نوع الخطأ:** تذكّر أن `Result<T, E>` حجمه يساوي `max(size_of::<T>(), size_of::<E>())` + الوسم؛ إذا كان `E` ضخمًا جدًا (> 128 بايت) في مسار ساخن، غلّفه داخل `Box<LargeError>` لئلا يبطّئ المسار الناجح `Ok(T)`.
- **منع تسريب الأخطاء (`Error Leakage`):** في خدمات الإنتاج، افصل دائمًا بين **الخطأ التشخيصي الداخلي** (سلسلة `source()` الكاملة، استعلامات SQL، مسارات الملفات — تُسجَّل داخليًا في سجلات المراقبة) وبين **رسالة الخطأ الموجهة للعميل** (رمز حالة ورسالة عامة مُعقَّمة). لا تُرجع `{:?}` أو سلسلة `anyhow::Error` الخام أبدًا في استجابة HTTP/API خارجية!
- **بيئات `no_std` (`core::error::Error`):** منذ **Rust 1.81.0** استقرّت السمة **`core::error::Error`** داخل `core` (و`thiserror` v2 يدعمها عبر `default-features = false`)، مما يتيح بناء سلاسل `source()` كاملة في النوى والأنظمة المضمَّنة بلا اعتماد على `std`.
- **الفرق الدقيق بين `panic = "unwind"` و `panic = "abort"`:** الوضع الافتراضي **`unwind`** يفكّ المكدّس ويشغّل دوال `Drop` ويُنهي **الخيط الحالي فقط** (ما لم يكن الخيط الرئيسي، وقد يترك أقفال `Mutex` مسمومة)، بينما **`abort`** يتخطى تفكيك المكدّس و`Drop` ويُنهي **العملية بأكملها فورًا** (حجم ثنائي أصغر وفشل حتمي في الأنظمة الحرجة).

## خطأ شائع

> **الخطأ:** استخدام `.unwrap()` في كود الإنتاج لقراءة ملفات أو تحليل JSON أو شبكة.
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

fn main() {
    println!("{:?}", divide_and_double(10, 0));
}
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
enum AuthError {
    EmptyToken,
    TooShort(usize),
}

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
    if t.is_empty() { return Err(AuthError::EmptyToken); }
    if t.len() < 8 { return Err(AuthError::TooShort(t.len())); }
    Ok(t)
}

fn main() {
    assert_eq!(validate_token(""), Err(AuthError::EmptyToken));
    assert_eq!(validate_token("abc"), Err(AuthError::TooShort(3)));
    assert_eq!(validate_token("token1234"), Ok("token1234"));
    println!("auth errors ok");
}
```

</details>

---

- في المكتبات: صمّم هرمية أخطاء مُنمَّطة ومالكة لبياناتها (`'static`) بـ `enum` + `thiserror` مع تطبيق `Error::source()` و `From`.
- في التطبيقات: استخدم `anyhow::Result` مع `.context(...)` لتتبّع سلسلة الفشل بوضوح.
- اجعل `panic!` حكرًا على الأخطاء البرمجية المستحيلة منطقيًا، ولا تُبقِ `E` ضخمًا في مسارات الأداء الحرجة.

**المصادر:** [The Rust Programming Language (Ch. 9)](https://doc.rust-lang.org/book/)، [The Rust Reference (Trait object lifetime bounds)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 4)](https://effective-rust.com/)، Rust for Rustaceans (Ch. 4) | **السابق:** [3.1 Cargo ومساحات العمل (`Workspaces`)](01-cargo-and-workspaces.md) | **التالي:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md)
