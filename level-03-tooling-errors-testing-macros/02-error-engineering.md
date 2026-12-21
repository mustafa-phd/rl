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
            Self::InvalidPort(e) => write!(f, "منفذ غير رقمي: {e}"),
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

### المقابل العملي في المشاريع الإنتاجية (`thiserror` للمكتبة و `anyhow` للتطبيق)

```rust
// [خارجي: يتطلب حزمتي thiserror و anyhow]
// 1) داخل المكتبة (core-lib): thiserror يولّد Display و Error و From تلقائيًا بلا كود مكرر
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("الإعداد فارغ")]
    EmptyInput,
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] std::num::ParseIntError),
}

// 2) داخل التطبيق (cli-app): anyhow يجمع أي Error ويضيف سياقًا بشريًا عبر .context()
fn run_app(raw: &str) -> anyhow::Result<()> {
    let port = parse_port(raw).with_context(|| format!("فشل قراءة المنفذ '{raw}'"))?;
    println!("تشغيل الخادم على {port}");
    Ok(())
}
```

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
| **`panic!` / `expect`** | **فقط** عند خرق ثابت داخلي (Bug مستحيل منطقيًا) | يُنهي الخيط/العملية؛ لا تستخدمه أبدًا مع مدخلات مستخدم أو شبكة! |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نُميّز بين خطأ المكتبة وخطأ التطبيق؟** لو أرجعت مكتبتك `anyhow::Error`، فستفقد المستدعي القدرة على التمييز البرمجي بين `RateLimited` و `InvalidToken` إلا بتحليل نص الرسالة الهش.
- **حجم نوع الخطأ:** تذكّر أن `Result<T, E>` حجمه يساوي `max(size_of::<T>(), size_of::<E>())` + الوسم؛ إذا كان `E` ضخمًا جدًا (> 128 بايت) في مسار ساخن، غلّفه داخل `Box<LargeError>` لئلا يبطّئ المسار الناجح `Ok(T)`.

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

- في المكتبات: صمّم هرمية أخطاء مُنمَّطة بـ `enum` + `thiserror` مع تطبيق `Error::source()` و `From`.
- في التطبيقات: استخدم `anyhow::Result` مع `.context(...)` لتتبّع سلسلة الفشل بوضوح.
- اجعل `panic!` حكرًا على الأخطاء البرمجية المستحيلة منطقيًا، ولا تُبقِ `E` ضخمًا في مسارات الأداء الحرجة.

**المصادر:** The Rust Programming Language (Ch. 9)، Effective Rust (Item 4)، توثيق `thiserror` و `anyhow` | **التالي:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md)
