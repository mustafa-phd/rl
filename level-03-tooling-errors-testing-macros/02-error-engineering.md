# 3.2 هندسة الأخطاء ومعماريتها (`Result`, `thiserror`, `anyhow`)

في Rust لا توجد استثناءات خفية (`Exceptions`)؛ كل فشل قابل للاسترداد يُمثَّل صراحةً بنوع **`Result<T, E>`** ويُمرَّر للأعلى بعامل التمرير **`?`**. والقاعدة المعمارية الذهبية هي: **أخطاء مُنمَّطة هرميًا (`enum` + `thiserror`) للمكتبات، وسياق مرن (`anyhow`) للتطبيقات النهائية** — أمّا احتواء الذعر (`catch_unwind`) وأدوات التشخيص الإنتاجية فنُفرد لها [الدرس 3.2ب](02b-panic-containment-and-diagnostics.md).

**خريطة الدرس:** نبني نوع خطأ مكتبة خطوةً بخطوة (`enum` + `Display` ثم `Error::source()` ثم `From` مع `?`)، ونفهم قيد `+ 'static`، ثم نفصل `thiserror` للمكتبات عن `anyhow` للتطبيقات، مع ملحق مرجعي اختياري في نهاية الدرس لتفكيك التواقيع.

## 1. تعريف نوع خطأ مخصّص ورسالة `Display`

**المشكلة:** إعادة نص خام مثل `Result<u16, String>` تجبر المستدعي على تحليل النصوص لمعرفة سبب الفشل، وتمنعه من اتخاذ قرار برمجي دقيق عند كل حالة خطأ.

**التشبيه:** فكّر في `enum` الأخطاء كـ **رموز إنذار مرقّمة في لوحة تحكم طائرة** (نفاد وقود، عطل مستشعر، حرارة مرتفعة)، بينما تترجم السمة **`Display`** كل رمز إلى جملة مفهومة يقرأها الطيار؛ ويفشل التشبيه إذا احتاج البرنامج لفحص الرمز فقط، فهنا يكفي `enum` دون نص.

```rust
use std::fmt;

#[derive(Debug, PartialEq)]
enum ConfigError { EmptyInput, OutOfRange(u16) }

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "الإعداد فارغ"),
            Self::OutOfRange(p) => write!(f, "المنفذ {p} خارج النطاق (1024..=65535)"),
        }
    }
}

assert_eq!(ConfigError::EmptyInput.to_string(), "الإعداد فارغ");
assert_eq!(ConfigError::OutOfRange(80).to_string(), "المنفذ 80 خارج النطاق (1024..=65535)");
```

**شرح خطوةً بخطوة:**
1. عرّفنا تعدادًا (`enum`) يمثّل حالتَي فشل محددتَين (`EmptyInput` و `OutOfRange(u16)`) بدل نص حرّ غامض.
2. طبّقنا `fmt::Display` بكتابة رسالة بشرية واضحة في المنسّق `f` عبر `write!(f, ...)` دون تخصيص `String` مؤقت.
3. بمجرد تطبيق `Display` تمنحك المكتبة القياسية الدالة `.to_string()` والطباعة بـ `{err}` تلقائيًا.

---

## 2. تغليف السبب الداخلي عبر `Error::source()` و `downcast_ref`

**المشكلة:** عندما يفشل تحليل رقم المنفذ بسبب خطأ أدنى مثل `ParseIntError`، كيف نحتفظ بهذا السبب الداخلي ونسمح لأدوات التسجيل بفحصه دون طباعة رسالته مرتين؟

**التشبيه:** الأمر يشبه **تقرير حادث متسلسل الحلقات**: كل طبقة تكتب وصفها فقط («فشل تحليل المهلة»)، وتُشير ببطاقة مرجعية (`source()`) إلى التقرير الأدنى («حرف غير رقمي») بدل نسخه داخل نصها؛ ويتوقف التشبيه هنا لأن Rust تفرض أن يكون السبب المرجعي خاليًا من الاستعارات المؤقتة (`'static`).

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
    fn source(&self) -> Option<&(dyn Error + 'static)> { Some(&self.0) }
}

let err = TimeoutError("abc".parse::<u32>().unwrap_err());
let cause = err.source().expect("يوجد سبب داخلي");
assert!(cause.downcast_ref::<ParseIntError>().is_some());
println!("{err} -> {cause}");
// فشل تحليل المهلة -> invalid digit found in string
```

**شرح خطوةً بخطوة:**
1. الهيكل `TimeoutError` يغلّف `ParseIntError` داخليًا، ويكتب في `Display` وصف الطبقة الحالية فقط (قاعدة عدم تكرار رسالة السبب).
2. الدالة `Error::source()` تُعيد `Some(&self.0)` كمرجع لكائن سمة (`&(dyn Error + 'static)`).
3. عند التشخيص، نسترجع السبب عبر `err.source()` ثم نتحقق من نوعه الأصلي بأمان عبر `downcast_ref::<ParseIntError>()`.

---

## مثال عملي: التحويل التلقائي بـ `From` وعامل التمرير `?`

**المشكلة:** تحويل كل خطأ داخلي يدويًا عبر `.map_err(BindPortError::InvalidPort)` يملأ منطق الأعمال بتفاصيل مكررة ويُضعف وضوح المسار السعيد.

**التشبيه:** السمة **`From`** تعمل كـ **محوّل مقابس كهربائي قياسي** مركّب مسبقًا؛ ما إن توصّل عامل التمرير **`?`** حتى يحوّل الخطأ الأدنى إلى خطأ مكتبتك ويعيد `Err(...)` مبكرًا تلقائيًا؛ ويتوقف التشبيه عند وجود أكثر من نوع خطأ متشابه يتطلب سياقًا مختلفًا، فهناك نعود إلى `.map_err(...)` صراحةً.

```rust
use std::num::ParseIntError;

#[derive(Debug, PartialEq)]
enum BindPortError { EmptyInput, InvalidPort(ParseIntError), OutOfRange(u16) }

impl From<ParseIntError> for BindPortError {
    fn from(e: ParseIntError) -> Self { Self::InvalidPort(e) }
}

fn parse_port(raw: &str) -> Result<u16, BindPortError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Err(BindPortError::EmptyInput); }
    let port: u16 = trimmed.parse()?;
    if port < 1024 { return Err(BindPortError::OutOfRange(port)); }
    Ok(port)
}

assert_eq!(parse_port("8080"), Ok(8080));
assert_eq!(parse_port("80"), Err(BindPortError::OutOfRange(80)));
```

**شرح خطوةً بخطوة:**
1. تنفيذ `From<ParseIntError> for BindPortError` يعلّم المترجم كيف يغلّف خطأ التحليل داخل المتغير `InvalidPort`.
2. في السطر `trimmed.parse()?`، إذا فشل التحليل يستدعي `?` دالة `From::from` تلقائيًا ويعيد `Err(BindPortError::InvalidPort(e))` فورًا.
3. إذا نجح التحليل نتحقق من النطاق المسموح (`1024..=65535`) ثم نُعيد `Ok(port)`.

---

## 4. قيد الملكية `+ 'static` (خطأ قريب: خطأ مستعار)

**المشكلة:** لماذا يرفض المترجم إرجاع خطأ يحتوي على مرجع مستعار `&'a str` من داخل `Error::source()`؟

**التشبيه:** استرجاع النوع الأصلي عبر `downcast_ref` يشبه **مطابقة رقم بطاقة هوية فريدة (`TypeId`)**؛ ولأن `rustc` يُسقط الأعمار (`Lifetimes`) عند توليد `TypeId`، فإن السماح بمراجع مؤقتة قد يفتح ثغرة أمان ذاكرة، لذا تشترط `source()` أن يكون الخطأ مالكًا لبياناته (`'static`).

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ خطأ قريب: `&'a str` لا يحقق `+ 'static` فلا يمكن إرجاعه من `source()`
use std::{error::Error, fmt};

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
        Some(&self.0) // خطأ ترجمة: lifetime may not live long enough
    }
}
```

**القاعدة الهندسية:** اجعل أنواع الأخطاء دائمًا مالكة لبياناتها (`String` أو `Cow<'static, str>` أو أخطاء قياسية `'static`). وتذكّر أن `anyhow::Error` يشترط أيضًا `Send + Sync + 'static`؛ لذا أي خطأ يحتوي `Rc<T>` أو `RefCell<T>` لا يمكن تحويله إلى `anyhow::Error`.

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

## 5. `thiserror` للمكتبات مقابل `anyhow` للتطبيقات

### أ) داخل المكتبة (`thiserror`): توليد تلقائي بلا كود متكرر

**المشكلة:** كتابة `Display` و `Error::source()` و `From` يدويًا لكل تعداد أخطاء في مكتبة كبيرة تستهلك عشرات الأسطر المتكررة المعرضة للنسيان.

**التشبيه:** حزمة **`thiserror`** تعمل كـ **طابعة قوالب وقت الترجمة**: تكتب أنت نية كل حالة فوق التعداد (`#[error("...")]` و `#[from]`)، فتولّد لك نفس تطبيقات `Display` و `Error` و `From` القياسية بصفر تكلفة وقت تشغيل؛ ويتوقف التشبيه عند الأخطاء التي لا تحتاج مطابقة برمجية من المستدعي، فهناك `anyhow` أنسب.

```rust
// [خارجي: يتطلب حزمة thiserror]
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("الإعداد فارغ")]
    EmptyInput,
    #[error("منفذ غير رقمي")]
    InvalidPort(#[from] std::num::ParseIntError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Err(ConfigError::EmptyInput); }
    Ok(trimmed.parse()?)
}
```

**شرح خطوةً بخطوة:**
1. السمة `#[derive(thiserror::Error)]` مع `#[error("...")]` تولّد `Display` و `std::error::Error` تلقائيًا لكل متغيّر.
2. السمة `#[from]` تولّد `From<InnerErr>` وتربط `Error::source()` تلقائيًا. لاحظ أننا لم نكتب `{0}` داخل `#[error("منفذ غير رقمي")]` حتى لا تُطبع رسالة `ParseIntError` مرتين عند عرض السلسلة (`{:#}`).
3. السمة `#[error(transparent)]` تفوّض `Display` و `source()` مباشرةً إلى `std::io::Error` دون إضافة غلاف نصي إضافي.

### ب) داخل التطبيق (`anyhow`): تجميع الأخطاء وإرفاق السياق

**المشكلة:** في أداة سطر أوامر (`CLI`) أو خدمة نهائية تتعدد مصادر الفشل (ملفات، شبكة، تحليل نص)، لكننا نريد فقط تسجيل سلسلة السبب الكاملة وإبلاغ المشغّل بدل كتابة `enum` ضخم يجمع كل خطأ.

**التشبيه:** النوع **`anyhow::Result<T>`** يشبه **مظروف حوادث موحّد** يستقبل أي خطأ قياسي (`Error + Send + Sync + 'static`) ويسمح لكل دالة في الطريق بإلصاق ورقة سياق (`.with_context(|| ...)`) فوقه؛ ويتوقف التشبيه داخل المكتبات لأن المظروف يُخفي نوع التعداد عن `match`.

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

**شرح خطوةً بخطوة:**
1. استوردنا السمة `anyhow::Context` لإضافة الدالة `.with_context(|| ...)` على أي `Result` قياسي.
2. نستخدم `.with_context(|| format!(...))` (إغلاق كسول) بدل `.context(format!(...))` حتى لا يُخصص `String` إلا عند حدوث الخطأ فعلًا.
3. عامل `?` يغلّف `ParseIntError` مع رسالة السياق داخل `anyhow::Error` ويُعيدها فورًا للمستدعي.

> **تطبيق عملي قابل للتشغيل:** جرّب أخطاء المكتبة بـ `thiserror` في [`level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) وسلسلة سياق `anyhow` في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-cli
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `RetryBudgetError` (`Display` و `Error::source()` و `From<ParseIntError>`) ودالة `parse_retry_delay_ms` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب: استخدام `?` داخل دالة تُرجع `()`

عامل الانتشار المبكّر `?` يشترط أن يكون نوع إرجاع الدالة المحيطة متوافقًا مع `Result` أو `Option` حتى يتمكن من إعادة الخطأ للمستدعي:

```rust
// ❌ استخدام `?` داخل دالة تُرجع `()` وليس `Result` أو `Option`
fn load_timeout_ms() {
    let _ms: u32 = "2500".parse()?; // خطأ ترجمة E0277: عامل `?` لا يعمل في دالة تعيد `()`!
}

load_timeout_ms();
```

**لماذا يفشل؟** عامل **`?`** يعيد مبكرًا قيمة `Err(e.into())` من الدالة المحيطة؛ ولذلك يجب أن يكون نوع إرجاع الدالة `Result<_, E>` (أو `Option<_>`) ومتوافقًا عبر `From`.

---

## مقارنة: مكتبة (`thiserror`) مقابل تطبيق (`anyhow`) مقابل `panic!`

| الأداة / النمط | متى تستخدمه؟ | السبب الهندسي |
| --- | --- | --- |
| **`enum` + `thiserror`** | **المكتبات (Libraries)** والحدود الداخلية | المستدعي يستطيع عمل `match` على نوع الخطأ واتخاذ قرار (إعادة محاولة، رسالة مخصصة) |
| **`anyhow::Result<T>`** | **التطبيقات النهائية (Binaries / CLIs / Services)** | لا حاجة لمطابقة كل نوع خطأ؛ يكفي تسجيل السلسلة الكاملة بالسياق `.with_context(...)` |
| **`panic!` / `expect`** | **فقط** عند خرق ثابت داخلي (Bug مستحيل منطقيًا) | مع `panic = "unwind"` يفكّ المكدّس ويشغّل `Drop`، ومع `panic = "abort"` يُنهي العملية فورًا؛ لا تستخدمه مع مدخلات خارجية |

## ملحق مرجعي (اختياري): تشريح توقيعَي `Display` و `Error::source()`

بعد أن رأيت التوقيعين عمليًا في الأقسام السابقة، يمكنك الرجوع لهذا الجدول متى أردت مراجعة دور كل جزء نحوي بدقة:

| الجزء في التوقيع | المعنى الدقيق من المبادئ الأولى | لماذا كُتب بهذه الصورة تحديدًا؟ |
| --- | --- | --- |
| **`f: &mut fmt::Formatter<'_>`** | مرجع قابل للتعديل لمُنسّق الإخراج يحمل عمرًا مجهولًا (`'_`) | `Formatter<'a>` يملك معامل عمر؛ كتابة `'_` تُظهر وجود عمر مستعار وتترك للمترجم استنتاجه |
| **`Option<...>`** | الخطأ قد يكون **جذرًا** بلا سبب داخلي (`None`) أو **غلافًا** لخطأ أعمق (`Some(cause)`) | يتيح السير على سلسلة الأخطاء خطوةً بخطوة حتى السبب الأصلي |
| **`&(...)`** | مرجع مستعار مشترك لسبب الخطأ يعيش بقدر عمر `&self` | يمنع نقل ملكية الخطأ الداخلي أو نسخه عند الفحص أو التسجيل |
| **`dyn std::error::Error`** | **كائن سمة (`Trait Object`)** بتوزيع ديناميكي | لأن كل متغير في `enum` قد يغلّف نوع خطأ مختلفًا (`ParseIntError`، `io::Error`، إلخ) |
| **`+ 'static`** | قيد عمر كائن السمة: النوع خلف `dyn Error` لا يحتوي مراجع مؤقتة | لأن دالة `downcast_ref::<T>()` تعتمد على `Any::TypeId` التي لا تصح إلا للأنواع `'static` |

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
    if t.is_empty() { return Err(AuthError::EmptyToken); }
    if t.len() < 8 { return Err(AuthError::TooShort(t.len())); }
    Ok(t)
}
assert_eq!(validate_token("abc"), Err(AuthError::TooShort(3)));
```

</details>

---

- في المكتبات: صمّم هرمية أخطاء مُنمَّطة ومالكة لبياناتها (`'static`) بـ `enum` + `thiserror` مع تطبيق `Error::source()` و `From` دون تكرار رسالة السبب في `Display`.
- في التطبيقات: استخدم `anyhow::Result` مع `.with_context(...)`، وافصل السجل التشخيصي الداخلي عن رسالة العميل المُعقَّمة.
- غلّف أنواع الأخطاء الضخمة داخل `Box<LargeError>` لحماية حجم `Result<T, E>` على المسار الساخن، وانتقل إلى [3.2ب](02b-panic-containment-and-diagnostics.md) لاحتواء الذعر وأدوات التشخيص.

**المصادر:** [The Rust Programming Language (Ch. 9)](https://doc.rust-lang.org/book/)، [The Rust Reference (Trait object lifetime bounds)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 4)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 4)](https://rust-for-rustaceans.com/) | **السابق:** [3.1 Cargo ومساحات العمل (`Workspaces`)](01-cargo-and-workspaces.md) | **التالي:** [3.2ب احتواء الذعر وأدوات التشخيص](02b-panic-containment-and-diagnostics.md) | **الدليل:** [دليل المستوى](./README.md)
