# 3.2 هندسة الأخطاء ومعماريتها (`Result`, `thiserror`, `anyhow`)

في Rust لا توجد استثناءات خفية (Exceptions)؛ كل فشل قابل للاسترداد يُمثَّل صراحةً بـ **`Result<T, E>`** ويُمرَّر للأعلى بعامل **`?`**، والقاعدة المعمارية الذهبية هي: **أخطاء مُنمَّطة هرميًا (`enum` + `thiserror`) للمكتبات، وسياق مرن (`anyhow`) للتطبيقات النهائية** — مع حصر **`catch_unwind`** في حدود العزل الحتمية (FFI/الخيوط/الطلبات) وتجهيز مسار التشخيص الإنتاجي بـ **`Backtrace`** و **`set_hook`** و **`SpanTrace`**.

> **خريطة الدرس:** (1) بناء نوع خطأ قياسي خطوةً بخطوة (`Display`، `Error::source()` مع `+ 'static`، و `From` مع `?`) ثم جمعها في هرمية مكتبة متكاملة، (2) فصل `thiserror` للمكتبات عن `anyhow` للتطبيقات، (3) احتواء الذعر عبر `catch_unwind` و `UnwindSafe`/`AssertUnwindSafe` و `resume_unwind`، (4) أدوات التشخيص المتقدمة (`Backtrace`، `set_hook`/`take_hook`، `miette`/`ariadne`، و `color-eyre` + `tracing-error`).

## لبنات بناء الأخطاء من المبادئ الأولى: `Formatter<'_>` و `Option<&(dyn Error + 'static)>`

لبناء نوع خطأ قياسي في Rust، نطبّق ثلاث سمات مترابطة: **`Display`** لرسالة المستخدم، و **`std::error::Error`** لتعريض السبب الداخلي عبر `source()`، و **`From`** لتمكين التحويل التلقائي بعامل **`?`**. التوقيعان في `Display::fmt` و `Error::source` يجمعان رموزًا محددة يزيل تفكيكها أي التباس:

| الجزء في التوقيع | المعنى الدقيق من المبادئ الأولى | لماذا كُتب بهذه الصورة تحديدًا؟ |
| --- | --- | --- |
| **`f: &mut fmt::Formatter<'_>`** | مرجع قابل للتعديل لمُنسّق الإخراج يحمل **عمرًا مجهولًا (`'_`)** مرتبطًا بمخزن الكتابة الداخلي | `Formatter<'a>` يملك معامل عمر؛ كتابة **`'_` (Anonymous / Elided Lifetime)** تخبر القارئ صراحةً بوجود عمر مستعار وتطلب من المترجم استنتاجه تلقائيًا بدل إخفائه (`elided_lifetimes_in_paths`) |
| **`Option<...>`** | الخطأ قد يكون **جذرًا** بلا سبب داخلي (`None`) أو **غلافًا** لخطأ أعمق (`Some(cause)`) | يتيح السير على سلسلة الأخطاء خطوةً بخطوة حتى السبب الأصلي |
| **`&(...)`** | مرجع مستعار مشترك لسبب الخطأ يعيش بقدر عمر `&self` | يمنع نقل ملكية الخطأ الداخلي أو نسخه عند الفحص أو التسجيل |
| **`dyn std::error::Error`** | **كائن سمة (Trait Object)** بتوزيع ديناميكي (Dynamic Dispatch) | لأن كل متغير في `enum` قد يغلّف نوع خطأ مختلفًا (`ParseIntError`، `io::Error`، إلخ)، فلا يمكن إرجاع نوع ملموس واحد |
| **`+ 'static`** | قيد عمر كائن السمة: النوع الملموس خلف `dyn Error` **لا يحتوي على مراجع مستعارة مؤقتة** | لسببين حاسمين: (1) الافتراضي في Rust لـ `&'a dyn Trait` هو `&'a (dyn Trait + 'a)`، وهو أضيق من `'static`؛ (2) دالة **`downcast_ref::<T>()`** تعتمد على `Any::TypeId` التي **لا تصح صوتيًا إلا للأنواع `'static`** لأن `TypeId` لا يتضمن الأعمار |

### 1. تطبيق `Display`: رسالة بشرية واضحة

نبدأ بأصغر خطوة: نوع خطأ يطبّق `Debug` و `Display` لكتابة رسالة واضحة عبر `write!(f, ...)`:

```rust
use std::fmt;

#[derive(Debug)]
struct EmptyInput;
impl fmt::Display for EmptyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "الإعداد فارغ") }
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "فشل تحليل المهلة") }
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

## مثال عملي: هرمية أخطاء مكتبة متكاملة مع `From` وعامل `?`

الآن نجمع `Display` و `Error::source()` و `From<ParseIntError>` في هرمية `ConfigError` تعمل تلقائيًا مع عامل التمرير `?`:

```rust
use std::{fmt, num::ParseIntError};

#[derive(Debug)]
enum ConfigError { EmptyInput, InvalidPort(ParseIntError), OutOfRange(u16) }

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "الإعداد فارغ"),
            Self::InvalidPort(_) => write!(f, "منفذ غير رقمي"), // لا تكرّر {e} لأن source() يعرّضه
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

fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return Err(ConfigError::EmptyInput); }
    let port: u16 = trimmed.parse()?; // يستدعي From<ParseIntError> تلقائيًا
    if port < 1024 { return Err(ConfigError::OutOfRange(port)); }
    Ok(port)
}

assert_eq!(parse_port("8080").unwrap(), 8080);
println!("خطأ متوقع: {}", parse_port("80").unwrap_err());
// خطأ متوقع: المنفذ 80 خارج النطاق (1024..=65535)
```

بالمقابل، يفشل المثال القريب التالي في الترجمة لأن الخطأ الداخلي يستعير مرجعًا مؤقتًا `&'a str` لا يحقق قيد `+ 'static`:

<!-- verify: uncoded-compile-fail -->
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
```

**القاعدة الهندسية (`Send + Sync + 'static`):** اجعل أنواع الأخطاء دائمًا **مالكة لبياناتها وآمنة عبر الخيوط (`Send + Sync + 'static`)** — مثل `String` أو `Cow<'static, str>` أو أخطاء قياسية. تطلّب `anyhow::Error` القيد الكامل **`Error + Send + Sync + 'static`** (وليس `'static` وحدها)؛ لذا أي خطأ يحوي نوعًا غير آمن للخيوط مثل `Rc<T>` أو `RefCell<T>` **يفشل تحويله** إلى `anyhow::Error` عبر `?` أو `From`.

```text
  ParseIntError (سبب جذري، 'static)
        │  عبر عامل `?` -> From<ParseIntError>::from
        ▼
  ConfigError::InvalidPort(e)   [مكتبة: enum + Display + Error::source() = Some(e)]
        │  عبر عامل `?` + .with_context(...)
        ▼
  anyhow::Error                 [تطبيق: Error + Send + Sync + 'static]
        │  err.source() -> downcast_ref::<ParseIntError>()
        ▼  (يتطلب +'static لأن TypeId لا يحمل الأعمار)
```

### المقابل العملي في المشاريع الإنتاجية (`thiserror` للمكتبة و `anyhow` للتطبيق)

تختصر حزمة **`thiserror`** تطبيقات `Display` و`Error::source` و`From` اليدوية عبر سمات تصريحية فوق التعداد:
- **`#[derive(thiserror::Error)]` و `#[error("...")]`:** تولّد `Display` و`std::error::Error` لكل متغيّر.
- **`#[from]` و `#[source]`:** تولّد `From<InnerErr>` وتربط `Error::source()` تلقائيًا (دون تكرار `{0}` داخل `#[error("...")]` حتى لا تُطبع رسالة السبب مرتين).
- **`#[error(transparent)]`:** تفوّض `Display` و`source()` مباشرةً إلى الخطأ المغلَّف للأغلفة الشفافة؛ بينما تضيف **`anyhow::Context`** الدالة `.with_context(|| ...)` لربط سياق بشري فوق أي خطأ في التطبيق.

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

pub fn parse_port(raw: &str) -> Result<u16, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptyInput);
    }
    Ok(trimmed.parse()?)
}

// 2) داخل التطبيق (cli-app): anyhow يجمع أي Error + Send + Sync + 'static ويضيف سياقًا بشريًا عبر .context()
use anyhow::Context;

fn run_app(raw: &str) -> anyhow::Result<()> {
    let port = parse_port(raw).with_context(|| format!("فشل قراءة المنفذ '{raw}'"))?;
    println!("تشغيل الخادم على {port}");
    Ok(())
}
```

- **لماذا لا نكرّر `{0}` في `#[error("...")]` مع `source()`؟** كتابة `#[error("منفذ غير رقمي: {0}")]` مع `#[from]` أو `#[source]` تجعل أدوات عرض السلسلة (`{:#}` أو `{:?}` في `anyhow` وسجلات `tracing`) تطبع الغلاف ثم تمشي على `source()` فتكرّر رسالة `ParseIntError` **مرتين**! اكتب وصف الطبقة الحالية فقط (`#[error("منفذ غير رقمي")]`)، أو استخدم **`#[error(transparent)]`** لتفويض `Display` و `source()` مباشرةً إلى الخطأ الداخلي للأغلفة الشفافة.

> **تطبيق عملي قابل للتشغيل:** جرّب أخطاء المكتبة بـ `thiserror` في [`level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) وسلسلة سياق `anyhow` في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib -p level-03-cli
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `RetryBudgetError` (`Display` و `Error::source()` و `From<ParseIntError>`) ودالة `parse_retry_delay_ms` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss)

عامل الانتشار المبكّر `?` ليس سحرًا عامًا يعمل في أي دالة؛ بل يشترط أن يكون نوع إرجاع الدالة المحيطة متوافقًا مع `Result` أو `Option` حتى يتمكن من إعادة الخطأ للمستدعي. لاحظ كيف يفشل استخدام `?` داخل دالة تُرجع `()`:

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
| **`panic!` / `expect`** | **فقط** عند خرق ثابت داخلي (Bug مستحيل منطقيًا) | مع `panic = "unwind"` يُنهي **الخيط الحالي فقط** (ويشغّل `Drop`)، ومع `panic = "abort"` يُنهي **العملية بأكملها فورًا**؛ لا تستخدمه أبدًا مع مدخلات مستخدم أو شبكة! |

## 1. احتواء الذعر وحدود العزل (`catch_unwind`، `UnwindSafe` / `AssertUnwindSafe`، و `resume_unwind`)

الدالة **`std::panic::catch_unwind`** هي **حاجز عزل طارئ للذعر عند حدود النظام** (FFI، الخيوط، أو الطلبات)، **وليست** آلية `try`/`catch` لمعالجة الأخطاء المتوقعة.

### أ) الحدود المشروعة لاستخدام `catch_unwind`

| الحد المعماري | لماذا `catch_unwind` ضروري هنا؟ | ما الذي يحدث بدونه؟ |
| --- | --- | --- |
| **حدود FFI (`extern "C"`)** | منع تفكيك مكدّس Rust من العبور إلى إطارات لغة C وتحويل الذعر إلى رمز خطأ عددي (`-1`) أو مؤشر فارغ | في Rust الحديث يؤدي عبور الذعر لـ `extern "C"` إلى **إجهاض فوري للعملية (`abort`)** (أو **سلوك غير معرَّف `UB`** عند العبور فوق إطارات C غير متوافقة مع ABI التفكيك) |
| **عزل الخيوط ومجمّعات العمال (`Worker Pools`)** | التقاط ذعر مهمة معيبة، تسجيل الحادثة، ثم إعادة تشغيل العامل أو إبلاغ المشرف (`std::thread::spawn` يغلّف جسم الخيط تلقائيًا بـ `catch_unwind` ويُرجعه عبر `JoinHandle::join`) | يموت الخيط العامل بصمت أو تتوقف مجموعة العمال تدريجيًا حتى استنزاف القدرة |
| **حدود طلبات HTTP / RPC** | تغليف كل معالج طلب بوسيط عزل (مثل `tower_http::catch_panic::CatchPanicLayer`) لتحويل ذعر معالج معيب إلى استجابة `HTTP 500` مُعقَّمة مع تتبّع داخلي | طلب واحد يضرب ثغرة `index out of bounds` يُسقط خيط العامل أو الخدمة كاملةً لبقية العملاء |

### ب) لماذا `catch_unwind` **ليست** آلية `try`/`catch`؟

1. **لا تلتقط `panic = "abort"` إطلاقًا:** إذا بُني الثنائي بإعداد `panic = "abort"` في `Cargo.toml` (شائع في إصدارات الإنتاج المُحصَّنة والأنظمة المضمَّنة)، فإن `catch_unwind` **لا تعيد `Err` أبدًا** بل تُجهض العملية فورًا؛ كما لا تلتقط أخطاء نفاد الذاكرة المجهِضة أو تجاوز المكدّس (`Stack Overflow`) أو `std::process::abort()`.
2. **تسميم الأقفال (`Mutex` / `RwLock` Poisoning):** إذا حدث `panic!` أثناء حيازة `MutexGuard` أو `RwLockWriteGuard`، تقوم دالة `Drop` للحارس بوسم القفل كـ **مسموم (`Poisoned`)**؛ فيحصل كل خيط لاحق يستدعي `.lock()` على `Err(PoisonError)` كإنذار صريح بأن البيانات المحمية قد تكون في حالة غير متسقة.
3. **تمزّق الثوابت الداخلية (`Torn Invariants`):** تفكيك المكدّس يوقف التنفيذ في منتصف عملية متعددة الخطوات (مثل خصم رصيد من حساب قبل إضافته للآخر). حتى لو التقطت الذعر، تبقى الحالة المعدَّلة جزئيًا فاسدة ما لم تُرمَ أو تُعَد لحالة متسقة.
4. **أمان الاستثناءات في `Drop` (الذعر المزدوج يجهض العملية):** إذا أطلقت دالة `Drop::drop` ذعرًا جديدًا **أثناء تفكيك المكدّس** من ذعر سابق، تُجهض Rust **العملية بأكملها فورًا** (`panic in a destructor during cleanup`) ولا تستطيع `catch_unwind` إنقاذها. في الدوال الحساسة داخل `Drop`، تحقّق من **`std::thread::panicking()`** لتجنّب إطلاق ذعر ثانٍ أثناء التنظيف.

### ج) سمات `UnwindSafe` و `RefUnwindSafe` و `AssertUnwindSafe` و `resume_unwind`

تقبل `std::panic::catch_unwind` إغلاقًا يحقق القيد `FnOnce() -> R + UnwindSafe` وتُعيد `Result` إمّا بالقيمة `Ok(R)` أو بحمولة الذعر المعبّأة ديناميكيًا (`Box<dyn std::any::Any + ...>`) عند حدوث ذعر. لفهم هذا التصميم من المبادئ الأولى، تذكّر دور كل لبنة في الجدول التالي:

| العنصر / القيد | المعنى الدقيق من المبادئ الأولى | لماذا صُمِّم هكذا، وما عقده الدقيق؟ |
| --- | --- | --- |
| **`UnwindSafe`** | سمة تلقائية (Auto-Trait) تعني أن القيمة **لا تتيح ملاحظة حالة متمزقة** بعد عبور حاجز `catch_unwind` | **مطبّ أمان منطقي (Lint) لا سمة `unsafe` لسلامة الذاكرة**؛ الأنواع المرجعية القابلة للتعديل **`&mut T`** هي **`!UnwindSafe`** لأن الإغلاق قد يعدّل `*r` جزئيًا ثم يذعر ويبقى المرجع `r` حيًا لدى المستدعي |
| **`RefUnwindSafe`** | سمة تلقائية تعني أن المرجع المشترك **`&T`** آمن عبر حاجز الذعر (`&T: UnwindSafe` فقط إذا كان `T: RefUnwindSafe`) | أنواع التعديل الداخلي أحادية الخيط مثل **`Cell<T>`** و **`RefCell<T>`** هي **`!RefUnwindSafe`** لأنها لا تكتشف تلقائيًا تمزّق الحالة بعد الذعر (أما تسميم الأقفال متعددة الخيوط مثل `Mutex` فندرسه في [4.1 الخيوط والقنوات](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md)) |
| **`AssertUnwindSafe<T>`** | غلاف صفري التكلفة (`struct AssertUnwindSafe<T>(pub T)`) يطبّق `UnwindSafe` و `RefUnwindSafe` بلا شروط | كود آمن لا يسبّب فساد ذاكرة بمفرده، لكنه **ينقل مسؤولية الثوابت المنطقية إليك**: عند عودة `Err` يجب أن **تتلف الكائن** أو **تعيده لحالة متسقة**، ولا تواصل استخدامه وكأن شيئًا لم يحدث |
| **`std::panic::resume_unwind`** | يستأنف تفكيك المكدّس بالحمولة الملتقطة (`-> !`) | **لا يُعيد استدعاء `panic_hook` مرة ثانية** (بخلاف `panic!()`)؛ مثالي عندما تلتقط الذعر لتسجيل قياس أو تنظيف مورد عند حدٍّ وسيط ثم تريد تمرير الذعر الأصلي نظيفًا للحد الأعلى |

### د) مثال عملي: `catch_unwind` مع `Cell`/`RefCell` واستئناف الذعر عبر `resume_unwind`

نبني المثال على مرحلتين متزامنتين بالكامل دون أي تزامن متعدد الخيوط:
1. نلتقط ذعرًا معزولًا بـ `catch_unwind` ونستخرج رسالته من الحمولة الديناميكية (`&dyn std::any::Any`) عبر `downcast_ref`.
2. نستخدم عدّادًا أحادي الخيط **`Cell<usize>`** وسجل تدقيق **`RefCell<Vec<String>>`** (من [2.4 المؤشرات الذكية](../level-02-domain-and-abstractions/04-smart-pointers-and-interior-mutability.md)) عند حدٍّ وسيط؛ ولأن كليهما **`!RefUnwindSafe`**، نغلّف الإغلاق بـ **`AssertUnwindSafe`** مع استخدام `try_borrow_mut()` لتفادي أي استعارة متداخلة، ثم نستأنف الذعر الأصلي نظيفًا عبر **`resume_unwind`**:

```rust
use std::any::Any;
use std::cell::{Cell, RefCell};
use std::panic::{self, AssertUnwindSafe};

fn extract_panic_msg(payload: &dyn Any) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<حمولة ذعر غير نصية>".to_string()
    }
}

// 1) احتواء ذعر متزامن عند حدٍّ معزول واستخراج رسالته بأمان
let isolated = panic::catch_unwind(|| -> u32 { panic!("فشل معالجة مدخل شاذ") });
let msg = extract_panic_msg(isolated.unwrap_err().as_ref());
assert_eq!(msg, "فشل معالجة مدخل شاذ");

// 2) عدّاد وسجل أحاديا الخيط عند حدٍّ وسيط ثم إعادة نشر الذعر نظيفًا بـ resume_unwind
let panic_count = Cell::new(0usize);
let audit_log = RefCell::new(Vec::<String>::new());
let outer = panic::catch_unwind(AssertUnwindSafe(|| {
    let inner: Result<(), _> = panic::catch_unwind(|| {
        panic!("خطأ معالج طلب");
    });
    if let Err(payload) = inner {
        panic_count.set(panic_count.get() + 1);
        if let Ok(mut log) = audit_log.try_borrow_mut() {
            log.push(extract_panic_msg(payload.as_ref()));
        }
        panic::resume_unwind(payload); // لا يُعيد تشغيل panic hook كما يفعل panic!()
    }
}));

let err_payload = outer.expect_err("يجب أن يصل الذعر المُستأنف إلى الحد الخارجي");
assert_eq!(panic_count.get(), 1);
assert_eq!(audit_log.borrow().as_slice(), ["خطأ معالج طلب"]);
assert_eq!(extract_panic_msg(err_payload.as_ref()), "خطأ معالج طلب");
println!("catch_unwind + Cell/RefCell + resume_unwind ok");
// catch_unwind + Cell/RefCell + resume_unwind ok
```

### هـ) أخطاء قريبة (`Near-Miss`) مع `UnwindSafe` و `AssertUnwindSafe`

يرفض `catch_unwind` افتراضيًا أي إغلاق يلتقط مرجعًا قابلًا للتعديل `&mut T`، لأن حدوث ذعر في منتصف التعديل قد يترك القيمة لدى المستدعي في حالة غير متسقة. انظر أولًا كيف يوقف المترجم هذا الالتقاط عند وقت الترجمة:

```rust
// ❌ خطأ قريب (ترجمة): تمرير `&mut Vec<u32>` مباشرةً إلى `catch_unwind` يفشل لأن `&mut T` ليس `UnwindSafe`
use std::panic;

let mut items = vec![1u32, 2];
let _ = panic::catch_unwind(|| {
    items.push(3); // خطأ ترجمة E0277: `&mut Vec<u32>` may not be safely transferred across an unwind boundary
});
```

**لماذا يفشل؟** المترجم يمنع التقاط `&mut items` داخل `catch_unwind` تلقائيًا لأن الذعر في منتصف التعديل قد يترك `items` في حالة غير متسقة بعد عودة التحكم إلى `main`.

بالمقابل، حتى لو أسكتَّ فحص المترجم باستعمال `AssertUnwindSafe` فهذا لا يوفّر تراجعًا تلقائيًا (`Rollback`)؛ شاهد كيف يتمزّق الثابت المحاسبي وقت التشغيل عند حدوث ذعر بين خطوتَين مقترنتَين:

```rust
// ❌ [runtime] خطأ قريب (وقت التشغيل): إساءة استخدام `AssertUnwindSafe` لإسكات المترجم فوق ثابت مقترن (Coupled Invariant)
use std::panic::{self, AssertUnwindSafe};

struct Ledger { from_balance: u64, to_balance: u64, expected_total: u64 }

let mut ledger = Ledger { from_balance: 100, to_balance: 50, expected_total: 150 };
let fail_before_credit = true;
// إسكات تحذير UnwindSafe عبر AssertUnwindSafe دون خطة استرداد/تراجع للثابت!
let res = panic::catch_unwind(AssertUnwindSafe(|| {
    ledger.from_balance -= 40; // الخطوة 1: خُصم المبلغ
    if fail_before_credit {
        panic!("انقطاع قبل إتمام الإيداع"); // ذعر قبل الخطوة 2!
    }
    ledger.to_balance += 40;
}));
assert!(res.is_err());
// الكارثة الصامتة: المتغير ما زال مستخدمًا لكن الثابت المحاسبي (150 == 60 + 50) تمزّق!
assert_eq!(
    ledger.from_balance + ledger.to_balance,
    ledger.expected_total,
    "تمزّق الثابت المحاسبي بعد AssertUnwindSafe!"
);
```

**لماذا يفشل وقت التشغيل؟** غلاف `AssertUnwindSafe` **لا يوفّر تراجعًا تلقائيًا (Rollback)**؛ كل ما فعله هو إسكات فحص المترجم، فخُصم `40` من `from_balance` ولم يُضف إلى `to_balance`. القاعدة الصارمة: بعد `Err` من `catch_unwind(AssertUnwindSafe(...))`، **أتلف الكائن أو أعد بناءه من لقطة متسقة (Snapshot/WAL)** ولا تفترض سلامة ثوابته أبدًا.

---

## 2. أدوات التشخيص المتقدمة للأخطاء والانهيارات (`Backtrace`، `set_hook`، `miette`/`ariadne`، و `SpanTrace`)

معرفة «حدوث خطأ» لا تكفي في أنظمة الإنتاج؛ مهندس الأنظمة يحتاج **سلسلة الأسباب البرمجية (`Error::source`)**، و**تتبّع المكدّس أو الشجرة غير المتزامنة**، و**تشخيصات نصية دقيقة الموضع** دون تدمير الأداء.

### أ) `std::backtrace::Backtrace` والتحكّم بالتكلفة الإنتاجية

- **`Backtrace::capture()` مقابل `Backtrace::force_capture()`:**
  - **`capture()`** يلتقط المكدّس **فقط** عند تفعيل متغيّر البيئة **`RUST_BACKTRACE`** (`1` لإطار مختصر يرشّح إطارات وقت التشغيل، أو `full` لكل الإطارات) أو **`RUST_LIB_BACKTRACE`** (يضبط سلوك `Backtrace::capture()` داخل المكتبات والأخطاء **بمعزل** عن `RUST_BACKTRACE` الخاص بالذعر؛ مثال عملي: `RUST_BACKTRACE=1 RUST_LIB_BACKTRACE=0` لتصوير ذعر غير متوقع مع تعطيل التقاط المكدّس المكلف في أخطاء `Result` العادية).
  - **`force_capture()`** يلتقط المكدّس دائمًا بغضّ النظر عن متغيرات البيئة.
- **تكلفة الإنتاج (تحذير DoS ذاتي):** التقاط `Backtrace` وتحويل عناوينه إلى رموز (Symbolization) يقرأ جداول تفكيك DWARF ويخصّص ذاكرة (من عشرات الميكروثواني إلى عدة مللي ثوانٍ لكل التقاط). **لا تستدعِ `force_capture()` أبدًا في مسارات الأخطاء المتوقعة وعالية التكرار** (مثل `404`/`401` أو أخطاء التحقق من مدخلات المستخدم)، وإلا أصبحت معالجة الأخطاء نفسها نقطة تضخيم CPU تُسقط خدمتك.

### ب) `std::panic::set_hook` و `std::panic::take_hook` لقياس الانهيارات المُهيكل

- تتيح `set_hook` تسجيل دالة عالمية على مستوى العملية تُنفَّذ قبل تفكيك المكدّس لإرسال قياس انهيار مهيكل (ملف/سطر `info.location()`، نص الحمولة، اسم الخيط، و`Backtrace`).
- **نمط السلسلة (`Chaining`):** استدعِ `let prev = panic::take_hook();` أولًا ثم استدعِ `prev(info)` داخل الخطّاف الجديد حتى لا تُلغي تنسيق Rust الافتراضي أو خطّافات مكتبات المراقبة المثبّتة مسبقًا.
- **قواعد السلامة داخل الـ Panic Hook:**
  1. **لا تُطلق `panic!` داخل panic hook أبدًا** (قد يؤدي إلى ذعر متداخل وإجهاض فوري للعملية).
  2. **لا تحاول حجز أقفال `Mutex` قد يكون الخيط المذعور يحوزها أصلًا** (توقف دائم / Deadlock؛ استخدم قنوات غير حاجزة أو `try_lock` أو `stderr` المباشر).
  3. لأن الـ hook **حالة عالمية مشتركة بين كل الخيوط**، لا تعدّله عشوائيًا داخل اختبارات `cargo test` المتوازية دون عزل.

### ج) مثال عملي (1): المشي على سلسلة `Error::source()` والتقاط `Backtrace::capture()`

تجمع الدالة `collect_error_chain` كل رسائل الأسباب لسجلات JSON المهيكلة، بينما يحترم `Backtrace::capture()` متغيري `RUST_BACKTRACE` و `RUST_LIB_BACKTRACE` دون فرض تكلفة غير مرغوبة:

```rust
use std::backtrace::{Backtrace, BacktraceStatus};
use std::{error::Error, fmt};

#[derive(Debug)]
struct DbError(&'static str);
impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}
impl Error for DbError {}

#[derive(Debug)]
struct ServiceError { context: &'static str, source: DbError, backtrace: Backtrace }
impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.context) }
}
impl Error for ServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> { Some(&self.source) }
}

fn collect_error_chain(err: &dyn Error) -> Vec<String> {
    let mut chain = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(cause) = cur {
        chain.push(cause.to_string());
        cur = cause.source();
    }
    chain
}

let err = ServiceError {
    context: "فشل تحميل ملف تعريف المستأجر",
    source: DbError("انقطع الاتصال بقاعدة البيانات"),
    backtrace: Backtrace::capture(),
};
let chain = collect_error_chain(&err);
assert_eq!(chain, vec!["فشل تحميل ملف تعريف المستأجر", "انقطع الاتصال بقاعدة البيانات"]);
let bt_state = match err.backtrace.status() {
    BacktraceStatus::Captured => "captured",
    BacktraceStatus::Disabled => "disabled",
    BacktraceStatus::Unsupported => "unsupported",
    _ => "other",
};
println!("chain={} | backtrace={bt_state}", chain.len());
// chain=2 | backtrace=disabled
```

### مثال عملي (2): ربط `take_hook` و `set_hook` لقياس الانهيارات بأمان

لكي تسجّل تفاصيل الانهيار دون حجز أقفال أو الاعتماد على حالة عالمية متغيرة، التقط الخطّاف السابق أولًا عبر **`panic::take_hook()`**، ثم ثبّت خطّافًا مؤقتًا يستخرج موقع الذعر (`info.location()`) ورسالته (`info.payload().downcast_ref::<&str>()`) ويطبع سطر قياس مُهيكلًا مباشرةً إلى **`stderr`** عبر `eprintln!`.

وبعد انتهاء النطاق المحمي بـ `catch_unwind`، أعد الخطّاف السابق عبر **`panic::set_hook(prev_hook)`** حتى لا يتأثر بقية البرنامج (أما في خدمات الإنتاج طويلة التشغيل فاستدعِ `prev_hook(info)` داخل الخطّاف الجديد للحفاظ على سلسلته):

```rust
use std::panic;

let prev_hook = panic::take_hook();
panic::set_hook(Box::new(|info| {
    let loc = info
        .location()
        .map(|l| format!("{}:{}", l.file(), l.line()))
        .unwrap_or_else(|| "<unknown>".into());
    let msg = info.payload().downcast_ref::<&str>().copied().unwrap_or("<non-str>");
    eprintln!("[crash] {loc} | {msg}");
    // [crash] <file>:<line> | فشل فحص التوقيع
}));

let caught = panic::catch_unwind(|| panic!("فشل فحص التوقيع"));
panic::set_hook(prev_hook);
assert!(caught.is_err());
println!("hook_restored={}", caught.is_err());
// hook_restored=true
```

### د) تشخيصات النطاق المصدري للمترجمات والمحلّلات (`miette` و `ariadne`)

عندما تبني **محلّل إعدادات، محرّك سياسات، أو مترجم لغة DSL**، فإن رسالة نصية مسطّحة مثل `"invalid port at byte 14"` سيئة التجربة. هنا ننتقل من `Display` البسيط إلى تشخيصات بصرية محدَّدة النطاق (`Source Spans`):

- **`miette`:** مبنية على سمة `#[derive(Diagnostic)]` فوق `thiserror`؛ تربط كل خطأ برمز تشخيصي فريد (`code`)، ورسالة مساعدة (`help`)، ومقطع نص مصدري (`#[source_code] NamedSource`)، وتسميات تشير بدقة لموقع الرمز المخطئ (`#[label] SourceSpan`).
- **`ariadne`:** محرّك عرض تشخيصات منخفض المستوى وعالي المرونة، مثالي عندما تحتاج نطاقات متداخلة عبر عدة ملفات، أو ألوانًا وتنسيقات مخصصة (شائع جدًا مع محلّلات مثل `chumsky`).

```rust
// [خارجي: يتطلب حزمتي miette (مع ميزة fancy) و thiserror]
use miette::{Diagnostic, NamedSource, SourceSpan};
use thiserror::Error;

#[derive(Debug, Error, Diagnostic)]
#[error("منفذ غير صالح في ملف السياسة")]
#[diagnostic(
    code(policy::invalid_port),
    help("استخدم رقم منفذ غير مقيّد ضمن النطاق 1024..=65535")
)]
struct PolicyPortError {
    #[source_code]
    src: NamedSource<String>,
    #[label("القيمة هنا خارج النطاق المسموح")]
    bad_span: SourceSpan,
}
```

### هـ) تقارير الأخطاء الغنية للتطبيقات وأدوات CLI (`eyre` / `color-eyre`)

عندما تبني أداة سطر أوامر (`CLI`) أو تطبيقًا متزامنًا وتريد تقارير فشل أوضح من `anyhow` الافتراضي، تجمع **`color-eyre`** بين سلسلة أسباب `Error::source()` والتقاط `Backtrace` وخطّاف ذعر منسّق، مع إرفاق سياق ديناميكي عبر **`.wrap_err_with(...)`** ومقترح إصلاح عملي عبر **`.suggestion(...)`** في تقرير واحد.

وعندما ننتقل إلى البرمجة غير المتزامنة (`Tokio`) في [الدرس 4.5](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md)، نرى كيف نربط `color-eyre` بـ **`tracing-error` (`SpanTrace`)** لاستعادة المسار المنطقي عبر نقاط التعليق:

```rust
// [خارجي: يتطلب حزمة color-eyre]
use color_eyre::eyre::{Result, WrapErr};
use color_eyre::Section;

fn init_diagnostics() -> Result<()> {
    color_eyre::install()?; // يثبّت منسّق التقارير وخطّاف الذعر مع Backtrace
    Ok(())
}

fn load_policy(path: &str) -> Result<String> {
    std::fs::read_to_string(path)
        .wrap_err_with(|| format!("تعذّر قراءة ملف السياسة: {path}"))
        .suggestion("تحقّق من وجود الملف وصلاحيات القراءة قبل تشغيل الخدمة")
}
```

### و) مقارنة أدوات التشخيص المتقدمة في Rust

| الأداة / الآلية | ما الذي تلتقطه؟ | متى تستخدمها؟ | القيد أو التكلفة الأبرز |
| --- | --- | --- | --- |
| **`Error::source()`** | سلسلة الأسباب المهيكلة برمجيًا | **دائمًا** في كل مكتبة وخدمة إنتاجية | لا تحمل أرقام أسطر أو إطارات مكدّس تلقائيًا |
| **`std::backtrace::Backtrace`** | إطارات مكدّس الخيط الفيزيائي (OS Stack) | أخطاء البنية التحتية النادرة والانهيارات المتزامنة | مكلفة (`DWARF` + تخصيص) وتفقد السياق المنطقي في الكود غير المتزامن |
| **`panic::set_hook` / `take_hook`** | موقع الذعر، الحمولة، والخيط عند لحظة الانهيار | تسجيل قياسات الانهيار (Crash Telemetry) قبل الخروج | حالة عالمية؛ ممنوع الذعر أو التعليق داخلها |
| **`miette` / `ariadne`** | نطاقات مصدرية ملوَّنة (`SourceSpan`) + `code` + `help` | المترجمات، محلّلات الإعدادات، ومحركات السياسات والـ DSL | مصمّمة لتقارير المستخدم/المطوّر لا لسجلات الـ RPC الداخلية |
| **`color-eyre`** | سلسلة السياق + `Backtrace` + مقترحات الإصلاح (ومع `SpanTrace` في المستوى 4) | تطبيقات CLI والخدمات المتزامنة (وغير المتزامنة مع `tracing-error`) | تتطلب استدعاء `color_eyre::install()?` عند بدء التشغيل |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نُميّز بين خطأ المكتبة وخطأ التطبيق؟** لو أرجعت مكتبتك `anyhow::Error`، فستفقد المستدعي القدرة على التمييز البرمجي بين `RateLimited` و `InvalidToken` إلا بتحليل نص الرسالة الهش.
- **حجم نوع الخطأ:** تذكّر أن `Result<T, E>` حجمه يساوي `max(size_of::<T>(), size_of::<E>())` + الوسم؛ إذا كان `E` ضخمًا جدًا (> 128 بايت) في مسار ساخن، غلّفه داخل `Box<LargeError>` لئلا يبطّئ المسار الناجح `Ok(T)`.
- **منع تسريب الأخطاء (`Error Leakage`):** في خدمات الإنتاج، افصل دائمًا بين **الخطأ التشخيصي الداخلي** (سلسلة `source()` الكاملة، استعلامات SQL، مسارات الملفات — تُسجَّل داخليًا في سجلات المراقبة) وبين **رسالة الخطأ الموجهة للعميل** (رمز حالة ورسالة عامة مُعقَّمة). لا تُرجع `{:?}` أو سلسلة `anyhow::Error` الخام أبدًا في استجابة HTTP/API خارجية!
- **بيئات `no_std` (`core::error::Error`):** منذ **Rust 1.81.0** استقرّت السمة **`core::error::Error`** داخل `core` (و`thiserror` v2 يدعمها عبر `default-features = false`)، مما يتيح بناء سلاسل `source()` كاملة في النوى والأنظمة المضمَّنة بلا اعتماد على `std`.
- **الفرق الدقيق بين `panic = "unwind"` و `panic = "abort"`:** الوضع الافتراضي **`unwind`** يفكّ المكدّس ويشغّل دوال `Drop` ويُنهي **الخيط الحالي فقط** (ما لم يكن الخيط الرئيسي، وقد يترك أقفال `Mutex` مسمومة)، بينما **`abort`** يتخطى تفكيك المكدّس و`Drop` ويُنهي **العملية بأكملها فورًا** (حجم ثنائي أصغر وفشل حتمي في الأنظمة الحرجة).

## خطأ شائع

> **الخطأ 1:** استخدام `.unwrap()` في كود الإنتاج لقراءة ملفات أو تحليل JSON أو شبكة.
> **التصحيح:** أي إدخال خارجي سيفشل حتمًا في الإنتاج وسيُسقط خدمتك (DoS)؛ مرّر الخطأ بـ `?` أو عالجه بـ `match`/`unwrap_or_else`، واحصر `.expect("سبب استحالة الفشل")` في الثوابت المضمونة فقط.

> **الخطأ 2:** معاملة `std::panic::catch_unwind` كبديل لـ `try`/`catch` في Java/Python، أو تغليف كل خطأ بـ `AssertUnwindSafe` لإسكات المترجم.
> **التصحيح:** `catch_unwind` يفشل تمامًا مع `panic = "abort"` ويترك ثوابت البيانات الممزّقة والأقفال المسمومة خلفه؛ استخدم `Result` للأخطاء المتوقعة، واحصر `catch_unwind` في حدود FFI والخيوط والطلبات مع التخلّص من الحالة المشتبه بتمزّقها.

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

assert_eq!(validate_token(""), Err(AuthError::EmptyToken));
assert_eq!(validate_token("abc"), Err(AuthError::TooShort(3)));
assert_eq!(validate_token("token1234"), Ok("token1234"));
println!("auth errors ok");
// auth errors ok
```

</details>

---

- في المكتبات: صمّم هرمية أخطاء مُنمَّطة ومالكة لبياناتها (`Send + Sync + 'static`) بـ `enum` + `thiserror` مع تطبيق `Error::source()` و `From`.
- في التطبيقات: استخدم `anyhow::Result` (أو `color-eyre` مع `tracing-error::SpanTrace` للخدمات غير المتزامنة) مع `.context(...)`، وافصل السجل التشخيصي الداخلي عن رسالة العميل المُعقَّمة.
- احصر `std::panic::catch_unwind` في حدود FFI والخيوط والطلبات، واحترم عقد `UnwindSafe`/`AssertUnwindSafe` و `resume_unwind` دون تحويله إلى `try`/`catch`.
- لا تستدعِ `Backtrace::force_capture()` في مسارات الأخطاء الساخنة، واستخدم `take_hook`/`set_hook` بحذر لتسجيل الانهيارات و `miette`/`ariadne` لتشخيص النطاقات المصدرية.

**المصادر:** [The Rust Programming Language (Ch. 9)](https://doc.rust-lang.org/book/)، [The Rust Reference (Trait object lifetime bounds)](https://doc.rust-lang.org/reference/)، [`std::panic` (`catch_unwind`, `UnwindSafe`, `set_hook`)](https://doc.rust-lang.org/std/panic/index.html)، [`std::backtrace::Backtrace`](https://doc.rust-lang.org/std/backtrace/struct.Backtrace.html)، [`miette` Docs](https://docs.rs/miette/latest/miette/)، [`ariadne` Docs](https://docs.rs/ariadne/latest/ariadne/)، [`color-eyre` & `tracing-error` Docs](https://docs.rs/color-eyre/latest/color_eyre/)، [Effective Rust (Item 4)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 4)](https://rust-for-rustaceans.com/) | **السابق:** [3.1 Cargo ومساحات العمل (`Workspaces`)](01-cargo-and-workspaces.md) | **التالي:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md) | **الدليل:** [دليل المستوى](./README.md)
