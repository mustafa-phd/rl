# 3.2ب احتواء الذعر وأدوات التشخيص (`catch_unwind`, `Backtrace`, `set_hook`, `miette`, `color-eyre`)

عندما يضرب خلل برمجي غير متوقّع (`panic!`) خدمة إنتاجية، لا يجوز أن يُسقط طلب واحد شاذ بقية الخدمة. هنا نحتاج إلى حاجز عزل طارئ (**`std::panic::catch_unwind`**) عند حدود الطلبات أو الإضافات، مع أدوات تشخيص منظَّمة (**`Backtrace`** و **`set_hook`** و **`miette`/`color-eyre`**) تكشف السبب الجذري دون استنزاف المعالج.

**خريطة الدرس:** نبدأ بحدود استخدام `catch_unwind` ولماذا ليست بديلًا عن `try`/`catch`، ثم **`UnwindSafe`** و **`AssertUnwindSafe`** و **`resume_unwind`** في **مثال عملي** مع خطأين قريبين، ثم سلسلة الأسباب و `Backtrace` و `set_hook`، ونختم بقسم متقدم اختياري حول `miette` و `ariadne` و `color-eyre`.

## 1. احتواء الذعر وحدود العزل (`catch_unwind`)

**المشكلة في جملة:** كيف تمنع ذعرًا غير متوقع داخل معالج طلب أو إضافة من إسقاط الخادم بأكمله؟

**تشبيه حسي واضح:** **`catch_unwind`** مثل **قاطع كهربائي لغرفة واحدة**: إذا حدث تماس مفاجئ في الغرفة يفصل القاطع تلك الغرفة وحدها ويبقى بقية المبنى مضاءً — لكنه للطوارئ فقط، وليس زرًا لتشغيل وإطفاء المصباح كل يوم (ذلك دور `Result`).

**كود قصير:** تُعيد `catch_unwind` القيمة `Ok(R)` عند النجاح أو حمولة ذعر نستخرج نصها عبر `downcast_ref`:

```rust
use std::{any::Any, panic};

fn extract_panic_msg(payload: &dyn Any) -> &str {
    if let Some(msg) = payload.downcast_ref::<&str>() { msg }
    else if let Some(msg) = payload.downcast_ref::<String>() { msg.as_str() }
    else { "<non-str>" }
}

let isolated = panic::catch_unwind(|| -> u32 { panic!("فشل معالجة مدخل شاذ") });
let err = isolated.unwrap_err();
println!("panic={}", extract_panic_msg(err.as_ref()));
// panic=فشل معالجة مدخل شاذ
```

تعزل `catch_unwind` الذعر عند حدود الطلبات أو الإضافات وتعيد `Err(payload)` بدل إسقاط العملية؛ لكنها ليست بديلًا عن `try`/`catch` لأنها لا تلتقط `panic = "abort"` ولا فيضان المكدّس، كما أن الذعر داخل `Drop` أثناء التفكيك يُجهض العملية فورًا (تحقّق من `std::thread::panicking()`).

ستطبّقها لاحقًا عند عزل المهام في [المستوى 4](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) وحدود واجهة استدعاء الدوال الأجنبية (`FFI`) في [المستوى 7](../level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md).

---

## مثال عملي: `UnwindSafe` و `AssertUnwindSafe` واستئناف الذعر بـ `resume_unwind`

**المشكلة في جملة:** عندما ينقطع تنفيذ دالة مغلقة تعدّل حالة داخلية (`Cell` أو `RefCell`) بـ `panic!`، كيف نلتقط الذعر لتسجيله ثم نعيد تمريره دون ترك الحالة ممزّقة؟

**تشبيه حسي واضح:** قيد **`UnwindSafe`** يشبه **تحذيرًا على باب ورشة صيانة** ينبّهك أن توقف العمل فجأة قد يترك القطع مفككة؛ استخدام **`AssertUnwindSafe`** يعني أنك وقّعت تعهّدًا بإصلاح الحالة أو التخلص منها بعد الحادث.

**كود قصير:** نستخدم `AssertUnwindSafe` لتسجيل الذعر الداخلي في عدّاد وسجل تدقيق ثم نستأنفه عبر `panic::resume_unwind`:

```rust
use std::cell::{Cell, RefCell};
use std::panic::{self, AssertUnwindSafe};
let panic_count = Cell::new(0usize);
let audit_log = RefCell::new(Vec::<&'static str>::new());
let outer = panic::catch_unwind(AssertUnwindSafe(|| {
    if let Err(payload) = panic::catch_unwind(|| -> () { panic!("خطأ معالج طلب") }) {
        panic_count.set(panic_count.get() + 1);
        if let Ok(mut log) = audit_log.try_borrow_mut() {
            log.push("panic-recorded");
        }
        panic::resume_unwind(payload); // لا يُعيد تشغيل panic hook كما يفعل panic!()
    }
}));
println!("err={} | count={} | log={:?}", outer.is_err(), panic_count.get(), audit_log.borrow());
// err=true | count=1 | log=["panic-recorded"]
```

يلتقط الحاجز الداخلي الذعر ويحدّث `panic_count` و`audit_log` بأمان عبر `try_borrow_mut()` قبل أن يستأنف `panic::resume_unwind(payload)` التفكيك دون إعادة تشغيل `panic_hook` مرة ثانية، فيلتقطه الحاجز الخارجي وقد ارتفع العدّاد إلى `1` وسُجّل الحدث.

### خطأ قريب (1 — وقت الترجمة): تمرير `&mut T` مباشرةً إلى `catch_unwind`

يرفض المترجم افتراضيًا أي دالة مغلقة تلتقط مرجعًا قابلًا للتعديل `&mut T` داخل `catch_unwind`:

```rust
// ❌ خطأ ترجمة E0277: `&mut Vec<u32>` ليس `UnwindSafe` داخل `catch_unwind`
use std::panic;

let mut items = vec![1u32, 2];
let _ = panic::catch_unwind(|| {
    // ❌ خطأ ترجمة E0277: `&mut Vec<u32>` ليس `UnwindSafe`
    items.push(3);
});
```

**لماذا يفشل؟** لأن الذعر في منتصف تعديل `&mut items` قد يتركه في حالة غير متسقة بعد عودة التحكم للمستدعي.

### خطأ قريب (2 — وقت التشغيل): إساءة استخدام `AssertUnwindSafe` فوق ثابت مقترن

إسكات فحص المترجم عبر `AssertUnwindSafe` **لا يوفّر تراجعًا تلقائيًا (`Rollback`)**؛ شاهد كيف يتمزّق الثابت المحاسبي عند ذعر بين خطوتَين:

```rust
// ❌ [runtime] إساءة استخدام AssertUnwindSafe فوق ثابت مقترن
use std::panic::{self, AssertUnwindSafe};
struct Ledger {
    from_bal: u64,
    to_bal: u64,
    total: u64,
}
let mut ledger = Ledger { from_bal: 100, to_bal: 50, total: 150 };
let _ = panic::catch_unwind(AssertUnwindSafe(|| {
    ledger.from_bal -= 40; // الخطوة 1: خُصم المبلغ
    panic!("انقطاع قبل الإيداع"); // ذعر قبل الخطوة 2!
}));
if ledger.from_bal + ledger.to_bal != ledger.total {
    panic!("اختلّ الثابت!");
}
```

**لماذا يفشل وقت التشغيل؟** خُصم `40` دون إضافته؛ بعد `Err` من `catch_unwind(AssertUnwindSafe(...))` أتلف الكائن أو أعد بناءه من لقطة متسقة.

---

## 2. سلسلة الأسباب و `std::backtrace::Backtrace` و `set_hook`

**المشكلة في جملة:** كيف تجمع سلسلة الأسباب المنطقية وموضع الانهيار لتشخيص الأعطال الإنتاجية دون إبطاء المسارات الساخنة؟

**تشبيه حسي واضح:** **`Error::source()`** هو **تقرير التحقيق المكتوب** الذي يُحفظ دائمًا بتكلفة شبه صفرية، بينما **`Backtrace`** يشبه **تسجيل كاميرا عالي الدقة** لا تُشغّله إلا عند الحاجة لأن كلفته مرتفعة، و **`set_hook`** هو **الصندوق الأسود** الذي يسجّل لحظة السقوط.

**كود قصير:** للتشخيص المهيكل، امشِ على سلسلة `Error::source()` لتسجيل الأسباب برمجيًا:

```rust
use std::{error::Error, fmt, io};

#[derive(Debug)]
struct ServiceError {
    message: &'static str,
    source: io::Error,
}
impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl Error for ServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}
let err = ServiceError {
    message: "فشل",
    source: io::Error::other("انقطع"),
};
println!("source={}", err.source().unwrap()); // source=انقطع
```

تنفيذ `fmt::Display` مع `Error::source` يحفظ الرسالة العليا في طبقة الخدمة ويكشف السبب الجذري `io::Error` عبر `err.source()` دون ابتلاع السلسلة التشخيصية أو تحويلها لنص مسطّح.

ولجمع السلسلة الكاملة تلقائيًا مهما طال عمقها، نستخدم `std::iter::successors`:

```rust
use std::{error::Error, io};

fn collect_chain(err: &(dyn Error + 'static)) -> Vec<String> {
    std::iter::successors(Some(err), |&current| current.source())
        .map(ToString::to_string)
        .collect()
}
let err = io::Error::other("انقطع");
println!("chain={:?}", collect_chain(&err));
// chain=["انقطع"]
```

تتبع `std::iter::successors(Some(err), |&current| current.source())` سلسلة الأسباب من الخطأ الأعلى حتى `None` دون نسخ وسيطة، فتجمع رسالة كل طبقة وتطبع `chain=["انقطع"]` لخطأ مفرد (وكل الطبقات المتداخلة عند تمرير خطأ مغلَّف مثل `ServiceError`).

أما **`Backtrace::capture()`** فيلتقط إطارات المكدّس فقط عند تفعيل `RUST_BACKTRACE` (تجنّب `force_capture()` في المسارات الساخنة لأنه يستهلك وقتًا عاليًا):

```rust
use std::backtrace::{Backtrace, BacktraceStatus};

let bt = Backtrace::capture();
let bt_state = match bt.status() {
    BacktraceStatus::Captured => "captured",
    BacktraceStatus::Disabled => "disabled",
    BacktraceStatus::Unsupported => "unsupported",
    _ => "other",
};
println!("backtrace={bt_state}");
// backtrace=disabled
```

تفحص `Backtrace::capture()` متغير البيئة `RUST_BACKTRACE` وتعيد أثرًا فارغًا بتكلفة شبه صفرية عند تعطيله، وبفحص `bt.status()` يقرّر التطبيق ما يسجّله دون إبطاء المسارات الساخنة.

ولتسجيل موقع الذعر عالميًا قبل الخروج دون إلغاء السلوك الافتراضي، التقط الخطّاف السابق عبر **`panic::take_hook()`** ثم أعده بـ **`panic::set_hook(...)`** (وممنوع إطلاق `panic!` داخل الخطّاف):

```rust
use std::panic;

let prev_hook = panic::take_hook();
panic::set_hook(Box::new(|info| {
    let loc = info
        .location()
        .map(|location| format!("{}:{}", location.file(), location.line()))
        .unwrap_or_else(|| "<unknown>".into());
    let msg = info.payload().downcast_ref::<&str>().copied().unwrap_or("<non-str>");
    eprintln!("[crash] {loc} | {msg}");
}));
let caught = panic::catch_unwind(|| panic!("فشل فحص التوقيع"));
panic::set_hook(prev_hook);
println!("hook_restored={}", caught.is_err());
// hook_restored=true
```

الاحتفاظ بالخطّاف السابق عبر `panic::take_hook()` قبل تثبيت خطّاف التسجيل المخصّص يتيح استعادة السلوك الافتراضي بـ `panic::set_hook(prev_hook)` بعد التقاط الذعر، مع الالتزام بعدم إطلاق `panic!` جديد داخل الخطّاف أبدًا.

---

## مقارنة أدوات التشخيص المتقدمة

يوازن الجدول التالي بين أدوات التشخيص المختلفة من حيث ما تلتقطه وكلفتها التشغيلية:

| الأداة / الآلية | ما الذي تلتقطه؟ | متى تستخدمها؟ | القيد أو التكلفة الأبرز |
| --- | --- | --- | --- |
| **`Error::source()`** | سلسلة الأسباب المهيكلة برمجيًا | **دائمًا** في كل مكتبة وخدمة إنتاجية | لا تحمل إطارات مكدّس تلقائيًا |
| **`Backtrace`** | إطارات مكدّس التنفيذ الفيزيائي | أخطاء البنية التحتية النادرة والانهيارات | مكلفة فلا تُستدعَ في المسارات الساخنة |
| **`set_hook` / `take_hook`** | موقع الذعر والحمولة لحظة الانهيار | تسجيل قياسات الانهيار قبل الخروج | حالة عالمية؛ ممنوع الذعر داخلها |
| **`miette` / `ariadne`** | نطاقات مصدرية ملوَّنة + `code` + `help` | المترجمات ومحلّلات الإعدادات | مصمّمة لتقارير المطوّر لا لسجلات الاستدعاءات البعيدة (`RPC`) |
| **`color-eyre`** | سلسلة السياق + `Backtrace` + مقترحات الإصلاح | تطبيقات سطر الأوامر (`CLI`) والخدمات المتزامنة | تتطلب `color_eyre::install()?` عند البدء |

---

## قسم متقدم يمكن تخطيه: تشخيصات النطاق المصدري وتقارير CLI (`miette`، `ariadne`، و `color-eyre`)

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند بناء محلّل لغة أو أداة CLI غنية بالتقارير.

تربط **`miette`** الخطأ برمز تشخيصي ومقطع نص مصدري وتسمية تشير لموضع الخطأ (و **`ariadne`** تقدّم مرونة أعلى للنطاقات المتداخلة عبر عدة ملفات):

```rust
// [خارجي: يتطلب حزمتي miette (مع ميزة fancy) و thiserror]
use miette::{Diagnostic, NamedSource, SourceSpan};
use thiserror::Error;

#[derive(Debug, Error, Diagnostic)]
#[error("منفذ غير صالح في ملف السياسة")]
#[diagnostic(code(policy::invalid_port), help("استخدم منفذًا ضمن 1024..=65535"))]
struct PolicyPortError {
    #[source_code]
    src: NamedSource<String>,
    #[label("القيمة هنا خارج النطاق المسموح")]
    bad_span: SourceSpan,
}
```

يجمع `#[derive(Debug, Error, Diagnostic)]` بين رسالة الخطأ ورمز التشخيص `policy::invalid_port` ونصيحة الإصلاح، بينما يربط `#[source_code]` و`#[label]` النطاق `bad_span` بالنص المصدري ليطبع `miette` تقريرًا مرئيًا يحدد موضع الخطأ بدقة.

وتجمع **`color-eyre`** لتطبيقات CLI بين سلسلة `Error::source()` و `Backtrace` ومقترحات الإصلاح (`.suggestion(...)`):

```rust
// [خارجي: يتطلب حزمة color-eyre]
use color_eyre::eyre::{Result, WrapErr};
use color_eyre::Section;

fn init_diagnostics() -> Result<()> {
    color_eyre::install()?;
    Ok(())
}
fn parse_policy_port(raw: &str) -> Result<u16> {
    raw.trim()
        .parse::<u16>()
        .wrap_err_with(|| format!("تعذّر تحليل منفذ السياسة: {raw}"))
        .suggestion("أدخل رقم منفذ صحيحًا بين 1024 و 65535 قبل تشغيل الخدمة")
}
```

يثبّت `color_eyre::install()?` خطّاف الذعر وتنسيق التقارير مرة واحدة عند بدء التطبيق، ثم تُرفق `wrap_err_with` سياق القيمة كسولًا عند الفشل فقط مع `.suggestion(...)` لتوجيه المشغّل مباشرةً في الطرفية.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **`panic = "unwind"` مقابل `panic = "abort"`:** الوضع الافتراضي `unwind` يفكّ المكدّس ويشغّل `Drop` ويتيح لـ `catch_unwind` الالتقاط؛ بينما `abort` يُنهي العملية فورًا فتفقد `catch_unwind` قدرتها على الالتقاط.
- **متى يتوقف `AssertUnwindSafe` عن الأمان المنطقي؟** فور أن تتضمن الكتلة تعديلًا متعدد الخطوات لثابت مقترن؛ لا تُعِد استخدام الكائن بعد ذعر مُلتقط إلا بعد إعادة بنائه.

## خطأ شائع

> **الخطأ:** معاملة `std::panic::catch_unwind` كبديل لـ `try`/`catch`، أو استدعاء `Backtrace::force_capture()` مع كل خطأ تحقق من مدخلات مستخدم.
> **التصحيح:** استخدم `Result` للأخطاء المتوقعة واحصر `catch_unwind` في حدود العزل الطارئة، واعتمد `Backtrace::capture()` حتى لا تتحوّل معالجة الأخطاء إلى ثغرة استنزاف معالج.

## توقّع النتيجة

ما قيمة `outcome` بعد تنفيذ الكتلة التالية؟

```rust
use std::panic;

let result = panic::catch_unwind(|| {
    let nums = [10u32, 20];
    nums[0] + nums[1]
});
let outcome = result.ok();
println!("ok={outcome:?}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`ok=Some(30)`**؛ لأن الدالة المغلقة لم تذعر، فعادت `catch_unwind` بـ `Ok(30)` ثم نقلت `.ok()` القيمة إلى `outcome` على هيئة `Some(30)`.

</details>

## تحدي

اكتب دالة `run_isolated<F, T>(task: F) -> Result<T, String>` حيث `F: FnOnce() -> T + panic::UnwindSafe` تستدعي `panic::catch_unwind` وتُرجع `Ok(val)` عند النجاح، أو `Err(msg)` مستخرجًا من الحمولة (`&str` أو `String` أو `"unknown panic"`) عند الذعر، ثم اختبرها بحالة ناجحة وحالة ذعر.

<details>
<summary>الحل المقترح</summary>

```rust
use std::panic;

fn run_isolated<F, T>(task: F) -> Result<T, String>
where
    F: FnOnce() -> T + panic::UnwindSafe,
{
    panic::catch_unwind(task).map_err(|payload| {
        payload
            .downcast_ref::<&str>()
            .map(|msg| (*msg).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".to_string())
    })
}

println!("ok={:?}", run_isolated(|| 21 * 2));
// ok=Ok(42)
println!("err={:?}", run_isolated(|| -> u32 { panic!("boom") }));
// err=Err("boom")
```

تلتقط `panic::catch_unwind(task)` أي ذعر وتحوّل حمولته عبر `downcast_ref` إلى `String` سواء كانت `&str` أم `String` أم قيمة مجهولة، فتعيد الحالة السليمة `Ok(42)` وتعزل حالة الذعر كـ `Err("boom")` دون إنهاء العملية.

</details>

---

- احصر `std::panic::catch_unwind` في حدود العزل الطارئة ولا تعاملها كـ `try`/`catch`، وتذكّر أنها لا تلتقط `panic = "abort"`.
- احترم عقد `UnwindSafe`/`AssertUnwindSafe` واستخدم `resume_unwind` لتمرير الذعر نظيفًا دون تكرار `panic_hook`.
- تجنّب التقاط `Backtrace` القسري في المسارات الساخنة؛ وراجع تطبيق معمارية الأخطاء في [`examples/level-03-cli/`](../examples/level-03-cli/) ومختبر [`exercises/ex-03-errors-and-macros/`](../exercises/ex-03-errors-and-macros/).

**المصادر:** [`std::panic` (`catch_unwind`, `UnwindSafe`, `set_hook`)](https://doc.rust-lang.org/std/panic/index.html)، [`std::backtrace::Backtrace`](https://doc.rust-lang.org/std/backtrace/struct.Backtrace.html)، [`miette` Docs](https://docs.rs/miette/latest/miette/)، [`ariadne` Docs](https://docs.rs/ariadne/latest/ariadne/)، [`color-eyre` Docs](https://docs.rs/color-eyre/latest/color_eyre/) | **السابق:** [3.2 هندسة الأخطاء ومعماريتها](02-error-engineering.md) | **التالي:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md) | **الدليل:** [دليل المستوى](./README.md)
