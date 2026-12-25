# 3.2ب احتواء الذعر وأدوات التشخيص (`catch_unwind`, `Backtrace`, `set_hook`, `miette`, `color-eyre`)

عندما يضرب خلل برمجي غير متوقّع (`panic!`) خدمة إنتاجية، تحتاج إلى حاجز عزل طارئ (**`std::panic::catch_unwind`**) يمنع انهيار النظام بالكامل عند حدود الطلبات أو الإضافات، مع أدوات تشخيص منظَّمة (**`Backtrace`** و **`set_hook`** و **`miette`/`ariadne`** و **`color-eyre`**) تكشف السبب الجذري دون استنزاف المعالج.

**خريطة الدرس:** نبدأ بحدود استخدام `catch_unwind` ولماذا ليست بديلًا عن `try`/`catch`، ثم نفكّك `UnwindSafe` و `AssertUnwindSafe` و `resume_unwind` بأمثلة مركّزة وأخطاء قريبة، ثم ننتقل إلى `Backtrace::capture()` و `set_hook`/`take_hook`، ونختم بتشخيصات النطاق المصدري (`miette`/`ariadne`) وتقارير CLI الغنية (`color-eyre`).

## 1. احتواء الذعر وحدود العزل (`catch_unwind`)

الدالة **`std::panic::catch_unwind`** حاجز عزل طارئ للذعر عند حدود النظام، **وليست** آلية `try`/`catch` لمعالجة الأخطاء المتوقعة (التي تُعالَج دائمًا بـ `Result` كما في [الدرس 3.2](02-error-engineering.md)).

### متى يكون `catch_unwind` مشروعًا؟

| الحد المعماري | لماذا `catch_unwind` ضروري هنا؟ | ما الذي يحدث بدونه؟ |
| --- | --- | --- |
| **حدود طلبات الخدمة / المحرّكات** | تغليف كل معالج طلب بحاجز عزل يحوّل ذعر معالج معيب (مثل `index out of bounds`) إلى استجابة خطأ مُعقَّمة مع سجل داخلي | طلب شاذ واحد يُسقط مسار المعالجة كاملًا لبقية العملاء |
| **حواجز الإضافات (`Plugin` / `Callback`)** | عزل تنفيذ إضافة أو مشغّل اختبار، وتسجيل رسالة الذعر ثم المتابعة لمعالجة العناصر التالية | توقّف فوري لأداة الاختبار أو خط الأنابيب عند أول فشل غير متوقع |

> **حدود متقدّمة في المستويات اللاحقة:** ستطبّق `catch_unwind` لاحقًا عند عزل المهام المتعددة في [المستوى 4](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) وعند حدود الربط مع لغة C في [المستوى 7](../level-07-unsafe-ffi-and-miri/03-c-ffi-and-abi.md).

### لماذا `catch_unwind` **ليست** آلية `try`/`catch`؟

1. **لا تلتقط `panic = "abort"` إطلاقًا:** إذا بُني الثنائي بإعداد `panic = "abort"` في `Cargo.toml`، فإن `catch_unwind` لا تعيد `Err` أبدًا بل تُجهض العملية فورًا؛ كما لا تلتقط تجاوز المكدّس (`Stack Overflow`) أو `std::process::abort()`.
2. **تمزّق الثوابت الداخلية (`Torn Invariants`):** تفكيك المكدّس يوقف التنفيذ في منتصف عملية متعددة الخطوات (مثل خصم رصيد قبل إضافته). حتى لو التقطت الذعر، تبقى الحالة المعدَّلة جزئيًا فاسدة ما لم تُرمَ أو تُعَد لحالة متسقة.
3. **الذعر المزدوج داخل `Drop` يُجهض العملية:** إذا أطلقت `Drop::drop` ذعرًا جديدًا **أثناء تفكيك المكدّس** من ذعر سابق، تُجهض Rust العملية فورًا ولا تستطيع `catch_unwind` إنقاذها؛ تحقّق من **`std::thread::panicking()`** قبل أي عملية قابلة للذعر داخل `Drop`.

## مثال عملي: احتواء الذعر واستخراج رسالته من الحمولة الديناميكية

تُعيد `catch_unwind` القيمة `Ok(R)` عند النجاح أو حمولة ذعر ديناميكية (`Box<dyn Any + ...>`) عند الفشل نستخرج نصها بأمان عبر `downcast_ref`:

```rust
use std::{any::Any, panic};

fn extract_panic_msg(payload: &dyn Any) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "<non-str>"
    }
}

let isolated = panic::catch_unwind(|| -> u32 { panic!("فشل معالجة مدخل شاذ") });
let err = isolated.unwrap_err();
assert_eq!(extract_panic_msg(err.as_ref()), "فشل معالجة مدخل شاذ");
```

---

## 2. سمات `UnwindSafe` و `AssertUnwindSafe` واستئناف الذعر بـ `resume_unwind`

تقبل `std::panic::catch_unwind` إغلاقًا يحقق القيد `FnOnce() -> R + UnwindSafe`. تفكيك هذه الأدوات الأربع يوضح عقدها بدقة:

| العنصر / القيد | المعنى الدقيق من المبادئ الأولى | عقده الهندسي الدقيق |
| --- | --- | --- |
| **`UnwindSafe`** | سمة تلقائية تعني أن القيمة لا تتيح ملاحظة حالة متمزقة بعد عبور حاجز `catch_unwind` | مطبّ أمان منطقي لا سمة `unsafe`؛ المراجع **`&mut T`** هي **`!UnwindSafe`** لأن الذعر قد يترك `*r` معدَّلًا جزئيًا |
| **`RefUnwindSafe`** | سمة تلقائية تعني أن المرجع المشترك **`&T`** آمن عبر حاجز الذعر | أدوات التعديل الداخلي أحادية الخيط **`Cell<T>`** و **`RefCell<T>`** هي **`!RefUnwindSafe`** |
| **`AssertUnwindSafe<T>`** | غلاف صفري التكلفة يطبّق `UnwindSafe` و `RefUnwindSafe` بلا شروط | ينقل مسؤولية الثوابت إليك: بعد عودة `Err` يجب أن **تتلف الكائن** أو **تعيده لحالة متسقة** |
| **`panic::resume_unwind`** | يستأنف تفكيك المكدّس بالحمولة الملتقطة (`-> !`) | **لا يُعيد استدعاء `panic_hook` مرة ثانية** (بخلاف `panic!()`)؛ مثالي لتسجيل قياس عند حدٍّ وسيط ثم تمرير الذعر نظيفًا |

في المثال التالي نسجّل الذعر في عدّاد `Cell<usize>` وسجل `RefCell<Vec<&'static str>>` باستخدام `AssertUnwindSafe` و `try_borrow_mut()`، ثم نستأنف الذعر الأصلي نظيفًا عبر `resume_unwind`:

```rust
use std::cell::{Cell, RefCell};
use std::panic::{self, AssertUnwindSafe};

let panic_count = Cell::new(0usize);
let audit_log = RefCell::new(Vec::<&'static str>::new());
let outer = panic::catch_unwind(AssertUnwindSafe(|| {
    let inner: Result<(), _> = panic::catch_unwind(|| panic!("خطأ معالج طلب"));
    if let Err(payload) = inner {
        panic_count.set(panic_count.get() + 1);
        if let Ok(mut log) = audit_log.try_borrow_mut() {
            log.push("panic-recorded");
        }
        panic::resume_unwind(payload); // لا يُعيد تشغيل panic hook كما يفعل panic!()
    }
}));

assert!(outer.is_err());
assert_eq!(panic_count.get(), 1);
assert_eq!(audit_log.borrow().as_slice(), ["panic-recorded"]);
println!("count={} | resumed=true", panic_count.get());
// count=1 | resumed=true
```

### خطأ قريب (1 — وقت الترجمة): تمرير `&mut T` مباشرةً إلى `catch_unwind`

يرفض المترجم افتراضيًا أي إغلاق يلتقط مرجعًا قابلًا للتعديل `&mut T` داخل `catch_unwind`:

```rust
// ❌ خطأ قريب (ترجمة): تمرير `&mut Vec<u32>` مباشرةً إلى `catch_unwind` يفشل لأن `&mut T` ليس `UnwindSafe`
use std::panic;

let mut items = vec![1u32, 2];
let _ = panic::catch_unwind(|| {
    items.push(3); // خطأ ترجمة E0277: `&mut Vec<u32>` may not be safely transferred across an unwind boundary
});
```

**لماذا يفشل؟** المترجم يمنع التقاط `&mut items` تلقائيًا لأن الذعر في منتصف التعديل قد يترك `items` في حالة غير متسقة بعد عودة التحكم للمستدعي.

### خطأ قريب (2 — وقت التشغيل): إساءة استخدام `AssertUnwindSafe` فوق ثابت مقترن

إسكات فحص المترجم عبر `AssertUnwindSafe` **لا يوفّر تراجعًا تلقائيًا (`Rollback`)**؛ شاهد كيف يتمزّق الثابت المحاسبي عند حدوث ذعر بين خطوتَين مقترنتَين:

```rust
// ❌ [runtime] خطأ قريب (وقت التشغيل): إساءة استخدام `AssertUnwindSafe` فوق ثابت مقترن
use std::panic::{self, AssertUnwindSafe};

struct Ledger { from_balance: u64, to_balance: u64, expected_total: u64 }

let mut ledger = Ledger { from_balance: 100, to_balance: 50, expected_total: 150 };
let fail_before_credit = true;
let res = panic::catch_unwind(AssertUnwindSafe(|| {
    ledger.from_balance -= 40; // الخطوة 1: خُصم المبلغ
    if fail_before_credit {
        panic!("انقطاع قبل إتمام الإيداع"); // ذعر قبل الخطوة 2!
    }
    ledger.to_balance += 40;
}));
assert!(res.is_err());
assert_eq!(
    ledger.from_balance + ledger.to_balance,
    ledger.expected_total,
    "تمزّق الثابت المحاسبي بعد AssertUnwindSafe!"
);
```

**لماذا يفشل وقت التشغيل؟** خُصم `40` من `from_balance` ولم يُضف إلى `to_balance`. القاعدة الصارمة: بعد `Err` من `catch_unwind(AssertUnwindSafe(...))`، **أتلف الكائن أو أعد بناءه من لقطة متسقة** ولا تفترض سلامة ثوابته أبدًا.

---

## 3. سلسلة الأسباب و `std::backtrace::Backtrace`

معرفة «حدوث خطأ» لا تكفي في الإنتاج؛ تحتاج أولًا إلى المشي على سلسلة `Error::source()` لتسجيل الأسباب المهيكلة برمجيًا:

```rust
use std::{error::Error, fmt};

#[derive(Debug)]
struct DbError(&'static str);
impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}
impl Error for DbError {}

#[derive(Debug)]
struct ServiceError { context: &'static str, source: DbError }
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

let err = ServiceError { context: "فشل تحميل المستأجر", source: DbError("انقطع الاتصال") };
assert_eq!(collect_error_chain(&err), vec!["فشل تحميل المستأجر", "انقطع الاتصال"]);
println!("chain_len={}", collect_error_chain(&err).len());
// chain_len=2
```

أما **`std::backtrace::Backtrace`** فيلتقط إطارات المكدّس الفيزيائي مع تحكّم دقيق بالتكلفة:
- **`Backtrace::capture()`:** يلتقط المكدّس **فقط** عند تفعيل `RUST_BACKTRACE` (`1` أو `full`) أو `RUST_LIB_BACKTRACE` (الذي يضبط التقاط المكدّس داخل المكتبات بمعزل عن ذعر البرنامج؛ مثل `RUST_BACKTRACE=1 RUST_LIB_BACKTRACE=0`).
- **`Backtrace::force_capture()`:** يلتقط المكدّس دائمًا بغضّ النظر عن متغيرات البيئة.
- **تحذير تكلفة الإنتاج (DoS ذاتي):** التقاط `Backtrace` وفكّ رموز DWARF يستهلك عشرات الميكروثواني إلى عدة مللي ثوانٍ؛ **لا تستدعِ `force_capture()` في مسارات الأخطاء المتوقعة وعالية التكرار** (مثل أخطاء التحقق من مدخلات المستخدم).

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

---

## 4. خطّافات الذعر (`set_hook` و `take_hook`) لقياس الانهيارات

تتيح **`std::panic::set_hook`** تسجيل دالة عالمية تُنفَّذ قبل تفكيك المكدّس لتسجيل موقع الذعر (`info.location()`) ورسالته (`info.payload()`) إلى `stderr` أو نظام القياسات.

- **نمط السلسلة (`Chaining`):** التقط الخطّاف السابق أولًا عبر **`let prev = panic::take_hook();`** ثم استدعِ `prev(info)` داخل الخطّاف الجديد (أو أعد تثبيته بعد النطاق المعزول) حتى لا تُلغي تنسيق Rust الافتراضي.
- **قواعد السلامة داخل الـ Panic Hook:** لا تُطلق `panic!` داخل خطّاف الذعر أبدًا (قد يسبّب إجهاضًا فوريًا)، ولا تعتمد على حالة قابلة للتعليق أو موارد مملوكة للرمز المذعور؛ اكتفِ بكتابة سطر قياس خفيف إلى `stderr`.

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

---

## 5. تشخيصات النطاق المصدري وتقارير CLI (`miette`، `ariadne`، و `color-eyre`)

عندما تبني محلّل إعدادات أو محرّك سياسات أو أداة `CLI`، لا تكفي رسالة نصية مسطّحة؛ تحتاج إلى تشخيصات بصرية دقيقة الموضع أو تقارير سياق غنية:

- **`miette`:** مبنية على `#[derive(Diagnostic)]` فوق `thiserror`؛ تربط الخطأ برمز تشخيصي (`code`)، ورسالة مساعدة (`help`)، ومقطع نص مصدري (`NamedSource`)، وتسمية تشير لموضع الخطأ (`SourceSpan`).
- **`ariadne`:** محرّك عرض تشخيصات منخفض المستوى وعالي المرونة للنطاقات المتداخلة عبر عدة ملفات.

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

أما لأدوات سطر الأوامر والتطبيقات المتزامنة، فتجمع **`color-eyre`** بين سلسلة `Error::source()` والتقاط `Backtrace` وخطّاف ذعر منسّق، مع إرفاق سياق ديناميكي عبر **`.wrap_err_with(...)`** ومقترح إصلاح عبر **`.suggestion(...)`** (وستتعرّف على تتبّع المهام غير المتزامنة عند انتقالك إلى [الدرس 4.5](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md)):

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

## مقارنة أدوات التشخيص المتقدمة

| الأداة / الآلية | ما الذي تلتقطه؟ | متى تستخدمها؟ | القيد أو التكلفة الأبرز |
| --- | --- | --- | --- |
| **`Error::source()`** | سلسلة الأسباب المهيكلة برمجيًا | **دائمًا** في كل مكتبة وخدمة إنتاجية | لا تحمل أرقام أسطر أو إطارات مكدّس تلقائيًا |
| **`Backtrace`** | إطارات مكدّس التنفيذ الفيزيائي | أخطاء البنية التحتية النادرة والانهيارات | مكلفة (`DWARF` + تخصيص) فلا تُستدعَ في المسارات الساخنة |
| **`set_hook` / `take_hook`** | موقع الذعر والحمولة عند لحظة الانهيار | تسجيل قياسات الانهيار قبل الخروج | حالة عالمية؛ ممنوع الذعر داخلها |
| **`miette` / `ariadne`** | نطاقات مصدرية ملوَّنة (`SourceSpan`) + `code` + `help` | المترجمات، محلّلات الإعدادات، ومحركات السياسات | مصمّمة لتقارير المطوّر/المستخدم لا لسجلات الـ RPC |
| **`color-eyre`** | سلسلة السياق + `Backtrace` + مقترحات الإصلاح | تطبيقات `CLI` والخدمات المتزامنة | تتطلب استدعاء `color_eyre::install()?` عند بدء التشغيل |

## لماذا يعمل هكذا ومتى يتوقف؟

- **`panic = "unwind"` مقابل `panic = "abort"`:** الوضع الافتراضي **`unwind`** يفكّ المكدّس ويشغّل دوال `Drop` ويتيح لـ `catch_unwind` الالتقاط؛ بينما **`abort`** يتخطى تفكيك المكدّس ويُنهي العملية بأكملها فورًا (حجم ثنائي أصغر وفشل حتمي في الأنظمة الحرجة، فتفقد `catch_unwind` قدرتها على الالتقاط).
- **متى يتوقف `AssertUnwindSafe` عن الأمان المنطقي؟** فور أن تتضمن الكتلة تعديلًا متعدد الخطوات لثابت مقترن؛ لا تعيد استخدام الكائن بعد ذعر مُلتقط إلا إذا أعدت بناءه بالكامل.

## خطأ شائع

> **الخطأ:** معاملة `std::panic::catch_unwind` كبديل لـ `try`/`catch`، أو استدعاء `Backtrace::force_capture()` مع كل خطأ تحقق من مدخلات مستخدم.
> **التصحيح:** استخدم `Result` للأخطاء المتوقعة واحصر `catch_unwind` في حدود العزل الطارئة، واعتمد `Backtrace::capture()` حتى لا تتحوّل معالجة الأخطاء إلى ثغرة استنزاف معالج (DoS).

## توقّع النتيجة

ما قيمة `result` بعد تنفيذ الكتلة التالية؟

```rust
use std::panic;

let result = panic::catch_unwind(|| {
    let nums = [10u32, 20];
    nums[0] + nums[1]
});
println!("ok={:?}", result.ok());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`ok=Some(30)`**؛ لأن الإغلاق لم يذعر، فعادت `catch_unwind` بـ `Ok(30)` ثم حوّلتها `.ok()` إلى `Some(30)`.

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
        if let Some(s) = payload.downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic".to_string()
        }
    })
}

assert_eq!(run_isolated(|| 21 * 2), Ok(42));
assert_eq!(run_isolated(|| -> u32 { panic!("boom") }), Err("boom".to_string()));
println!("isolated_ok=true");
// isolated_ok=true
```

</details>

---

- احصر `std::panic::catch_unwind` في حدود العزل الطارئة ولا تعاملها كـ `try`/`catch`، وتذكّر أنها لا تلتقط `panic = "abort"`.
- احترم عقد `UnwindSafe`/`AssertUnwindSafe` (أتلف الحالة المشتبه بتمزّقها) واستخدم `resume_unwind` لتمرير الذعر نظيفًا دون تكرار `panic_hook`.
- لا تستدعِ `Backtrace::force_capture()` في المسارات الساخنة، واستخدم `take_hook`/`set_hook` بحذر و `miette`/`ariadne`/`color-eyre` لتشخيصات واضحة.
- راجع تطبيق معمارية الأخطاء في المستوى 3 داخل [`examples/level-03-cli/`](../examples/level-03-cli/) ومختبر البدء [`exercises/ex-03-errors-and-macros/`](../exercises/ex-03-errors-and-macros/).

**المصادر:** [`std::panic` (`catch_unwind`, `UnwindSafe`, `set_hook`)](https://doc.rust-lang.org/std/panic/index.html)، [`std::backtrace::Backtrace`](https://doc.rust-lang.org/std/backtrace/struct.Backtrace.html)، [`miette` Docs](https://docs.rs/miette/latest/miette/)، [`ariadne` Docs](https://docs.rs/ariadne/latest/ariadne/)، [`color-eyre` Docs](https://docs.rs/color-eyre/latest/color_eyre/) | **السابق:** [3.2 هندسة الأخطاء ومعماريتها](02-error-engineering.md) | **التالي:** [3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق](03-testing-and-documentation.md) | **الدليل:** [دليل المستوى](./README.md)
