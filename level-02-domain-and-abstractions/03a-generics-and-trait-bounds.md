# 2.3أ التعميم وقيود السمات (`Generics`, `where`, `impl Trait`, Blanket Impls)

التعميم (`Generics`) مع قيود السمات (`Trait Bounds`) يحقق **توزيعًا ساكنًا (Static Dispatch)** عبر **التخصيص الأحادي (Monomorphization)** — يولّد المترجم نسخة مخصصة لكل نوع ملموس بصفر تكلفة زمنية؛ وتجعل جمل `where` و `impl Trait` والسمات الفائقة (`Supertraits`) والتطبيقات الشاملة (`Blanket Impls`) الكود معبّرًا وقابلًا للتوسّع دون خرق تماسك المنظومة (`Coherence`).

**خريطة الدرس:** نبدأ من الصفر بتعريف السمة والدوال الافتراضية وقيود السمات (`<T: ...>` و `where`)، ثم التطبيقات الشاملة (`Blanket Impls`) قبل جمعها في **مثال عملي** متكامل، ثم نميّز بين `APIT` و `RPIT` (`+ use<..>` في Rust 2024) و `Monomorphization` وقاعدة اليتيم بـ `Newtype` والسمات الفائقة وسمات المكتبة القياسية.

## السمات والدوال الافتراضية وقيود `<T: ...>`

يمكن لأي سمة (`trait`) تقديم دالة افتراضية تعتمد على دوالها المطلوبة (مثل `badge(&self)` التي تستدعي `self.title()`). وعند كتابة دالة عامة `<T: Summarize>`، يتحقق المترجم من القيود **عند تعريف الدالة نفسها** وفق السمات المعلنة فقط:

```rust
trait Summarize {
    fn title(&self) -> &str;
    fn badge(&self) -> String { format!("[{}]", self.title()) } // دالة افتراضية
}

struct Alert(&'static str);
impl Summarize for Alert {
    fn title(&self) -> &str { self.0 } // يرث badge() تلقائيًا
}

assert_eq!(Alert("disk_full").badge(), "[disk_full]");
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استخدام {:?} دون تقييد النوع العام بسمة Debug
fn inspect<T>(value: &T) { println!("{value:?}"); } // E0277: `T` doesn't implement `Debug`
inspect(&42);
```

**لماذا يفشل؟** بخلاف قوالب C++ (`templates`) التي لا تُفحص إلا عند الاستدعاء، يفحص مترجم Rust الدالة العامة **عند تعريفها وفق قيودها المعلنة فقط** لا وفق أنواع الاستدعاء؛ وبما أن `T` غير مقيّد بـ `Debug` يرفضه المترجم فورًا بالخطأ **`E0277`**. أضف `where T: std::fmt::Debug`.

## التطبيقات الشاملة (`Blanket Impls`) وجملة `where`

يُطبّق **التطبيق الشامل** (`impl<T: Summarize + Debug> AuditLog for T`) سمةً جديدةً تلقائيًا لكل نوع يحقق شروطًا محدّدة دون تكرار الكود لكل هيكل، وتنقل جملة **`where`** القيود المركّبة تحت رأس الدالة لإبقاء التوقيع مقروءًا.

## مثال عملي: نظام تدقيق عام بـ `Summarize` و `Blanket Impl` و `where`

الآن نجمع الدوال الافتراضية وتخصيصها مع التطبيق الشامل وجملة `where` في مثال متكامل:

```rust
use std::fmt::Debug;

trait Summarize {
    fn title(&self) -> &str;
    fn badge(&self) -> String { format!("[{}]", self.title()) }
}
#[derive(Debug)]
struct Alert(&'static str);
impl Summarize for Alert { fn title(&self) -> &str { self.0 } }

#[derive(Debug)]
struct Reading { label: &'static str, sample: u32 }
impl Summarize for Reading {
    fn title(&self) -> &str { self.label }
    fn badge(&self) -> String { format!("[{}={}]", self.label, self.sample) }
}

trait AuditLog { fn log_line(&self) -> String; }
impl<T: Summarize + Debug> AuditLog for T {
    fn log_line(&self) -> String { format!("{} :: {:?}", self.badge(), self) }
}

fn print_audit<T>(item: &T) where T: AuditLog + Summarize {
    println!("title={} -> {}", item.title(), item.log_line());
}

fn main() {
    print_audit(&Alert("disk_full"));
    print_audit(&Reading { label: "cpu", sample: 92 });
    // title=disk_full -> [disk_full] :: Alert("disk_full")
    // title=cpu -> [cpu=92] :: Reading { label: "cpu", sample: 92 }
}
```

---

## تفكيك صياغة التعميم في Rust من المبادئ الأولى

### 1. القيود المركّبة `<T: Trait + Send>` وجملة `where`

- **الجمع بـ `+` (`<T: Summarize + Send>`):** يعني «يجب أن يحقق النوع `T` سمة `Summarize` **و** سمة العلامة `Send` (آمن للنقل بين الخيوط) معًا». لا توجد «وراثة» هنا؛ بل تقاطع عقود سلوكية يضمنها المترجم وقت الترجمة.
- **لماذا نحتاج `where`؟** عندما تتعدد المعاملات العامة أو القيود، تصبح رأس الدالة غير مقروءة، كما أن بعض القيود **لا يمكن كتابتها أصلًا** إلا في `where` — مثل تقييد نوع مركّب أو نوع مرتبط:

```rust
use std::fmt::{Debug, Display};

// قيد مركّب لا يُكتب داخل <...> بل في where فقط: Option<T> يجب أن يحقق Debug
fn log_if_present<T, U>(first: &T, second: Option<U>)
where
    T: Display + Send,
    Option<U>: Debug,
{
    println!("first={first} | second={second:?}");
}

log_if_present(&"node-1", Some(404u16));
// first=node-1 | second=Some(404)
```

### 2. عامل `Turbofish` (`::<T>`) — متى يحتاج الاستنتاج مساعدتك؟

يستنتج `rustc` الأنواع العامة تلقائيًا من المعاملات أو من نوع المتغير الهدف، لكن عندما يكون النوع العام في **القيمة المعادة فقط** أو غير محدد من السياق (مثل `str::parse` و `Iterator::collect` و `std::mem::size_of`)، يطلب المترجم تحديد النوع صراحةً عبر **`::<T>`**:

```rust
// str::parse<F: FromStr>(&self) -> Result<F, F::Err>
// بدون ::<u32> أو تعليق نوع على المتغير، لا يعرف المترجم هل تريد u32 أم i64 أم f64
let port = "8080".parse::<u16>().unwrap();
// يمكن استخدام `_` لترك نوع العنصر للاستنتاج وتحديد الحاوية فقط:
let nums = [1, 2, 3].into_iter().map(|n| n * 10).collect::<Vec<_>>();
println!("port={port} | nums={nums:?}");
// port=8080 | nums=[10, 20, 30]
```

> **لماذا `::` قبل `<T>`؟** في التعبيرات يلتبس المحلّل النحوي (`Parser`) بين `f<T>(x)` كاستدعاء دالة عامة وبين مقارنتين متتاليتين `(f < T) > (x)`. وجود الفاصل `::` يحسم الإعراب فورًا دون تراجع (`Zero Ambiguity`).

---

## `impl Trait`: معاملات (`APIT`) مقابل قيمة معادة (`RPIT`)

تظهر الصيغة نفسها `impl Trait` في موضعين مختلفين جذريًا في الدلالة:

| البُعد | موضع المعامل (`APIT`: `fn f(x: &impl Display)`) | موضع الإرجاع (`RPIT`: `fn f() -> impl Iterator<Item = i32>`) |
| --- | --- | --- |
| **من يختار النوع الملموس؟** | **المُستدعي (Caller)** — هي سكر نحوي لـ `fn f<T: Display>(x: &T)` | **الدالة نفسها (Callee)** — تُخفي النوع الملموس وتُعيد **نوعًا معتمًا (Opaque Type)** |
| **هل هو توزيع ديناميكي (`dyn`)؟** | **لا** — توزيع ساكن (`Monomorphization`) | **لا** — توزيع ساكن تمامًا (نوع ملموس **واحد** فقط يعرفه المترجم ولا يراه المستدعي) |
| **متى يُستخدم؟** | تقليل ضجيج التوقيع حين لا تحتاج تسمية `T` أو استدعاء `Turbofish` | إرجاع أنواع غير قابلة للتسمية مثل الدوال المغلقة (`Closures`) وسلاسل المكررات المركّبة |
| **القيد الأهم** | لا يمكن للمستدعي تمرير `f::<u32>(...)` عبر `Turbofish` | يجب أن تعيد كل فروع الدالة (`if/else`) **نفس النوع الملموس الواحد** |

### خطأ قريب في `RPIT`: إرجاع نوعين ملموسين مختلفين

```rust
use std::fmt::Display;

// ❌ RPIT ليس dyn Trait؛ يجب أن يكون هناك نوع ملموس واحد فقط!
fn pick(flag: bool) -> impl Display {
    if flag { 42i32 } else { "text" } // E0308: mismatched types (`i32` vs `&str`)
}
println!("{}", pick(true));
```

**لماذا يفشل؟** `-> impl Display` تعني «أعيد نوعًا ملموسًا **واحدًا** يحقق `Display` ولا أكشف اسمه». عندما يعيد فرع `i32` وآخر `&str` لا يوجد نوع ملموس واحد يمثلهما، فيرفضه المترجم بـ **`E0308`**. لإرجاع أنواع مختلفة وقت التشغيل، استخدم `enum` أو `Box<dyn Display>` (انظر الدرس 2.3ب).

### قواعد Rust 2024: التقاط الأعمار الدقيق (`+ use<..>`) في `RPIT`

في **Rust 2024** تلتقط `-> impl Trait` **جميع** معاملات النوع والعمر الموجودة في النطاق افتراضيًا (لتوحيد السلوك مع `async fn`).

وعندما تريد إخبار المترجم صراحةً أن القيمة المعادة **لا** تستعير عمرًا معينًا (مثل `_ctx: &str`) كي تستطيع تحريره أو تعديله فورًا، تستخدم صيغة الالتقاط الدقيق **`+ use<..>`** (ومعها `std::iter::repeat_n` في المثال أدناه):

```rust
// القيمة المعادة تلتقط T فقط ولا تلتقط عمر `_ctx` — فيظل استخدام `owned` بعد الاستدعاء قانونيًا
fn make_owned_iter<T: Clone>(item: T, _ctx: &str) -> impl Iterator<Item = T> + use<T> {
    std::iter::repeat_n(item, 2)
}

let mut ctx = String::from("request-1");
let iter = make_owned_iter(7u8, &ctx);
ctx.push_str("-done"); // مسموح لأن `iter` لا يلتقط عمر `&ctx` بفضل `+ use<T>`
let out: Vec<u8> = iter.collect();
println!("{ctx} -> {out:?}");
// request-1-done -> [7, 7]
```

---

## التخصيص الأحادي (`Monomorphization`) ومقايضات الأداء والحجم

عندما تستدعي `print_audit(&Alert(...))` و `print_audit(&Metric { ... })`، يقوم المترجم بنسخ جسم الدالة العامة وتوليد دالتين منفصلتين في كود الآلة:

```text
المصدر (دالة عامة واحدة):         كود الآلة بعد Monomorphization:
fn print_audit<T>(item: &T)  ──►  fn print_audit::<Alert>(item: &Alert)   (مباشر + Inlineable)
                             └──► fn print_audit::<Metric>(item: &Metric) (مباشر + Inlineable)
```

- **المكسب (Zero-Cost Abstraction):** لا يوجد مؤشر `vtable` ولا استدعاء غير مباشر؛ يستطيع LLVM تضمين (`Inlining`) الدالة بالكامل وتحسينها وكأنك كتبتها يدويًا لكل نوع.
- **الثمن الهندسي:** إذا كانت الدالة العامة ضخمة وتُستدعى بعشرات الأنواع الملموسة، يتضخم حجم الملف التنفيذي (**Code Bloat**) مما يضغط على ذاكرة تعليمات المعالج (`L1 I-Cache`) ويُبطئ زمن الترجمة.
- **حيلة مهندسي الأنظمة (Inner Non-Generic Helper):** كما تفعل المكتبة القياسية في `std::fs::read<P: AsRef<Path>>`، اجعل الدالة العامة **قشرة رقيقة جدًا** تحوّل المعامل إلى شريحة أو مرجع ملموس ثم تستدعي دالة داخلية غير عامة تُترجم **مرة واحدة فقط**:

```rust
fn process_bytes_inner(data: &[u8]) -> usize { data.iter().filter(|&&b| b != 0).count() }

// قشرة عامة صغيرة تُضمَّن مجانًا، بينما المنطق الثقيل له نسخة واحدة فقط في الثنائي
fn count_nonzero<T: AsRef<[u8]>>(input: T) -> usize {
    process_bytes_inner(input.as_ref())
}

println!("str={} | vec={}", count_nonzero("rust\0"), count_nonzero(vec![1u8, 0, 2]));
// str=4 | vec=2
```

---

## التطبيقات الشاملة (`Blanket Impls`)، قاعدة اليتيم (`Orphan Rule`)، والسمات الفائقة (`Supertraits`)

### 1. التطبيقات الشاملة (`Blanket Implementations`)
تمنح سمةً تلقائيًا لكل نوع يحقق شرطًا معينًا؛ أشهر مثال في المكتبة القياسية هو:
`impl<T: fmt::Display + ?Sized> ToString for T` — لهذا يحصل كل نوع يطبّق `Display` على `.to_string()` مجانًا، ولهذا أيضًا يرفض المترجم تطبيق `ToString` يدويًا على نوعك إذا كان يطبّق `Display` مسبقًا (`E0119` — تضارب التماسك).

### 2. قاعدة اليتيم (`Orphan Rule`) ونمط `Newtype`
لضمان **التماسك (Coherence)** — أي وجود تطبيق وحيد غير متضارب لأي زوج `(Trait, Type)` عبر جميع حزم المشروع — تفرض Rust **قاعدة اليتيم**:
> لا يمكنك كتابة `impl Trait for Type` إلا إذا كانت **السمة `Trait` أو النوع `Type` (أو كلاهما) معرّفة داخل حزمتك الحالية (Local Crate)**.
> **تفصيل دقيق (RFC 2451):** تسمح القاعدة المحدّثة أيضًا بكتابة `impl ForeignTrait<LocalType> for ForeignType` متى ظهر النوع المحلي مكشوفًا قبل أي معامل عام غير مغطّى (مثل `impl From<LocalId> for Vec<u8>` أو `impl PartialEq<LocalTag> for String`)، لأن أي حزمة خارجية أخرى لا تملك `LocalType` فلا يمكنها خلق تضارب.

لذلك يُمنع كتابة `impl fmt::Display for Vec<String>` مباشرة (كلاهما من `std`). والحل القياسي صفري التكلفة هو **نمط `Newtype`** (تغليف النوع الخارجي في هيكل محلي بـ 0 بايت إضافية):

```rust
use std::fmt;

struct DisplayList(Vec<String>); // Newtype محلي (نفس تمثيل Vec<String> في الذاكرة)

impl fmt::Display for DisplayList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.0.join(", "))
    }
}

let tags = DisplayList(vec!["auth".into(), "tls".into()]);
println!("tags={tags}");
// tags=[auth, tls]
```

### 3. السمات الفائقة (`Supertraits`: `trait Printable: Display + Debug`)
كتابة `trait Printable: Display + Debug` **ليست وراثة كائنية (OOP Inheritance)** ولا تنسخ حقولًا؛ بل هي سكر نحوي مكافئ تمامًا لـ `trait Printable where Self: Display + Debug`: أي «لا يُسمح لأي نوع بتطبيق `Printable` ما لم يكن يطبّق `Display` و `Debug` مسبقًا»، وبالتالي تستطيع دوال `Printable` الافتراضية استدعاء تنسيق `{}` و `{:?}` على `self` بأمان:

```rust
use std::fmt::{Debug, Display};

trait Printable: Display + Debug {
    fn describe(&self) -> String { format!("user={self} | dev={self:?}") }
}

#[derive(Debug)]
struct NodeId(u32);
impl Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "N{}", self.0) }
}
impl Printable for NodeId {}

println!("{}", NodeId(7).describe());
// user=N7 | dev=NodeId(7)
```

### 4. الثوابت المرتبطة (`Associated Constants`)، المعاملات الافتراضية، وتخفيف قيد `?Sized`

ثلاث لبنات قياسية تظهر باستمرار في سمات المكتبة القياسية ومكتبات الأنظمة:
- **الثوابت المرتبطة (`const MAX_FRAME: usize`):** تربط قيمة ثابتة وقت الترجمة بكل تنفيذ للسمة (يمكن إعطاؤها قيمة افتراضية داخل السمة).
- **معاملات الأنواع الافتراضية (`Default Type Parameters`):** مثل `trait Add<Rhs = Self>` في `std::ops`؛ تعفيك من كتابة النوع المتكرر عند الجمع مع نفس النوع، وتسمح بتخصيصه عند الحاجة (مثل جمع `Meters + Millimeters`).
- **تخفيف القيد الضمني `?Sized`:** يضيف المترجم تلقائيًا `T: Sized` لكل معامل عام `<T>` لأن القيم على المكدس تحتاج حجمًا ثابتًا؛ وعندما تستقبل الدالة مرجعًا `&T` أو مؤشرًا، يمكنك كتابة **`T: ?Sized`** لقبول الأنواع غير معلومة الحجم (**DSTs**) مثل `str` و `[u8]` و `dyn Trait`:

```rust
trait Protocol {
    const MAX_FRAME: usize = 1024;
    fn id(&self) -> u8;
}

struct FastProto;
impl Protocol for FastProto {
    const MAX_FRAME: usize = 4096;
    fn id(&self) -> u8 { 1 }
}

trait Combine<Rhs = Self> {
    type Output;
    fn combine(self, rhs: Rhs) -> Self::Output;
}
impl Combine for u32 {
    type Output = u32;
    fn combine(self, rhs: u32) -> u32 { self + rhs }
}

// `T: ?Sized` يسمح بتمرير `&str` و `&[u8]` بالإضافة إلى `&String` و `&u32`
fn byte_size_of_val<T: ?Sized>(val: &T) -> usize {
    std::mem::size_of_val(val)
}

fn main() {
    let p = FastProto;
    assert_eq!(FastProto::MAX_FRAME, 4096);
    assert_eq!(10u32.combine(5), 15);
    assert_eq!(byte_size_of_val("rust"), 4);
    println!("proto={} max={} bytes={}", p.id(), FastProto::MAX_FRAME, byte_size_of_val("rust"));
    // proto=1 max=4096 bytes=4
}
```

---

## سمات المكتبة القياسية المحورية (`From`/`Into`, `Default`, `Ord`/`PartialOrd`, `Add`)

توفّر المكتبة القياسية أربع عائلات من السمات تتكرر في كل واجهة برمجية نظيفة؛ فهم عقودها يمنع ازدواجية التحويلات والأخطاء الصامتة في الفرز والجمع:

| السمة القياسية | العقد الأساسي | متى تطبّقها ومتى تتجنبها؟ |
| --- | --- | --- |
| **`From<T>` / `Into<U>`** | تحويل مضمون النجاح (`Infallible`): طبّق **`From<T>` فقط** فيمنحك التطبيق الشامل `Into<U>` تلقائيًا | اقبل `impl Into<T>` في معاملات الدوال لمرونة المستدعي؛ للتحويل القابل للفشل استخدم `TryFrom` لا `From` |
| **`Default`** | قيمة ابتدائية منطقية عبر `T::default()` (ومعها اختصار تحديث الهياكل `..Default::default()`) | طبّقها للإعدادات والعدادات الآمنة فقط؛ **تجنّبها** على أنواع `Newtype`/`Typestate` التي قد ينتج صفرها حالة غير صالحة |
| **`PartialOrd` / `Ord`** | `PartialOrd` للترتيب الجزئي (`Option<Ordering>`, مثل `f64` مع `NaN`)، و`Ord` للترتيب الكلي (`Ordering`, يتطلب `Eq + PartialOrd`) | إلزامية لمفاتيح `BTreeMap` و`BinaryHeap` و`.sort()`؛ يجب أن تتطابق نتيجة `partial_cmp` مع `Some(self.cmp(other))` تمامًا |
| **`std::ops::Add<Rhs = Self>`** | تخصيص عامل الجمع `+` مع نوع مرتبط `type Output` ونقل ملكية المعاملين | مفيدة للكميات النطاقية مثل حصص البايتات (`ByteQuota`) والمدد؛ استخدم `saturating_add` أو `checked_add` داخليًا لتجنب الفيض الصامت |

يجمع المثال التالي السمات الأربع على نوع نطاقي لحصص الذاكرة (`ByteQuota`):

```rust
use std::cmp::Ordering;
use std::ops::Add;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteQuota(u64);

// 1) Default: حصة ابتدائية آمنة (4 KiB)
impl Default for ByteQuota {
    fn default() -> Self { Self(4096) }
}

// 2) From<u64>: يمنح u64 -> ByteQuota عبر `Into<ByteQuota>` تلقائيًا بفضل Blanket Impl
impl From<u64> for ByteQuota {
    fn from(bytes: u64) -> Self { Self(bytes) }
}

// 3) Ord + PartialOrd: ترتيب كلي متسق يتيح الفرز والاستخدام داخل BTreeMap و BinaryHeap
impl Ord for ByteQuota {
    fn cmp(&self, other: &Self) -> Ordering { self.0.cmp(&other.0) }
}
impl PartialOrd for ByteQuota {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

// 4) Add: جمع آمن بالـ saturating_add يمنع التفاف الأعداد الصحيحة (Integer Overflow)
impl Add for ByteQuota {
    type Output = Self;
    fn add(self, rhs: Self) -> Self { Self(self.0.saturating_add(rhs.0)) }
}

fn reserve(extra: impl Into<ByteQuota>) -> ByteQuota {
    ByteQuota::default() + extra.into()
}

fn main() {
    let mut quotas = [reserve(2048u64), ByteQuota::from(1024u64), ByteQuota::default()];
    quotas.sort();
    assert_eq!(quotas, [ByteQuota(1024), ByteQuota(4096), ByteQuota(6144)]);
    println!("sorted={quotas:?}");
    // sorted=[ByteQuota(1024), ByteQuota(4096), ByteQuota(6144)]
}
```

- **قاعدة عملية:** لا تطبّق `Into<U>` يدويًا إذا كان بوسعك تطبيق `From<T>`؛ فالمكتبة القياسية تحوي `impl<T, U: From<T>> Into<U> for T` فتكسب الاتجاهين (`ByteQuota::from(x)` و`x.into()`) بكتابة تطبيق واحد فقط.

## مقارنة: صيغ قيود السمات والتطبيق الشامل

| الأداة | الصيغة | متى تستخدمها؟ |
| --- | --- | --- |
| قيد مضمّن | `fn f<T: Clone + Send>(x: &T)` | قيد قصير أو ربط معاملين بنفس النوع `T` مع إتاحة `Turbofish` |
| `impl Trait` (معامل) | `fn f(x: &impl Clone)` | معاملات بسيطة لا تحتاج تسمية صريحة لـ `T` |
| `impl Trait` (إرجاع) | `fn f() -> impl Iterator<Item = u8>` | إخفاء نوع ملموس وحيد غير قابل للتسمية بتوزيع ساكن |
| جملة `where` | `fn f<T>(x: &T) where T: A + B` | قيود متعددة أو مركّبة (`Option<T>: Debug`) لوضوح التوقيع |
| سمة فائقة (`Supertrait`) | `trait Printable: Display + Debug` | اشتراط سمات مسبقة على `Self` ليعتمد عليها جسم السمة |
| تطبيق شامل | `impl<T: A> B for T` | منح سمة `B` تلقائيًا لكل نوع يحقق `A` (مثل `ToString`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **التخصيص الأحادي:** يزيل أي استدعاء غير مباشر ويمكّن الـ Inlining، لكنه يزيد حجم الملف التنفيذي وزمن الترجمة مع كثرة الأنواع الملموسة — عالج الدوال الضخمة بفصل قشرة عامة صغيرة تستدعي دالة داخلية غير عامة.
- **تماسك المنظومة (`Coherence`) وقاعدة اليتيم:** يمنعان تضارب التطبيقات عند ربط حزمتين تستخدمان نفس النوع الخارجي؛ وعندما تحتاج إلى مجموعة غير متجانسة من أنواع مختلفة وقت التشغيل، يتوقف التعميم الساكن وتنتقل إلى `dyn Trait` في الدرس التالي.

## خطأ شائع

> **الخطأ:** كتابة `impl<T: Summarize> AuditLog for T` ثم إضافة `impl AuditLog for Alert` لتخصيص `Alert`، أو الظن أن `-> impl Trait` يسمح بإرجاع نوعين مختلفين في `if/else`.
> **التصحيح:** Rust المستقرة لا تدعم التخصيص المتداخل فترفضه بـ `E0119` (استخدم **دالة افتراضية** داخل السمة للتخصيص الاختياري)؛ و`-> impl Trait` يعيد نوعًا ملموسًا **واحدًا** فقط (لا `dyn Trait`).

## توقّع النتيجة

ما الذي سيطبعه البرنامج التالي؟
```rust
trait Tag { fn label(&self) -> &'static str { "default" } }
struct Plain;
struct Custom;
impl Tag for Plain {}
impl Tag for Custom { fn label(&self) -> &'static str { "custom" } }
fn show<T: Tag>(x: &T) -> &'static str { x.label() }
println!("{} | {}", show(&Plain), show(&Custom));
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`default | custom`**؛ `Plain` ورث الدالة الافتراضية، بينما أعاد `Custom` تعريفها فأُخذت نسخته عند التخصيص الأحادي.
</details>

## تحدي

عرّف سمة `Scorable` بدالة `fn raw(&self) -> u32` ودالة افتراضية `fn passed(&self) -> bool { self.raw() >= 50 }`، ثم تطبيقًا شاملًا لسمة `Report` (`fn summary(&self) -> String`) لكل `T: Scorable`، ودالة `print_report<T>(x: &T) where T: Report` واختبرها على `Exam(75)`.
<details>
<summary>الحل المقترح</summary>

```rust
trait Scorable {
    fn raw(&self) -> u32;
    fn passed(&self) -> bool { self.raw() >= 50 }
}
trait Report { fn summary(&self) -> String; }
impl<T: Scorable> Report for T {
    fn summary(&self) -> String { format!("score={} pass={}", self.raw(), self.passed()) }
}
struct Exam(u32);
impl Scorable for Exam { fn raw(&self) -> u32 { self.0 } }
fn print_report<T>(x: &T) where T: Report { println!("{}", x.summary()); }
print_report(&Exam(75));
// score=75 pass=true
```
</details>

---

- `Monomorphization` يمنحك تجريدًا صفري التكلفة؛ استخدم `where` عند تعدد القيود، و`::<T>` عند غموض الاستنتاج، وقشرة عامة رقيقة لتجنّب تضخم الثنائي.
- `impl Trait` في المعاملات سكر نحوي لتعميم يختاره المستدعي، وفي الإرجاع نوع معتم **وحيد** تختاره الدالة بتوزيع ساكن (ومع `+ use<..>` في Rust 2024 تضبط الأعمار الملتقطة بدقة).
- `Supertraits` تشترط عقودًا مسبقة على `Self`، و`Blanket Impls` توسّع عائلات كاملة من الأنواع (مثل منح `Into` تلقائيًا من `From`)، بينما توحّد `Default` و`Ord`/`PartialOrd` و`Add` سلوك الأنواع النطاقية مع المكتبة القياسية؛ وطبّق السمات والقيود عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 10)](https://doc.rust-lang.org/book/)، [The Rust Reference — Impl Trait & Precise Capturing](https://doc.rust-lang.org/reference/types/impl-trait.html)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [2.2ب تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع](02b-typestate-hardening-and-type-level-programming.md) | **التالي:** [2.3ب الأنواع المرتبطة وكائنات السمات](03b-associated-types-and-trait-objects.md) | **الدليل:** [دليل المستوى](./README.md)
