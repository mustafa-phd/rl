# 2.2 التعميم، قيود السمات، والعموميات الثابتة (`Generics`, `where`, `impl Trait`, `const generics`)

التعميم (`Generics`) مع قيود السمات (`Trait Bounds`) يحقق **توزيعًا ساكنًا (`Static Dispatch`)** عبر **التخصيص الأحادي (`Monomorphization`)** — يولّد المترجم نسخة مخصصة لكل نوع ملموس بصفر تكلفة زمنية؛ وتجعل جمل `where` والاشتقاق التلقائي **`#[derive(...)]`** و`impl Trait` والعموميات الثابتة (`const generics`) والتطبيقات الشاملة (`Blanket Impls`) الكود معبّرًا وقابلًا للتوسّع دون خرق تماسك المنظومة (`Coherence`).

**خريطة الدرس:** نبدأ بتعريف السمة (`trait`) وتنفيذها والاشتقاق التلقائي **`#[derive(...)]`** وقيود السمات (`<T: ...>` و`where`) والتطبيقات الشاملة (`Blanket Impls`) قبل جمعها في **مثال عملي**، ثم ندرس **العموميات الثابتة (`const generics`)**، ونميّز بين `APIT` و`RPIT` (`+ use<..>` في Rust 2024) و`Monomorphization` وقاعدة اليتيم بـ `Newtype` والسمات الفائقة وسمات المكتبة القياسية (`From`/`Into` مع `?`، `Default`، `Ord`).

## 1. السمات والدوال الافتراضية وقيود `<T: ...>`

تحدّد السمة (`trait`) عقدًا سلوكيًا مشتركًا بين أنواع مختلفة. ويمكن لأي سمة تقديم **دالة افتراضية** تعتمد على دوالها المطلوبة (مثل `badge(&self)` التي تستدعي `self.title()`)؛ فيرثها كل نوع يطبّق السمة تلقائيًا أو يعيد تخصيصها عند الحاجة:

```rust
trait Summarize {
    fn title(&self) -> &str;
    fn badge(&self) -> String { format!("[{}]", self.title()) }
}
struct Alert(&'static str);
impl Summarize for Alert { fn title(&self) -> &str { self.0 } }

println!("{}", Alert("disk_full").badge());
// [disk_full]
```

وعند كتابة دالة عامة `<T: Summarize>`، يتحقق المترجم من القيود **عند تعريف الدالة نفسها** وفق السمات المعلنة فقط، لا عند استدعائها كما في قوالب C++.

### خطأ قريب (Near-Miss): استخدام `{:?}` دون تقييد `T: Debug`

يفحص مترجم Rust جسم الدالة العامة عند تعريفها بناءً على القيود المعلَنة فقط، ولا ينتظر استدعاءها؛ لذلك يرفض استخدام `{:?}` على نوع عام غير مقيّد بـ `Debug`:

```rust
// ❌ استخدام {:?} دون تقييد النوع العام بسمة Debug
fn inspect<T>(value: &T) { println!("{value:?}"); } // E0277: `T` doesn't implement `Debug`
inspect(&42);
```

**لماذا يفشل؟** يفحص مترجم Rust الدالة العامة **عند تعريفها وفق قيودها المعلنة فقط**؛ وبما أن `T` غير مقيّد بـ `Debug` يرفضه المترجم فورًا بالخطأ **`E0277`**. أضف `where T: std::fmt::Debug`.

## 2. الاشتقاق التلقائي (`#[derive(...)]`)، التطبيقات الشاملة (`Blanket Impls`)، وجملة `where`

بدل كتابة تنفيذات متكررة لسمات قياسية مثل الطباعة التشخيصية (`Debug`) أو النسخ (`Clone`/`Copy`) أو المساواة (`PartialEq`/`Eq`) لكل هيكل جديد، تمنحك Rust السمة **`#[derive(Debug, Clone, Copy, PartialEq, Eq)]`** لتوليد تنفيذ السمة تلقائيًا وقت الترجمة بشرط أن تحقّق جميع حقول الهيكل تلك السمة أيضًا.

كما يُطبّق **التطبيق الشامل (`Blanket Impl`)** مثل `impl<T: Summarize + Debug> AuditLog for T` سمةً جديدةً تلقائيًا لكل نوع يحقق شروطًا محدّدة دون تكرار الكود لكل هيكل، وتنقل جملة **`where`** القيود المركّبة تحت رأس الدالة لإبقاء التوقيع مقروءًا.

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

print_audit(&Alert("disk_full"));
// title=disk_full -> [disk_full] :: Alert("disk_full")
print_audit(&Reading { label: "cpu", sample: 92 });
// title=cpu -> [cpu=92] :: Reading { label: "cpu", sample: 92 }
```

---

## 3. العموميات الثابتة (`const generics` / `const N: usize`)

كما تسمح التعميمات بتمرير **نوع** `<T>`، تسمح **العموميات الثابتة (`const generics`)** بإدخال **قيمة عددية ثابتة وقت الترجمة** (مثل طول مصفوفة `const N: usize`) في هوية النوع نفسه! أي أن `VecN<2>` و`VecN<3>` **نوعان مختلفان تمامًا** يولّد لهما المترجم نسخًا مخصصة عبر `Monomorphization`.

بهذا يصبح جمع متجهين بطولين مختلفين **خطأ ترجمة** بصفر تكلفة زمنية (وسنرى في [الدرس 2.5](05-iterators-and-closures.md) كيف نختصر الحلقة بـ `std::array::from_fn` بعد دراسة الدوال المغلقة، ثم في [الدرس 2.6](06-typestate-and-invariants.md) كيف نضيف وسم وحدات صفري الحجم لمنع خلط الأمتار بالثواني):

```rust
struct VecN<const N: usize> { vals: [f64; N] }

impl<const N: usize> VecN<N> {
    fn new(vals: [f64; N]) -> Self { Self { vals } }
    fn add(self, rhs: Self) -> Self {
        let mut out = [0.0; N];
        for i in 0..N { out[i] = self.vals[i] + rhs.vals[i]; }
        Self::new(out)
    }
}

let d = VecN::<2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
assert_eq!(d.vals, [4.0, 6.0]);
println!("sum={:?}", d.vals);
// sum=[4.0, 6.0]
```

- **قيد Rust المستقرة:** لا تدعم `const generics` المستقرة حتى الآن **التعبيرات الحسابية الاعتباطية على المعاملات الثابتة** في التوقيعات (مثل إرجاع `[f64; N + 1]` أو `VecN<{ N * 2 }>`)؛ فميزة `generic_const_exprs` ما تزال غير مستقرة (`nightly` فقط).

### خطأ قريب: جمع متجهين ببُعدين مختلفين (`E0308`)

لأن الثابت `N` جزء من هوية النوع نفسه، يُعدّ `VecN<2>` و`VecN<3>` نوعَين مختلفين تمامًا؛ وعند محاولة جمعهما يوقف المترجم الخلط قبل التشغيل:

```rust
struct VecN<const N: usize> { vals: [f64; N] }
impl<const N: usize> VecN<N> {
    fn new(vals: [f64; N]) -> Self { Self { vals } }
    fn add(self, rhs: Self) -> Self {
        let mut out = [0.0; N];
        for i in 0..N { out[i] = self.vals[i] + rhs.vals[i]; }
        Self::new(out)
    }
}
// ❌ جمع متجه ثنائي الأبعاد مع متجه ثلاثي الأبعاد
let a = VecN::<2>::new([1.0, 2.0]);
let b = VecN::<3>::new([3.0, 4.0, 5.0]);
let _ = a.add(b); // خطأ ترجمة E0308: expected `VecN<2>`, found `VecN<3>`
```

**لماذا يفشل؟** لأن `const N` جزء من هوية النوع، فيرى المترجم `VecN<2>` و`VecN<3>` نوعين متنافرين تمامًا (**`E0308`**) دون أي فحص طول وقت التشغيل.

---

## 4. القيود المركّبة (`where`) وعامل `Turbofish` (`::<T>`)

- **الجمع بـ `+` (`<T: Display + Clone>`):** يعني «يجب أن يحقق النوع `T` سمة `Display` **و** سمة `Clone` معًا»؛ لا توجد وراثة هنا بل تقاطع عقود سلوكية.
- **لماذا نحتاج `where`؟** عندما تتعدد القيود أو عندما نقيّد نوعًا مركّبًا مثل `Option<U>: Debug` (وهو قيد لا يُكتب داخل `<...>` أصلًا):

```rust
use std::fmt::{Debug, Display};

fn log_if_present<T, U>(first: &T, second: Option<U>)
where
    T: Display + Clone,
    Option<U>: Debug,
{
    println!("first={first} | second={second:?}");
}

log_if_present(&"node-1", Some(404u16));
// first=node-1 | second=Some(404)
```

أما عامل **`Turbofish` (`::<T>`)** فيُستخدم حين يظهر النوع العام في **القيمة المعادة فقط** ولا يستطيع المترجم استنتاجه من المعاملات — مثل تحويل نص إلى عدد عبر `str::parse::<u16>()` أو إنشاء متجه فارغ بقيمته الافتراضية عبر `Vec::<u16>::default()` (وسنفصّل سمة `Default` في القسم 8)؛ فوجود الفاصل `::` يمنع التباس المحلّل النحوي بين `<` كقوس نوع وبين `<` كمقارنة عددية:

```rust
let port = "8080".parse::<u16>().unwrap();
let empty = Vec::<u16>::default();
println!("port={port} | empty_len={}", empty.len());
// port=8080 | empty_len=0
```

---

## 5. `impl Trait`: معاملات (`APIT`) مقابل قيمة معادة (`RPIT`)

تظهر الصيغة نفسها `impl Trait` في موضعين مختلفين جذريًا في الدلالة؛ في موضع المعامل تختصر كتابة دالة عامة يختار نوعها المستدعي، وفي موضع الإرجاع تخفي النوع الملموس خلف عقد سمة واحد يختاره كاتب الدالة:

| البُعد | موضع المعامل (`APIT`: `fn f(x: &impl Display)`) | موضع الإرجاع (`RPIT`: `fn f() -> impl Display`) |
| --- | --- | --- |
| **من يختار النوع الملموس؟** | **المُستدعي (`Caller`)** — هي سكر نحوي لـ `fn f<T: Display>(x: &T)` | **الدالة نفسها (`Callee`)** — تُخفي النوع الملموس وتُعيد **نوعًا معتمًا (`Opaque Type`)** |
| **هل هو توزيع ديناميكي (`dyn`)؟** | **لا** — توزيع ساكن (`Monomorphization`) | **لا** — توزيع ساكن تمامًا (نوع ملموس **واحد** فقط يعرفه المترجم ولا يراه المستدعي) |
| **متى يُستخدم؟** | تقليل ضجيج التوقيع حين لا تحتاج تسمية `T` أو استدعاء `Turbofish` | إخفاء النوع الداخلي الملموس خلف عقد سمة (مثل `impl Display`) لإتاحة تغيير التنفيذ دون كسر المستدعين |
| **القيد الأهم** | لا يمكن للمستدعي تمرير `f::<u32>(...)` عبر `Turbofish` | يجب أن تعيد كل فروع الدالة (`if/else`) **نفس النوع الملموس الواحد** |

### خطأ قريب في `RPIT`: إرجاع نوعين ملموسين مختلفين

تشترط صيغة `-> impl Display` أن تعيد جميع فروع الدالة نوعًا ملموسًا واحدًا يختاره المترجم وقت الترجمة، وإلا فشل التطابق بين فروع `if`/`else`:

```rust
use std::fmt::Display;

// ❌ RPIT ليس dyn Trait؛ يجب أن يكون هناك نوع ملموس واحد فقط!
fn pick(flag: bool) -> impl Display {
    if flag { 42i32 } else { "text" } // E0308: mismatched types (`i32` vs `&str`)
}
println!("{}", pick(true));
```

**لماذا يفشل؟** `-> impl Display` تعني «أعيد نوعًا ملموسًا **واحدًا** يحقق `Display` ولا أكشف اسمه». عندما يعيد فرع `i32` وآخر `&str` يرفضه المترجم بـ **`E0308`**. لإرجاع أنواع مختلفة وقت التشغيل، استخدم `enum`، أو كائنات السمات (`&dyn Display` في [الدرس 2.3](03-associated-types-and-trait-objects.md) و`Box<dyn Display>` في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md)).

### قواعد Rust 2024: التقاط الأعمار الدقيق (`+ use<..>`) في `RPIT`

في **Rust 2024** تلتقط صيغة `-> impl Trait` **جميع** معاملات النوع والعمر الموجودة في توقيع الدالة افتراضيًا؛ ما يعني أن المترجم يفترض احتياطيًا أن القيمة المعادة قد تستعير أي مرجع مُمرَّر مثل `_ctx: &str`، فيمنع تعديل `ctx` ما دامت القيمة المعادة حيّة.

وعندما تعيد الدالة قيمةً مملوكةً من `T` ولا تعتمد فعليًا على عمر `_ctx`، تُخبر المترجم صراحةً بذلك عبر صيغة الالتقاط الدقيق **`+ use<T>`** — أي «القيمة المعادة تلتقط معامل النوع `T` فقط ولا تستعير عمر `&ctx`»، فيُسمح بتعديل `ctx` فورًا بينما يبقى `label` صالحًا للطباعة:

```rust
use std::fmt::Display;

fn make_owned_label<T: Display>(value: T, _ctx: &str) -> impl Display + use<T> {
    value
}

let mut ctx = String::from("request-1");
let label = make_owned_label(8080u16, &ctx);
ctx.push_str("-done"); // مسموح لأن `label` لا يلتقط عمر `&ctx` بفضل `+ use<T>`
println!("{ctx} -> {label}");
// request-1-done -> 8080
```

---

## 6. التخصيص الأحادي (`Monomorphization`) ومقايضات الأداء والحجم

عندما تستدعي `print_audit(&Alert(...))` و `print_audit(&Reading { ... })`، يولّد المترجم دالتين منفصلتين في كود الآلة:

```text
المصدر (دالة عامة واحدة):         كود الآلة بعد Monomorphization:
fn print_audit<T>(item: &T)  ──►  fn print_audit::<Alert>(item: &Alert)     (مباشر + Inlineable)
                             └──► fn print_audit::<Reading>(item: &Reading) (مباشر + Inlineable)
```

- **المكسب (`Zero-Cost Abstraction`):** لا يوجد مؤشر `vtable` ولا استدعاء غير مباشر؛ يستطيع LLVM تضمين (`Inlining`) الدالة بالكامل.
- **الثمن الهندسي (`Code Bloat`):** إذا كانت الدالة العامة ضخمة وتُستدعى بعشرات الأنواع الملموسة، يتضخم حجم الملف التنفيذي ويضغط على `L1 I-Cache`.
- **حيلة مهندسي الأنظمة (`Inner Non-Generic Helper`):** اجعل الدالة العامة **قشرة رقيقة جدًا** تحوّل المعامل إلى شريحة ملموسة ثم تستدعي دالة داخلية غير عامة تُترجم **مرة واحدة فقط**:

```rust
fn count_nonzero_inner(data: &[u8]) -> usize {
    let mut n = 0;
    for &b in data { if b != 0 { n += 1; } }
    n
}

fn count_nonzero<T: AsRef<[u8]>>(input: T) -> usize { count_nonzero_inner(input.as_ref()) }

println!("str={} | vec={}", count_nonzero("rust\0"), count_nonzero(vec![1u8, 0, 2]));
// str=4 | vec=2
```

---

## 7. قاعدة اليتيم (`Orphan Rule`)، السمات الفائقة، الثوابت المرتبطة، و `?Sized`

### أ) قاعدة اليتيم (`Orphan Rule`) ونمط `Newtype`

لضمان **التماسك (`Coherence`)** — وجود تطبيق وحيد غير متضارب لأي زوج `(Trait, Type)` عبر جميع حزم المشروع — تفرض Rust **قاعدة اليتيم**:
> لا يمكنك كتابة `impl Trait for Type` إلا إذا كانت **السمة `Trait` أو النوع `Type` (أو كلاهما) معرّفة داخل حزمتك الحالية (`Local Crate`)** (ومع `RFC 2451` يجوز `impl ForeignTrait<LocalType> for ForeignType` حين يظهر النوع المحلي مكشوفًا).

لذلك يُمنع `impl fmt::Display for Vec<String>` مباشرة؛ والحل الصفري التكلفة هو **نمط `Newtype`**:

```rust
use std::fmt;

struct DisplayList(Vec<String>);
impl fmt::Display for DisplayList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.0.join(", "))
    }
}

let tags = DisplayList(vec!["auth".into(), "tls".into()]);
println!("tags={tags}");
// tags=[auth, tls]
```

### ب) السمات الفائقة (`Supertraits`)

كتابة `trait Printable: Display + Debug` **ليست وراثة كائنية**؛ بل تكافئ `where Self: Display + Debug` — أي تشترط تطبيق `Display` و `Debug` مسبقًا لتتمكن دوال `Printable` الافتراضية من استخدام `{}` و `{:?}` على `self`:

```rust
use std::fmt::{Debug, Display};

trait Printable: Display + Debug {
    fn describe(&self) -> String { format!("user={self} | dev={self:?}") }
}
#[derive(Debug)]
struct NodeId(u32);
impl Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "N{}", self.0)
    }
}
impl Printable for NodeId {}

println!("{}", NodeId(7).describe());
// user=N7 | dev=NodeId(7)
```

### ج) الثوابت المرتبطة، المعاملات الافتراضية، وتخفيف قيد `?Sized`

ثلاث لبنات قياسية تظهر باستمرار في سمات الأنظمة:
- **الثوابت المرتبطة (`const MAX_FRAME: usize`):** تربط قيمة ثابتة وقت الترجمة بكل تنفيذ للسمة (مع إمكانية وجود قيمة افتراضية).
- **معاملات الأنواع الافتراضية (`trait Combine<Rhs = Self>`):** تعفيك من تكرار النوع عند الجمع مع نفس النوع وتسمح بتخصيصه عند الحاجة.
- **تخفيف القيد الضمني `?Sized`:** يضيف المترجم تلقائيًا `T: Sized` لكل معامل `<T>`؛ وعند استقبال مرجع `&T`، تفتح كتابة **`T: ?Sized`** الباب للأنواع غير معلومة الحجم (`DSTs`) مثل `str` و `[u8]`:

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

fn byte_size_of_val<T: ?Sized>(val: &T) -> usize { std::mem::size_of_val(val) }

assert_eq!((FastProto.id(), FastProto::MAX_FRAME, byte_size_of_val("rust")), (1, 4096, 4));
println!("max={} bytes={}", FastProto::MAX_FRAME, byte_size_of_val("rust"));
// max=4096 bytes=4
```

---

## 8. سمات المكتبة القياسية المحورية (`From`/`Into` مع `?`, `Default`, `Ord`/`PartialOrd`)

توفّر المكتبة القياسية ثلاث عائلات محورية من السمات تتكرر في كل واجهة برمجية نظيفة؛ فهم عقودها يمنع ازدواجية التحويلات والأخطاء الصامتة في الفرز وتحويل الأخطاء:

| السمة القياسية | العقد الأساسي | متى تطبّقها ومتى تتجنبها؟ |
| --- | --- | --- |
| **`From<T>` / `Into<U>`** | تحويل مضمون النجاح (`Infallible`): طبّق **`From<T>` فقط** فيمنحك التطبيق الشامل `Into<U>` تلقائيًا | اقبل `impl Into<T>` لمرونة المستدعي، واستغل استدعاء `?` التلقائي لـ `From::from` في تحويل الأخطاء (وللتحويل القابل للفشل ندرس `TryFrom` في [الدرس 2.3](03-associated-types-and-trait-objects.md)) |
| **`Default`** | قيمة ابتدائية منطقية عبر `T::default()` (ومعها `..Default::default()`) | طبّقها للإعدادات والعدادات الآمنة فقط؛ **تجنّبها** على أنواع `Newtype`/`Typestate` التي قد ينتج صفرها حالة غير صالحة |
| **`PartialOrd` / `Ord`** | `PartialOrd` للترتيب الجزئي (`Option<Ordering>`)، و`Ord` للترتيب الكلي (`Ordering`, يتطلب `Eq + PartialOrd`) | إلزامية لمفاتيح `BTreeMap` و`BinaryHeap` و`.sort()`؛ يجب أن تطابق `partial_cmp` قيمة `Some(self.cmp(other))` |

تذكّر مثال `parse_bind_addr` من [الدرس 2.1](01-structs-enums-and-adts.md): الآن بعد أن تعلّمت `#[derive]` و`From<T>`، يستدعي المعامل **`?`** دالة `From::from` تلقائيًا لتحويل `ParseIntError` إلى `ConfigError::BadPort` دون دالة وسيطة:

```rust
use std::num::ParseIntError;

#[derive(Debug, PartialEq)]
enum ConfigError { MissingDelimiter, BadPort(ParseIntError) }

impl From<ParseIntError> for ConfigError {
    fn from(err: ParseIntError) -> Self { Self::BadPort(err) }
}

fn parse_bind_addr(raw: &str) -> Result<(String, u16), ConfigError> {
    let (host, port_str) = raw.split_once(':').ok_or(ConfigError::MissingDelimiter)?;
    let port: u16 = port_str.parse()?; // يحوّل ParseIntError تلقائيًا إلى ConfigError::BadPort
    Ok((host.to_string(), port))
}

assert_eq!(parse_bind_addr("no-port"), Err(ConfigError::MissingDelimiter));
println!("parsed={:?}", parse_bind_addr("localhost:8080").unwrap());
// parsed=("localhost", 8080)
```

ويجمع المثال التالي `Default` و`From`/`Into` و`Ord`/`PartialOrd` على نوع نطاقي لحصص الذاكرة (`ByteQuota`):

```rust
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteQuota(u64);

impl Default for ByteQuota { fn default() -> Self { Self(4096) } }
impl From<u64> for ByteQuota { fn from(bytes: u64) -> Self { Self(bytes) } }
impl Ord for ByteQuota {
    fn cmp(&self, other: &Self) -> Ordering { self.0.cmp(&other.0) }
}
impl PartialOrd for ByteQuota {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

fn reserve(extra: impl Into<ByteQuota>) -> ByteQuota {
    ByteQuota(ByteQuota::default().0.saturating_add(extra.into().0))
}

let mut quotas = [reserve(2048u64), ByteQuota::from(1024u64), ByteQuota::default()];
quotas.sort();
assert_eq!(quotas, [ByteQuota(1024), ByteQuota(4096), ByteQuota(6144)]);
println!("sorted={quotas:?}");
// sorted=[ByteQuota(1024), ByteQuota(4096), ByteQuota(6144)]
```

## مقارنة: صيغ قيود السمات والتطبيق الشامل

| الأداة | الصيغة | متى تستخدمها؟ |
| --- | --- | --- |
| قيد مضمّن | `fn f<T: Clone + Debug>(x: &T)` | قيد قصير أو ربط معاملين بنفس النوع `T` مع إتاحة `Turbofish` |
| `impl Trait` (معامل) | `fn f(x: &impl Clone)` | معاملات بسيطة لا تحتاج تسمية صريحة لـ `T` |
| `impl Trait` (إرجاع) | `fn f() -> impl Display` | إخفاء نوع ملموس وحيد خلف عقد سمة بتوزيع ساكن |
| جملة `where` | `fn f<T>(x: &T) where T: A + B` | قيود متعددة أو مركّبة (`Option<T>: Debug`) لوضوح التوقيع |
| عمومية ثابتة | `struct VecN<const N: usize>` | تثبيت طول أو بُعد مصفوفة داخل هوية النوع وقت الترجمة |
| تطبيق شامل | `impl<T: A> B for T` | منح سمة `B` تلقائيًا لكل نوع يحقق `A` (مثل `ToString`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **التخصيص الأحادي:** يزيل أي استدعاء غير مباشر ويمكّن الـ Inlining، لكنه يزيد حجم الملف التنفيذي وزمن الترجمة مع كثرة الأنواع الملموسة — عالج الدوال الضخمة بفصل قشرة عامة صغيرة تستدعي دالة داخلية غير عامة.
- **حدود `const generics` والتعميم الساكن:** عندما يتحدد الطول **ديناميكيًا وقت التشغيل** (مثل حزمة قادمة من الشبكة) أو تحتاج مجموعة غير متجانسة من أنواع مختلفة وقت التشغيل، يتوقف التعميم الساكن وتنتقل إلى `&[T]` / `Vec<T>` أو `dyn Trait` في الدرس التالي.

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
- `const generics` (`const N: usize`) تُدخل الطول في هوية النوع لمنع خلط الأبعاد وقت الترجمة (`E0308`)، مع الانتباه لعدم استقرار `generic_const_exprs` في Rust المستقرة.
- `impl Trait` في المعاملات سكر نحوي لتعميم يختاره المستدعي، وفي الإرجاع نوع معتم **وحيد** تختاره الدالة بتوزيع ساكن (ومع `+ use<..>` في Rust 2024 تضبط الأعمار الملتقطة بدقة).
- `Supertraits` تشترط عقودًا مسبقة على `Self`، و`Blanket Impls` توسّع عائلات كاملة من الأنواع (مثل منح `Into` تلقائيًا من `From`)؛ وطبّق السمات والقيود عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 10)](https://doc.rust-lang.org/book/)، [The Rust Reference — Const Generics](https://doc.rust-lang.org/reference/items/generics.html#const-generics)، [The Rust Reference — Impl Trait & Precise Capturing](https://doc.rust-lang.org/reference/types/impl-trait.html)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](01-structs-enums-and-adts.md) | **التالي:** [2.3 الأنواع المرتبطة وكائنات السمات](03-associated-types-and-trait-objects.md) | **الدليل:** [دليل المستوى](./README.md)
