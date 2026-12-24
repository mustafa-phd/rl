# 1.5 مدد الصلاحية (`Lifetimes`: `'a`, Elision, `'static`, NLL, HRTBs)

مدة الصلاحية **`'a`** لا تُغيّر عمر أي متغير في الذاكرة ولا تُولّد أي تعليمات وقت التشغيل؛ هي **عقد رياضي لمدقق الاستعارة (Borrow Checker)** يربط نطاق صلاحية المرجع المُرجَع بنطاق المراجع المُدخَلة حتى يستحيل إنتاج مرجع معلّق (**Dangling Reference**) أو استخدام بعد التحرير (**Use-After-Free**).

**خريطة الدرس:** نبدأ بالتمهيد والمثال العملي، ثم نبني النموذج الذهني لـ `'a` وقواعد الاستنتاج التلقائي الثلاث، ثم نغطّي مدد الصلاحية في الهياكل والقيود (`T: 'a` و`'static`)، ونختم بـ `NLL` والقيود عالية الرتبة (`for<'a>`).

## تمهيد ذاتي: مفاتيح الصياغة اللازمة لفهم هذا الدرس بالكامل

لا تحتاج إلى الانتقال لأي مستوى آخر قبل إتقان مدد الصلاحية؛ يكفي أن تثبّت الآن هذه المفاتيح الأربعة التي ستظهر في أمثلة الدرس:

| الصياغة | المعنى من المبادئ الأولى | مثال سريع |
| --- | --- | --- |
| **`struct` و `impl` و `&self` / `&mut self`** | `struct` يجمع الحقول في نوع واحد، و `impl` يربط به الدوال؛ `Self` تشير للهيكل نفسه، بينما `&self` و `&mut self` تستعيران النسخة الحالية للقراءة أو التعديل. | `impl<'a> Parser<'a> { fn remaining(&self) -> &str { ... } }` |
| **الأنواع العامة `<T>` وقيود السمات (`T: Trait` / `where`)** | `<T>` معامل نوعي عام يعمل مع أي نوع، و **السمة (`Trait`)** عقد واجهة يحدّد الدوال المدعومة؛ القيد `T: Display` (أو عبر `where`) يشترط أن يدعم `T` الطباعة بـ `{}`. | `fn show<T: Display + 'static>(val: T)` |
| **كائن السمة (`dyn Trait`) مقابل الإرجاع المعتم (`impl Trait`)** | `dyn Display` تعني «أي نوع يطبّق `Display` يُحسم وقت التشغيل» (عبر مؤشر عريض 16 بايت كما في 1.4)، بينما `-> impl Trait` تعني «نوع واحد محدد يحسمه المترجم وقت الترجمة دون تسميته». | `Box<dyn Display + 'a>` و `-> impl Iterator<Item = &'a str>` |
| **الإغلاق (`Closure`: `\|s\| ...`) وسمة `Fn`** | دالة مجهولة مختصرة تكتبها في موضع الاستدعاء؛ والسمة `Fn(&str) -> &str` تصف أي إغلاق أو دالة تقبل `&str` وتعيد `&str`. | `run_on_local(\|s\| s.trim())` |

ولتثبيت معنى **تعريف سمة (`trait`) وتطبيقها (`impl Trait for Type`)** عمليًا في 5 أسطر قبل المضي قدمًا:

```rust
trait Describe {
    fn label(&self) -> &str;
}
struct Service(&'static str);
impl Describe for Service {
    fn label(&self) -> &str { self.0 }
}
fn main() {
    let svc = Service("auth-api");
    assert_eq!(svc.label(), "auth-api");
}
```

## مثال عملي: ربط `'a` صراحةً مقابل الاستنتاج التلقائي (`Elision`)

### 1. دالة تستقبل مرجعَين وتعيد مرجعًا (`<'a>`)

عندما تستقبل الدالة مرجعَين (`a` و `b`) وتعيد مرجعًا واحدًا، لا يعرف المترجم أيهما سيُرجع؛ لذا نعلن معامل مدة صلاحية **`<'a>`** ونضعه على المدخلَين والمخرج لنخبر مدقق الاستعارة أن المرجع المُرجَع صالح في **تقاطع عمرَي `a` و `b`** (الأقصر منهما):

```rust
fn longest<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.len() >= b.len() { a } else { b }
}

fn main() {
    let s1 = String::from("systems");
    let s2 = "rust"; // &'static str يعيش طوال البرنامج
    let res = longest(s1.as_str(), s2);
    println!("الأطول: {res}");
}
```

### 2. معامل مرجعي واحد: استنتاج تلقائي (`Elision`) دون كتابة `'a`

أما عندما يوجد **معامل مرجعي واحد فقط** (`raw: &[u8]`)، فيربط المترجم عمر المخرج بعمر `raw` تلقائيًا (القاعدة 2 من Elision) دون الحاجة لكتابة `'a`. ونستخدم `raw.get(..len)` بدل `&raw[..len]` لإرجاع `None` بأمان إذا كانت `len` أكبر من طول الحزمة:

```rust
fn packet_header(raw: &[u8], len: usize) -> Option<&[u8]> {
    raw.get(..len)
}

fn main() {
    let raw = [0xDE, 0xAD, 0xBE, 0xEF];
    assert_eq!(packet_header(&raw, 2), Some(&[0xDE, 0xAD][..]));
    assert_eq!(packet_header(&raw, 64), None); // حزمة مقطوعة بلا panic!
    println!("الترويسة: {:X?}", packet_header(&raw, 2));
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`<'a>`، `'_`، `T: 'a`، `'a: 'b`، و `for<'a>`)

- **`fn longest<'a>(a: &'a str, b: &'a str) -> &'a str`:** الأقواس `<'a>` تعلن معامل مدة صلاحية عامًا (مثل `<T>` للأنواع)، ووضع `'a` على المدخلَين والمخرج يفرض أن يكون عمر الناتج تقاطع عمرَي `a` و `b`.
- **`struct Parser<'a>` و `impl<'a> Parser<'a>`:** يصرّح `<'a>` بعد `impl` بالمعامل أولًا ثم يمرّره للهيكل `Parser<'a>`؛ وعند عدم الحاجة لتسمية العمر في توقيع آخر، يُستخدم العمر المجهول **`'_`** (`Parser<'_>`) ليبقى وجود الاستعارة مرئيًا للقارئ.
- **قيود المدد (`T: 'a` و `T: 'static` و `'a: 'b`):** تعني `T: 'a` أن أي مراجع داخل النوع `T` تعيش على الأقل بقدر `'a`؛ وتعني `T: 'static` خلو `T` من المراجع المؤقتة (يشمل القيم المملوكة مثل `String`)؛ وتعني `'a: 'b` أن `'a` أطول من أو تساوي `'b` (`'a` outlives `'b`).
- **`for<'a> Fn(&'a str) -> &'a str` (HRTB):** تُقرأ «لكل مدة صلاحية `'a` يختارها جسم الدالة لاحقًا»، ما يسمح بتمرير إغلاق يعمل على شرائح محلية تُنشأ داخل الدالة نفسها.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `longest_slice` (ربط `'a` بكلتا الشريحتين) و `measure_transformed_local` (قيد `for<'a>` عالي الرتبة على مخزن محلي) و `IndexArena` (فهارس `usize` بدل المراجع المتشابكة) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة إرجاع مرجع لمتغير محلي يُحرّر عند نهاية الدالة
fn make_dangling<'a>() -> &'a str {
    let local = String::from("temp");
    &local // خطأ ترجمة E0515: cannot return reference to local variable `local`
}

fn main() {
    println!("{}", make_dangling());
}
```

**لماذا يفشل؟** `local` يُحرّر فور انتهاء إطار مكدّس `make_dangling`؛ كتابة `<'a>` على الدالة لا تمدّ عمر `local` بل تعني «لأي مدة `'a` يختارها المستدعي»، والمستحيل أن يعيش متغير محلي بقدر مدة يختارها المستدعي خارج الدالة. الحل هنا إرجاع قيمة مملوكة (`String`) لا مرجع (`&str`).

## النموذج الذهني من المبادئ الأولى: ما هي `'a` فعلًا؟

في Rust، `'a` **معامل عام (Generic Parameter)** تمامًا مثل `T` في `fn f<T>(x: T)`، لكنه لا يمثّل نوعًا بل **منطقة (Region)** من مخطط تدفق التحكم (CFG) يكون فيها المرجع صالحًا. عند التحقق من السلامة، يختار المستدعي (Caller) نطاقًا فعليًا لـ `'a`، ثم **يمحو المترجم كل مدد الصلاحية بالكامل (Lifetime Erasure)** قبل توليد كود الآلة — صفر بايتات وصفر دورات معالج وقت التشغيل.

ولهذا السبب تحديدًا تشترط السمة **`std::any::Any: 'static`**؛ لأن **`TypeId`** يُحسَب بلا مدد صلاحية، فلو سُمح بتمييز الأنواع وقت التشغيل لمراجع مؤقتة لتطابق `TypeId` بين `&'short T` و `&'static T` وانهارت سلامة التحويل (`downcast`).

> **تشبيه وحدوده:** تخيّل `'a` كـ **تاريخ انتهاء صلاحية مطبوع على بطاقة دخول مؤقتة**: البطاقة لا تُبقي المبنى مفتوحًا لثانية إضافية، بل تمنع الحارس من السماح لك بالدخول بعد إغلاق المبنى. **أين ينكسر التشبيه؟** تاريخ الانتهاء في الواقع يُفحَص وقت الدخول (Runtime)، أما `'a` في Rust فتُثبَت رياضيًا **وقت الترجمة فقط** ولا وجود لها في الملف التنفيذي النهائي.

### مدة صلاحية مشتركة مقابل مدد مستقلة (`'a` vs `'a, 'b`)

يوضح المخطط التالي كيف يختار مدقق الاستعارة تقاطع عمرَي مرجعين (`'a = 'outer ∩ 'inner`) عند توحيدهما في دالة مثل `longest<'a>(a: &'a str, b: &'a str) -> &'a str`:

```text
الزمن / النطاق المعجمي:
let outer = String::from("systems");    ──────────┐
{                                                 │ 'outer (عمر outer)
    let inner = String::from("rust");   ────┐     │
    let res = longest(&outer, &inner);      │ 'a  │  ← 'a = تقاطع 'outer ∩ 'inner
    println!("{res}");                      │     │  ✅ res صالحة داخل 'a فقط
}   ← يسقط inner هنا (انتهت 'inner و 'a) ───┘     │
// println!("{res}"); ← ❌ خطأ E0597: res قد تشير إلى inner المحرَّرة!
                                        ──────────┘  ← يسقط outer في نهاية main
```

| التوقيع | المعنى لمدقق الاستعارة | متى تستخدمه؟ |
| --- | --- | --- |
| **`fn longest<'a>(x: &'a str, y: &'a str) -> &'a str`** | توحيد المدتين في **تقاطع النطاقين** (العمر الأقصر)؛ المخرج قد يأتي من `x` أو `y` | عندما يعتمد المخرج المحتمل على **كلا** المدخلين |
| **`fn first_only<'a, 'b>(x: &'a str, _y: &'b str) -> &'a str`** | `'a` و `'b` **مستقلتان تمامًا**؛ إسقاط `_y` لا يُبطل المخرج المرتبط بـ `x` | عندما لا يشتق المخرج أبدًا من المدخل الثاني |

## قواعد الاستنتاج التلقائي الثلاث (Lifetime Elision Rules)

كي لا تكتب `'a` في كل دالة بسيطة، يطبّق `rustc` ثلاث قواعد حتمية بالترتيب على تواقيع الدوال والطرق (`fn`)، ويتوقف فور تحديد كل مدد المخرجات:

| الترتيب | القاعدة | ما يكتبه المبرمج | ما يستنتجه المترجم (Desugared) |
| --- | --- | --- | --- |
| **القاعدة 1** | **كل موضع مدة صلاحية محذوفة** في المدخلات (بما في ذلك `Foo<'_>`) يأخذ **مدة صلاحية مستقلة** | `fn f(x: &str, p: Parser<'_>)` | `fn f<'a, 'b>(x: &'a str, p: Parser<'b>)` |
| **القاعدة 2** | إذا وُجد **موضع مدة صلاحية مُدخَل واحد فقط**، تُنسَخ مدته إلى كل المخرجات المرجعية | `fn header(raw: &[u8], n: usize) -> Option<&[u8]>` | `fn header<'a>(raw: &'a [u8], n: usize) -> Option<&'a [u8]>` |
| **القاعدة 3** | إذا كانت دالة داخل `impl` وتحتوي على **`&self` أو `&mut self`**، تُنسَخ مدة `self` إلى كل المخرجات المرجعية | `fn peek(&self, n: usize) -> &str` | `fn peek<'a>(&'a self, n: usize) -> &'a str` |

- **متى تتوقف القواعد ويطلب المترجم `'a` صراحةً؟** إذا بقي مخرج مرجعي بلا مدة بعد القواعد الثلاث (مثل `fn longest(a: &str, b: &str) -> &str`: معاملان مرجعيان ولا يوجد `self`)، يرفض المترجم التخمين (خطأ `E0106`) ويطلب منك إعلان العقد صراحةً.
- **مدة الصلاحية المجهولة (`'_` — Anonymous Lifetime):** عندما يعيد توقيع دالة أو كتلة `impl` هيكلًا يحوي مرجعًا (مثل `Parser<'a>`) ولا تحتاج لتسمية `'a` صراحةً لأن قواعد Elision تكفي، اكتب **`'_`** (مثل `fn make_parser(s: &str) -> Parser<'_>` أو `impl Parser<'_>`) لتنبيه قارئ الشيفرة صراحةً بوجود استعارة مخفية دون حشو معاملات عامة زائدة.
- **المدد الافتراضية لكائنات السمات (Default Trait Object Lifetimes):** لكل كائن سمة `dyn Trait` مدة صلاحية ضمنية للمراجع التي قد يخبّئها النوع الحقيقي داخله:
  - داخل مؤشّر مملوك مثل **`Box<dyn Trait>`**، القيمة الافتراضية هي **`Box<dyn Trait + 'static>`** (أي يجب أن يكون النوع الملموس خاليًا من المراجع المؤقتة ما لم تكتب `+ 'a` صراحةً).
  - خلف مرجع مثل **`&'a dyn Trait`** (أو `&'a mut dyn Trait`)، القيمة الافتراضية هي **`&'a (dyn Trait + 'a)`** (ترث مدة المرجع المحيط بها).

## مدد الصلاحية في الهياكل (`struct Parser<'a>`)

عندما يخزّن `struct` مرجعًا داخله، يجب إعلان معامل مدة صلاحية في تعريف الهيكل (`struct Parser<'a>`) لإثبات قاعدة جوهرية: **لا يمكن لأي نسخة من `Parser<'a>` أن تعيش أطول من البيانات التي تستعيرها `'a`**.

لاحظ الفرق الدقيق بين طريقتين داخل `impl<'a> Parser<'a>`:
- `fn remaining(&self) -> &str` تطبق **القاعدة 3** فتعيد مرجعًا مرتبطًا بعمر `&self` (يقفّل `self` طالما المخرج حيّ).
- `fn take_word(&mut self) -> &'a str` تربط المخرج صراحةً بـ **`'a`** (عمر النص الأصلي لا عمر `&mut self`)، فتنتهي الاستعارة المتغيرة `&mut self` فور عودة الدالة وتظل الكلمة المُعادة صالحة!

> **ملاحظة:** يكفي التمهيد الذاتي في مطلع هذا الدرس لفهم `Parser<'a>` و`impl<'a>` هنا بالكامل؛ وللتوسع لاحقًا في تصميم الهياكل والتعدادات راجع [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md).

```rust
struct Parser<'a> {
    input: &'a str,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input }
    }

    // القاعدة 3 (Elision): المخرج مرتبط بمدة &self
    fn remaining(&self) -> &str {
        self.input
    }

    // ربط صريح بـ 'a: الكلمة المُعادة تعيش بعمر النص الأصلي، فلا تجمّد &mut self بعدها!
    fn take_word(&mut self) -> &'a str {
        let trimmed = self.input.trim_start();
        match trimmed.find(' ') {
            Some(idx) => {
                let word = &trimmed[..idx];
                self.input = &trimmed[idx + 1..];
                word
            }
            None => {
                self.input = "";
                trimmed
            }
        }
    }
}

fn main() {
    let line = String::from("GET /health HTTP/1.1");
    let mut parser = Parser::new(&line);

    let method = parser.take_word(); // الاستعارة المتغيرة &mut parser تنتهي هنا فورًا
    let path = parser.take_word();   // ✅ نستطيع استدعاء take_word مجددًا بينما method حيّة!
    println!("method={method} | path={path} | rest={}", parser.remaining());
}
```

## قيود المدد على الأنواع العامة (`T: 'a`, `T: 'static`, `'a: 'b`)

مدد الصلاحية تتقاطع مع الأنواع العامة (`Generics`) عبر ثلاثة قيود أساسية يجب التمييز بينها بدقة:

| القيد | المعنى الدقيق للمترجم | مثال عملي |
| --- | --- | --- |
| **`T: 'a`** | كل المراجع الموجودة داخل `T` (إن وُجدت) تعيش على الأقل بقدر `'a`؛ والأنواع المملوكة بلا مراجع تحقق `T: 'a` دائمًا | `fn box_display<'a, T: Display + 'a>(x: T) -> Box<dyn Display + 'a>` |
| **`T: 'static`** | النوع `T` **لا يحتوي على أي مراجع مؤقتة غير `'static`** (إما مملوك بالكامل مثل `String`/`Vec<u8>`، أو يحوي `&'static` فقط) | `std::thread::spawn<F: FnOnce() + Send + 'static>` |
| **`'a: 'b`** (*Outlives*) | المدة `'a` تعيش **على الأقل بقدر `'b`** (`'a` أطول من أو تساوي `'b`)، لذا يمكن تقليص `&'a T` إلى `&'b T` بأمان | `fn select<'a: 'b, 'b>(long: &'a str, short: &'b str) -> &'b str` |

- **الالتقاط الدقيق في Rust 2024 (`Precise Capturing`: `+ use<'a>`):** في Rust 2024، تلتقط أنواع الإرجاع المعتمة **`-> impl Trait`** افتراضيًا **كل** معاملات المدد والأنواع الموجودة في النطاق؛ فإذا كانت لديك دالة `fn parse<'a, 'b>(src: &'a str, _cfg: &'b str) -> impl Iterator<Item = &'a str> + use<'a>`، يتيح قيد **`+ use<'a>`** التصريح صراحةً بأن المخرج يلتقط `'a` فقط ولا يحتفظ باستعارة `_cfg`، فيُحرَّر `_cfg` فور عودة الدالة.

```rust
use std::fmt::Display;

// 1) T: 'static لا تعني «خالد» ولا «غير قابل للتعديل»؛ بل «بلا مراجع مؤقتة»
fn accept_static<T: Display + 'static>(val: T) {
    println!("static-bound value: {val}");
}

// 2) 'a: 'b (Outlives): 'a تعيش على الأقل بقدر 'b فيصح إرجاع long كـ &'b str
fn pick_or_fallback<'a: 'b, 'b>(long: &'a str, short: &'b str, use_long: bool) -> &'b str {
    if use_long { long } else { short }
}

fn main() {
    // String محلي قابل للتعديل ويُحرّر في نهاية النطاق — ومع ذلك يحقق T: 'static!
    let mut owned = String::from("owned");
    owned.push_str("-data");
    accept_static(owned);

    let outer = String::from("long-lived");
    {
        let inner = String::from("short");
        let chosen = pick_or_fallback(&outer, &inner, true);
        println!("chosen={chosen}");
    }
}
```

### خطأ قريب (Near-Miss): الفرق بين `T: 'static` و `&'static T`

```rust
// ❌ مرجع لمتغير محلي (&local) يحمل عمرًا مؤقتًا فلا يحقق قيد T: 'static
use std::fmt::Display;

fn accept_static<T: Display + 'static>(val: T) {
    println!("{val}");
}

fn main() {
    let local = String::from("temp");
    accept_static(&local); // خطأ ترجمة E0597: `local` does not live long enough
}
```

**لماذا يفشل؟** النوع `String` (المملوك) يحقق `T: 'static` لأنه لا يحتوي على أي مراجع مؤقتة، أما `&local` فنوعه `&'a String` (مرجع مؤقت مرتبط بإطار `main`) وليس `&'static String`؛ لذلك يرفضه القيد `T: 'static` بخطأ `E0597`. باختصار: `&'static T` تعني «مرجع يعيش طوال البرنامج»، بينما `T: 'static` تعني «نوع خالٍ من أي استعارة مؤقتة» (فيشمل `String` و`Vec<u8>` و`&'static str` معًا).

## مدد الصلاحية غير المعجمية (`NLL` — Non-Lexical Lifetimes)

قبل Rust 2018، كانت الاستعارة تبقى نشطة حتى إغلاق القوس المعجمي `}` حتى لو لم يُستخدم المرجع مجددًا. مع **NLL**، يحلّل مدقق الاستعارة **مخطط تدفق التحكم (CFG)** وينهي عمر الاستعارة عند **آخر استخدام فعلي لها** في كل مسار تنفيذ:

```rust
fn main() {
    let mut scores = vec![10, 20, 30];

    let first = &scores[0];       // بداية استعارة قراءة (&)
    println!("first={first}");    // آخر استخدام لـ first → تنتهي الاستعارة هنا عبر NLL!

    scores.push(40);              // ✅ استعارة تعديل (&mut) آمنة رغم أننا في نفس النطاق المعجمي `{ ... }`
    println!("scores={scores:?}");
}
```

- **حدود NLL وPolonius (متى يظل الرفض قائمًا؟):** في بعض أنماط الإرجاع الشرطي المعروفة باسم **الحالة الثالثة في NLL (`NLL Problem Case #3`)** — مثل البحث في `HashMap` وإرجاع المرجع إن وُجد أو الإدخال عند الغياب داخل `match map.get_mut(&k)` — يظل NLL يرفض الكود تحفظيًا لأنه يمدّ الاستعارة عبر مسار `None` أيضًا. صُمّم مدقق الاستعارة الجيل القادم **`Polonius`** لحل هذا القيد بدقة مسارات التدفق؛ وحتى اكتمال تفعيله افتراضيًا، تبقى واجهة `Entry` (`map.entry(k).or_insert(...)`) هي الحل الإنتاجي النظيف.

## نظرة مركّزة على القيود عالية الرتبة (`HRTBs`: `for<'a>`)

تخيّل دالة تنشئ `String` محليًا بداخلها وتريد تمرير مرجع له إلى إغلاق تحويل `transform` يُمرَّر كمعامل:
- لو رُبطت `'a` برأس الدالة (`fn run_on_local<'a, F: Fn(&'a str) -> &'a str>(...)`) فالمستدعي هو من يختار `'a` قبل دخول الدالة، فلا يمكن لـ `'a` أن تساوي عمر متغير محلي يُنشأ داخلها.
- الحل هو التكميم الكلي على الأعمار **`where F: for<'a> Fn(&'a str) -> &'a str`** (تُقرأ «لكل مدة صلاحية `'a` تختارها الدالة المناداة بنفسها»)، ما يسمح بتمرير أي إغلاق يعمل على شرائح محلية:

```rust
// for<'a> تعني: الإغلاق transform يعمل مع أي مدة صلاحية 'a تختارها run_on_local داخليًا
fn run_on_local<F>(transform: F) -> usize
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    let buffer = String::from("  principal-rust  ");
    transform(&buffer).len()
}

fn main() {
    let trimmed_len = run_on_local(|s| s.trim());
    let prefix = "  principal-";
    let suffix_len = run_on_local(|s| s.strip_prefix(prefix).unwrap_or(s).trim());
    assert_eq!(trimmed_len, 14);
    assert_eq!(suffix_len, 4);
    println!("trimmed_len={trimmed_len}, suffix_len={suffix_len}");
}
```

- ملاحظة: الصيغة المختصرة `Fn(&str) -> &str` تُفكَّك تلقائيًا (Elision) إلى `for<'a> Fn(&'a str) -> &'a str`، وتبرز الصيغة الصريحة عند كتابة قيود السمات المخصّصة مثل `for<'de> Deserialize<'de>`؛ كما يتوسّع [الدرس 2.4: المكرّرات والإغلاقات](../level-02-domain-and-abstractions/04-iterators-and-closures.md) في الخطأ القريب `E0597` عند رفع `'a` إلى رأس الدالة.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا تحل Rust مدد الصلاحية بالتخمين داخل جسم الدالة؟** لأن التوقيع (`fn signature`) هو **الواجهة العقدية** للوحدة البرمجية؛ لو استنتج المترجم المدد من جسم الدالة، فإن أي تعديل داخلي بسيط سيكسر كل المستدعين فجأة. التحقق المحلي لكل دالة يحفظ استقرار الواجهات وسرعة الترجمة.
- **متى تتوقف عن تعقيد `'a` في الهياكل؟** إذا وجدت نفسك تكتب 3 مدد صلاحية متشابكة في `struct` لتخزين حالة تطبيق طويلة العمر، فكّر في امتلاك البيانات (`String`/`Arc<T>`) أو استخدام فهارس (`usize` offsets داخل مخزن واحد) بدل استعارة مراجع متشابكة.

## خطأ شائع

> **الخطأ 1:** الاعتقاد بأن إضافة `'a` تجعل القيمة تعيش أطول في الذاكرة.
> **التصحيح:** مدد الصلاحية وصفية بحتة وقت الترجمة ولا تؤثر على وقت التشغيل؛ إذا أردت إطالة عمر قيمة فعليًا، انقل ملكيتها أو غلّفها بـ `Rc`/`Arc`.
>
> **الخطأ 2:** الاعتقاد بأن `T: 'static` تعني «قيمة ثابتة غير قابلة للتعديل وتعيش حتى نهاية البرنامج (أو مُسرَّبة في الذاكرة)».
> **التصحيح:** `T: 'static` قيد على **النوع** يعني أن `T` لا يحوي مراجع غير `'static`؛ لذلك `String` المحلي القابل للتعديل والذي يُحرّر بعد سطرين يحقق `String: 'static` بالكامل!

## توقّع النتيجة

هل يترجم الكود التالي بنجاح أم يرفضه مدقق الاستعارة؟ وما ناتجه إن نجح؟

```rust
fn first_only<'a>(a: &'a str, _b: &str) -> &'a str {
    a
}

fn main() {
    let outer = String::from("ثابت");
    let result;
    {
        let inner = String::from("مؤقت");
        result = first_only(&outer, &inner);
    }
    println!("{result}");
}
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `ثابت`** لأن القاعدة 1 من Elision تمنح `_b` مدة صلاحية مستقلة `'b` غير مرتبطة بـ `'a`، وتوقيع الدالة ربط المخرج بـ `'a` (عمر `outer`) فقط؛ فإسقاط `inner` عند نهاية الكتلة الداخلية لا يُبطل `result`.

</details>

### تحقق ذاتي سريع

1. لماذا يحقق متغير `String` محلي يُحرَّر بعد سطرين القيد `T: 'static` بينما يفشل `&local`؟
2. متى تحتاج `for<'a> Fn(&'a str)` بدلًا من `fn f<'a, F: Fn(&'a str)>(...)`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن `T: 'static` تعني خلوّ النوع من المراجع المؤقتة (`String` مملوك بالكامل)، بينما `&local` يحمل مدة صلاحية مرتبطة بإطار الدالة.
2. عندما تُنشئ الدالة قيمة محلية بداخلها وتستدعي الإغلاق عليها؛ لأن `'a` على الدالة يختارها المستدعي خارجيًا فتطول عن المتغير المحلي.

</details>

## تحدي

اكتب دالة `pick_first<'a>(a: &'a str, b: &'a str) -> &'a str` تعيد `a` إن لم تكن فارغة وإلا تعيد `b`، ثم استدعِها في `main` على شرائح مستعارة من قيمتَي `String` واطبع النتيجة.

<details>
<summary>الحل المقترح</summary>

```rust
fn pick_first<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() { b } else { a }
}

fn main() {
    let primary = String::from("");
    let fallback = String::from("prod");
    let active = pick_first(&primary, &fallback);
    println!("env={active}");
}
```

</details>

> **تطبيق عملي:** جرّب الشرائح ومدد الصلاحية (`EventView<'a>` و `ParserCursor<'a>` و `AuditSession<'a>`) عبر المشاريع والمختبرات التالية:

- **المشاريع المرجعية:** [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs) و [`session.rs`](../examples/level-01-borrow-lab/src/session.rs))، وماسح السجلات [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/).
- **مختبر البدء:** [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) (بما فيه تحديات `take_field` و `measure_transformed_local` و `IndexArena`).

---

- `'a` معامل منطقة (Region) وقت الترجمة يربط عمر المخرج بالمدخلات ويُمحى تمامًا في الثنائي النهائي — ولا يُطيل عمر أي متغير.
- قواعد Elision الثلاث (مدة مستقلة لكل مدخل، مدخل واحد ← المخرج، `&self` ← المخرج) تعفيك من كتابة `'a` إلا عند الغموض أو فصل عمر المخرج في `struct<'a>`.
- `T: 'static` تعني خلوّ `T` من المراجع المؤقتة (لذا `String: 'static` صحيحة)، و `'a: 'b` تعني أن `'a` تعيش بقدر `'b` على الأقل.
- **NLL** ينهي الاستعارة عند آخر استخدام فعلي لها في CFG، و **HRTB (`for<'a>`)** يتيح لتوقيع دالة قبول إغلاق يعمل مع أي مدة تختارها الدالة داخليًا.

**المصادر:** [The Rust Programming Language (Ch. 10.3)](https://doc.rust-lang.org/book/ch10-03-lifetime-syntax.html)، [The Rustonomicon (Lifetimes & HRTBs)](https://doc.rust-lang.org/nomicon/lifetimes.html)، [Common Rust Lifetime Misconceptions](https://github.com/pretzelhammer/rust-blog/blob/master/posts/common-rust-lifetime-misconceptions.md) | **السابق:** [1.4 الاستعارة (`&T`/`&mut T`) والشرائح والسلاسل](04-borrowing-and-slices.md) | **التالي:** [1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](06-utf8-strings-and-os-paths.md) | **الدليل:** [دليل المستوى](./README.md)
