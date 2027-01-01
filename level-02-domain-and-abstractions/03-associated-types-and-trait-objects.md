# 2.3 الأنواع المرتبطة وكائنات السمات (`type Item` و `type Error` مقابل `dyn Trait`)

عند تصميم سمة (`trait`)، يظهر سؤالان متكرران: متى نربط السمة بنوع إخراج وحيد مثل **`type Item;`** بدل معامل عام `<T>`؟ وكيف نخزّن أنواعًا مختلفة تحقق نفس السمة داخل قائمة واحدة وقت التشغيل باستخدام **`&dyn Trait`** و **`&mut dyn Trait`**؟

**خريطة الدرس:** نبدأ بحسم القرار بين `type Item` و `Trait<T>` وتطبيق `type Error` عبر **`TryFrom`**، ثم الصيغة المؤهلة `<T as Trait>::Item`، ثم كائنات السمات (`&dyn Trait` و `&mut dyn Trait`) في **مثال عملي** موحّد مع خطأ قريب (`E0038`)، ونختم بقسم متقدم اختياري يفكّك المؤشر العريض وجدول الدوال وقواعد `Dyn-Compatibility` وترقية كائنات السمات (`Trait Upcasting`).

## 1. الأنواع المرتبطة (`type Item`) مقابل معاملات السمات العامة (`Trait<T>`)

**المشكلة في جملة:** عندما ينفّذ نوعك سمةً لها ناتج واحد منطقيًا فقط، كيف تتجنب إجبار كل دالة تستدعيها على تكرار معامل نوع إضافي `<T>`؟

**تشبيه حسي واضح:** فكّر في آلة قهوة: لكل آلة **مخرج واحد محدد** (كوب قهوة) — هذا **نوع مرتبط (`type Item`)**. أما مقبس الشحن الذي يقبل عدة أنواع من الكابلات فهذا **معامل عام (`Trait<T>`)** لأن النوع نفسه يدعم عدة مدخلات.

**كود قصير:** يحدّد `LenParser` نوع الإخراج `Item = usize` مرة واحدة داخل التنفيذ:

```rust
trait Parser {
    type Item;
    fn parse(&self, raw: &[u8]) -> Self::Item;
}
struct LenParser;
impl Parser for LenParser {
    type Item = usize;
    fn parse(&self, raw: &[u8]) -> usize {
        raw.len()
    }
}
println!("len={}", LenParser.parse(b"rust"));
// len=4
```

إعلان `type Item;` داخل `Parser` يسمح لكل مُطبِّق بتحديد نوع الإخراج مرة واحدة فقط، فتبقى توقيعات الدوال مثل `run<P: Parser>` نظيفة بمعامل واحد مع إمكانية التثبيت عبر `P: Parser<Item = usize>` عند الحاجة.

### مصفوفة القرار السريع

يُلخّص الجدول التالي متى تختار النوع المرتبط (`type Item`) ومتى تختار معامل السمة العام (`Trait<T>`):

| السؤال التصميمي | اختر `type Item;` (نوع مرتبط) | اختر `Trait<T>` (معامل عام) |
| --- | --- | --- |
| كم تطبيقًا منطقيًا للسمة على النوع `S` نفسه؟ | **تطبيق واحد فقط** (`Iterator`, `Deref`, `Future`) | **تطبيقات متعددة** (`From<T>`, `AsRef<T>`, `Add<Rhs>`) |
| من يختار النوع الفرعي؟ | مُطبِّق السمة (`impl Parser for S`) | المستدعي عند موقع الاستخدام (`x.into()` أو `Add<f64>`) |
| نظافة توقيعات الدوال العامة | `fn run<P: Parser>(p: &P) -> P::Item` (نظيف) | `fn run<T, P: Parser<T>>(p: &P) -> T` (معامل زائد) |

### التحويل القابل للفشل عبر `TryFrom<T>` والنوع المرتبط `type Error`

**التشبيه:** سمة `TryFrom<T>` تشبه **بوابة فحص جوازات تقبل عدة أنواع من الوثائق (`<T>`) لكنها تصدر نموذج رفض واحدًا محددًا (`type Error`)** لكل نوع تحويل — وحدود التشبيه أن الفحص يجري وقت التشغيل ويعيد `Result` بدل المنع وقت الترجمة.

تجمع سمة **`TryFrom<T>`** في المكتبة القياسية بين المفهومين معًا: معامل إدخال عام `<T>` (لأن نوعك قد يتحوّل من `u16` ومن `&str`) ونوع إخراج مرتبط **`type Error`** يحدّد نوع الخطأ لكل تحويل:

```rust
#[derive(Debug, PartialEq)]
struct ValidPort(u16);

impl TryFrom<u16> for ValidPort {
    type Error = &'static str;
    fn try_from(port: u16) -> Result<Self, Self::Error> {
        if port >= 1024 {
            Ok(Self(port))
        } else {
            Err("port must be >= 1024")
        }
    }
}

println!("ok={:?}", ValidPort::try_from(8080));
// ok=Ok(ValidPort(8080))
println!("bad={:?}", ValidPort::try_from(80));
// bad=Err("port must be >= 1024")
```

تجمع `TryFrom<u16>` بين معامل الإدخال العام ونوع الخطأ المرتبط `type Error = &'static str`، فتقبل المنفذ `8080` وترفض `80` برسالة واضحة دون `panic!`.

### إسقاط الأنواع المرتبطة (`T::Item`) والصيغة المؤهلة بالكامل (`<T as Trait>::Item`)

**التشبيه:** الصيغة `<T as Trait>::encode` تشبه **مناداة موظف بصفته الوظيفية الدقيقة («أحمد بصفته مراجعًا» لا «أحمد بصفته مديرًا»)** عندما يحمل الشخص نفسه أكثر من دور متطابق الاسم — وحدود التشبيه أنها ضرورية فقط عند تعارض الأسماء أو تعذّر الاستنتاج الآلي.

عندما يطبّق `T` سمتين تملكان نفس اسم النوع المرتبط أو نفس اسم الدالة، يزيل `<T as Trait>::...` أي غموض لدى المترجم:

```rust
trait RawCodec {
    fn encode(&self) -> u16;
}
struct Token(u16);
impl RawCodec for Token {
    fn encode(&self) -> u16 {
        self.0
    }
}
println!("raw={}", <Token as RawCodec>::encode(&Token(7)));
// raw=7
```

تحدّد الصيغة المؤهلة بالكامل `<Token as RawCodec>::encode(&Token(7))` تنفيذ سمة `RawCodec` صراحةً لإرجاع `self.0` دون أي التباس مع دوال أخرى.

ثم نطبّق `TextCodec` على `Token` نفسه ونفصل بين الاستدعاءين بصيغة التحديد الكامل **`<Token as Trait>::encode`**:

```rust
trait TextCodec {
    fn encode(&self) -> String;
}
struct Token(u16);
impl Token {
    fn encode(&self) -> u16 {
        self.0
    }
}
impl TextCodec for Token {
    fn encode(&self) -> String {
        format!("T{}", self.0)
    }
}
println!("{} | {}", Token(7).encode(), <Token as TextCodec>::encode(&Token(7))); // 7 | T7
```

عندما يملك `Token` دالةً ملازمة `encode` ويطبّق في الوقت نفسه سمة `TextCodec::encode`، يُستدعى `Token(7).encode()` للدالة الملازمة (`7`) بينما تفصل صيغة التحديد الكامل `<Token as TextCodec>::encode(&Token(7))` استدعاء السمة (`T7`) بلا التباس.

---

## 2. كائنات السمات (`&dyn Trait` و `&mut dyn Trait`) للتعددية وقت التشغيل

**المشكلة في جملة:** كيف تضع عدة أنواع ملموسة مختلفة تحقق نفس السمة داخل شريحة واحدة وتستدعيها وقت التشغيل؟

**تشبيه حسي واضح:** التوزيع الساكن (`<H: Hasher>`) مثل الاتصال برقم مباشر معروف مسبقًا، أما **`&dyn Hasher`** فمثل بطاقة تحتوي شيئين: عنوان الكائن **و** دليل هاتف صغير يخبر البرنامج أي نسخة من الدالة يستدعي.

**كود قصير:** تتيح **`&mut dyn Meter`** استدعاء دوال التعديل على أي نوع يطبّق `Meter` دون تخصيص على الكومة:

```rust
trait Meter {
    fn bump(&mut self);
}
struct StepMeter(u32);
impl Meter for StepMeter {
    fn bump(&mut self) {
        self.0 += 1;
    }
}
let mut meter = StepMeter(0);
(&mut meter as &mut dyn Meter).bump();
println!("total={}", meter.0);
// total=1
```

لأن `dyn Meter` غير معلوم الحجم وقت الترجمة نمرّره دائمًا خلف مرجع (`&dyn` / `&mut dyn`) أو مؤشر مالك (`Box<dyn>` في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md))؛ ويُفهم `&'a dyn Trait` تلقائيًا كـ `&'a (dyn Trait + 'a)`، فتتيح `&mut dyn Meter` التعديل في مكانه دون تخصيص على الكومة.

## مثال عملي: دمج التوزيع الساكن (`<H: Hasher>`) والديناميكي (`&[&dyn Hasher]`)

**المشكلة في جملة:** في أنظمة التجزئة والإضافات نريد أقصى سرعة بالتوزيع الساكن حين نعرف الخوارزمية وقت الترجمة، ومرونة شريحة مختلطة (`&[&dyn Hasher]`) حين تتنوع الخوارزميات وقت التشغيل.

**تشبيه حسي واضح:** مثل مكتب بريد يملك مسارًا سريعًا مباشرًا لشركة شحن واحدة (`hash_static`) بجانب شباك موحّد يمرّر الطرد على قائمة شركات متغيرة (`hash_all`) — وحدود هذا التشبيه أن الشباك الموحّد يتطلب قفزةً غير مباشرة عبر جدول الدوال (`Vtable`) ولا يقبل السمات غير المتوافقة مع `dyn`.

**كود قصير:** أولًا، ننفّذ السمة `Hasher` على `XorHash` بحلقة `for` واضحة السطور ثم نمرّر نوعًا عبر التوزيع الساكن `hash_static<H: Hasher>`:

```rust
trait Hasher {
    fn digest(&self, data: &[u8]) -> u64;
}
struct XorHash;
impl Hasher for XorHash {
    fn digest(&self, data: &[u8]) -> u64 {
        let mut acc = 0u64;
        for &byte in data {
            acc ^= u64::from(byte);
        }
        acc
    }
}
println!("xor={}", XorHash.digest(b"aa")); // xor=0
```

تجمع حلقة `for` في `XorHash` عملية `XOR` لكل بايت في `data`، وبما أن `b"aa"` تحتوي بايتين متطابقين تلغي عملية `XOR` قيمتهما وتعيد `0`.

والآن نمرّر نوعًا معروفًا وقت الترجمة إلى دالة عامة `hash_static<H: Hasher>` تعمل بالتوزيع الساكن (`Monomorphization`):

```rust
trait Hasher {
    fn digest(&self, data: &[u8]) -> u64;
}
struct LenHash;
impl Hasher for LenHash {
    fn digest(&self, data: &[u8]) -> u64 {
        data.len() as u64
    }
}
fn hash_static<H: Hasher>(hasher: &H, data: &[u8]) -> u64 {
    hasher.digest(data)
}
println!("len={}", hash_static(&LenHash, b"rust")); // len=4
```

معرفة النوع الملموس `&LenHash` وقت الترجمة تتيح لـ `hash_static` استدعاء `hasher.digest(data)` مباشرةً دون جدول دوال، فتعيد طول `b"rust"` (`4`) بصفر تكلفة تشغيلية.

ثم نمرّر شريحةً مختلطة `&[&dyn Hasher]` تضم نوعين ملموسين (`ZeroHash` و`LenHash`) لتجميع النتائج ديناميكيًا عبر جدول الدوال:

```rust
trait Hasher {
    fn digest(&self, _data: &[u8]) -> u64 {
        0
    }
}
struct ZeroHash;
struct LenHash;
impl Hasher for ZeroHash {}
impl Hasher for LenHash {
    fn digest(&self, data: &[u8]) -> u64 {
        data.len() as u64
    }
}
let list: &[&dyn Hasher] = &[&ZeroHash, &LenHash];
println!("hashes=[{}, {}]", list[0].digest(b"aa"), list[1].digest(b"aa")); // hashes=[0, 2]
```

تجمع الشريحة `&[&dyn Hasher]` نوعين ملموسين مختلفين (`ZeroHash` بالتنفيذ الافتراضي `0` و`LenHash` بطول الشريحة)، ويستدعي كل عنصر `.digest(b"aa")` عبر جدول الدوال الديناميكي ليطبع `hashes=[0, 2]`.

### خطأ قريب (Near-Miss): سمة غير متوافقة مع `dyn` (`E0038`)

يحتاج الإرسال الديناميكي (`dyn Trait`) إلى مستقبل مثل `&self` للوصول إلى جدول الدوال، وإلى حجم معروف للقيم المُعادة؛ لذا ترفض Rust تحويل سمة تحتوي دالة مرتبطة بلا مستقبل وتُعيد `Self` إلى `dyn`:

```rust
// ❌ بدون &self → السمة غير متوافقة مع dyn (E0038)
trait Factory {
    fn create() -> Self;
}
fn build(factory: &dyn Factory) {
    let _ = factory;
} // E0038: `Factory` is not dyn compatible
```

**لماذا يفشل؟** الاستدعاء عبر `dyn Trait` يعتمد على مستقبل حي (`&self`) للوصول إلى جدول الدوال، كما أن إرجاع `Self` له حجم غير معروف وقت الترجمة، فيرفضها المترجم بالخطأ **`E0038`**.

---

## مقارنة: `Trait<T>` مقابل `type Item` مقابل `&dyn Trait`

يُلخّص الجدول التالي الفروق العملية بين أدوات تجريد السمات الثلاث لمساعدتك في اختيار الأداة المناسبة لتصميمك:

| الأداة | عدد التطبيقات للنوع | التوزيع والأداء | متى تختارها؟ |
| --- | --- | --- | --- |
| معامل عام (`Trait<T>`) | متعدد (`From<u16>` و `From<u32>`) | ساكن (مباشر + دمج داخلي) | حين ينفّذ النوع السمة لعدة أنواع مختلفة |
| نوع مرتبط (`type Item`) | **واحد فقط** لكل نوع (`Iterator::Item`) | ساكن (توقيع أنظف بلا `<T>`) | حين يكون الناتج ثابتًا ومحددًا بطبيعة النوع |
| كائن سمة (`&dyn Trait`) | يجمع أنواعًا مختلفة في مجموعة واحدة | ديناميكي (قفزة عبر جدول دوال) | الإضافات والشرائح المختلطة `&[&dyn Trait]` |

---

## قسم متقدم يمكن تخطيه: المؤشر العريض، قواعد `Dyn-Compatibility`، و `Trait Upcasting`

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند تصميم أنظمة إضافات (`Plugins`) أو تحسين الأداء.

### أ) تشريح المؤشر العريض (`Fat Pointer`) وجدول التوجيه الديناميكي (`Vtable`)

كل مرجع لكائن سمة هو **مؤشر عريض (`16` بايت على 64-بت)** يحمل عنوانين: عنوان بيانات الكائن (`data_ptr`) وعنوان جدول دوال ثابت (`vtable_ptr`) يحفظ دالة `drop_in_place` والحجم والمحاذاة ومؤشرات دوال السمة:

```text
  &dyn Hasher (16 بايت على المكدس)
  ┌──────────────────┬──────────────────┐
  │  data_ptr (8B)   │  vtable_ptr (8B) │
  └──────────────────┴──────────────────┘
```

### ب) قواعد التوافق مع `dyn` (`Dyn-Compatibility` — سابقًا `Object Safety`)

لكي يسمح المترجم ببناء `dyn MyTrait` دون خطأ **`E0038`**، يجب أن تحقق السمة:
1. ألا تشترط السمة نفسها `Self: Sized`.
2. أن تملك كل دالة قابلة للاستدعاء عبر `dyn` مستقبلًا (`&self` أو `&mut self` أو مؤشرًا ذكيًا).
3. ألا تحتوي دوال عامة (`fn decode<T>(&self, x: T)`) ولا دوال `async fn` ولا ثوابت مرتبطة، وألا تُعيد `Self` بالقيمة أو تقبل `other: &Self`.
4. عند الحاجة لاستثناء دالة عامة مفردة من جدول `vtable` مع إبقاء السمة صالحة لـ `dyn`، أضف **`where Self: Sized`** على تلك الدالة وحدها:

```rust
trait Plugin {
    fn name(&self) -> &'static str;
    fn tag_with<T: std::fmt::Display>(&self, tag: T) -> String where Self: Sized {
        format!("{}:{tag}", self.name())
    }
}
struct AuthPlugin;
impl Plugin for AuthPlugin {
    fn name(&self) -> &'static str {
        "auth"
    }
}
let plugin = AuthPlugin;
println!("dyn={} | static={}", (&plugin as &dyn Plugin).name(), plugin.tag_with(2026));
// dyn=auth | static=auth:2026
```

يستثني القيد `where Self: Sized` الدالة العامة `tag_with` من جدول `vtable` فتبقى `Plugin` متوافقةً مع `&dyn Plugin` لاستدعاء `name()` ديناميكيًا، بينما يظل `plugin.tag_with(2026)` متاحًا ساكنًا على `AuthPlugin`.

### ج) ترقية كائنات السمات (`Trait Upcasting` — مستقرة منذ Rust `1.86.0`)

إذا كانت `trait DetailedMetric: std::fmt::Debug` وكلتاهما متوافقة مع `dyn`، يمكنك تحويل `&dyn DetailedMetric` مباشرةً إلى **`&dyn std::fmt::Debug`** دون حيل `as_super(&self)` اليدوية:

```rust
trait DetailedMetric: std::fmt::Debug {
    fn value(&self) -> u64;
}
#[derive(Debug)]
struct CpuLoad(u64);
impl DetailedMetric for CpuLoad {
    fn value(&self) -> u64 {
        self.0
    }
}
let detailed: &dyn DetailedMetric = &CpuLoad(85);
let base: &dyn std::fmt::Debug = detailed;
println!("metric={base:?} val={}", detailed.value());
// metric=CpuLoad(85) val=85
```

لأن `DetailedMetric` ترث من السمة الفائقة `std::fmt::Debug`، يضمّن المترجم مؤشر الترقية داخل `vtable`، فيقبل السطر `let base: &dyn std::fmt::Debug = detailed;` التحويل المباشر دون أي دالة مساعدة يدوية.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **التوزيع الساكن مقابل الديناميكي:** التوزيع الساكن أسرع في المسارات الساخنة (يتيح التضمين `Inlining`) لكنه يزيد حجم الثنائي؛ أما `dyn Trait` فيصغّر حجم الكود ويسمح بتعددية غير متجانسة وقت التشغيل مع قفزة غير مباشرة عبر `vtable`.
- **متى يتوقف `dyn Trait`؟** عند الحلقات الضيقة الحساسة لزمن الاستجابة، أو مع سمات غير متوافقة مع `dyn` (مثل `Clone` أو `Eq`). إذا كانت الأنواع الممكنة مجموعة **مغلقة ومعروفة مسبقًا**، فـ `enum` أسرع من `dyn Trait` ويتجنّب جدول التوجيه (`vtable`) تمامًا.

## خطأ شائع

> **الخطأ:** استخدام `&dyn Trait` في كل مكان مثل واجهات Java/C# بدافع العادة، أو خلط متى نختار `type Item` مقابل `Trait<T>`.
> **التصحيح:** ابدأ بالتوزيع الساكن (`impl Trait` أو `T: Trait`) أو `enum` لمجموعة أنواع مغلقة، ولا تستخدم `dyn` إلا للتعددية المفتوحة غير المتجانسة وقت التشغيل؛ واختر `type Item` عندما يكون لكل نوع ملموس ناتج وحيد منطقيًا.

## توقّع النتيجة

ما حجم `&dyn Hasher` مقارنة بـ `&XorHash` على معمارية 64 بت؟

```rust
trait Hasher {
    fn digest(&self) -> u64;
}
struct XorHash;
impl Hasher for XorHash {
    fn digest(&self) -> u64 {
        0
    }
}
let _ = (&XorHash as &dyn Hasher).digest();
println!(
    "&XorHash={} | &dyn Hasher={}",
    std::mem::size_of::<&XorHash>(),
    std::mem::size_of::<&dyn Hasher>(),
);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&XorHash=8 | &dyn Hasher=16`**؛ المرجع العادي مؤشر واحد (8 بايت)، بينما `&dyn Trait` مؤشر عريض (`data_ptr` + `vtable_ptr`). وبفضل تحسين الفجوات على المؤشر غير الفارغ، يظل حجم `Option<&dyn Hasher>` مساويًا لـ **16 بايت** أيضًا.
</details>

## تحدي

**المشكلة:** وجود دالة عامة مثل `labeled<T>` داخل سمة يمنع استخدامها مع `dyn` ما لم تُستثنَ بقيد `where Self: Sized`، كما أن اختبار شريحة فارغة فقط لا يثبت عمل الإرسال الديناميكي عبر `Vtable` على قواعد فعلية.

**التشبيه:** السمة `AccessRule` تشبه **بوابة أمنية موحّدة تفحص البطاقات عبر قارئ قياسي (`allows`)**، بينما تُستخدم أداة طباعة الملصق المخصّص (`labeled`) في مكتب الإصدار فقط على كل نوع بطاقة معروف (`Sized`)؛ وحدود التشبيه أن القارئ الديناميكي `&dyn AccessRule` لا يرى الدوال المستثناة بـ `where Self: Sized`.

عرّف سمة `AccessRule` بدالة `fn allows(&self, path: &str) -> bool` ودالة مساعدة عامة `fn labeled<T: std::fmt::Display>(&self, id: T) -> String where Self: Sized` (كي تبقى السمة متوافقة مع `dyn`)، ثم طبّقها على `PrefixRule(&'static str)` و`ExactRule(&'static str)`، واكتب `fn any_allows(rules: &[&dyn AccessRule], path: &str) -> bool` واختبرها على شريحة غير فارغة.

<details>
<summary>الحل المقترح</summary>

نعرّف السمة `AccessRule` مع تقييد `labeled` بشرط `where Self: Sized` كي تبقى متوافقة مع `dyn`، ثم نطبّقها على `PrefixRule` و`ExactRule` ونختبر `any_allows` على شريحة غير فارغة `&[&dyn AccessRule]` لمسار مقبول وآخر مرفوض:

```rust
trait AccessRule {
    fn allows(&self, path: &str) -> bool;
    fn labeled<T: std::fmt::Display>(&self, id: T) -> String
    where
        Self: Sized,
    {
        format!("rule:{id}")
    }
}

struct PrefixRule(&'static str);
impl AccessRule for PrefixRule {
    fn allows(&self, path: &str) -> bool {
        path.starts_with(self.0)
    }
}

struct ExactRule(&'static str);
impl AccessRule for ExactRule {
    fn allows(&self, path: &str) -> bool {
        path == self.0
    }
}

fn any_allows(rules: &[&dyn AccessRule], path: &str) -> bool {
    for rule in rules {
        if rule.allows(path) {
            return true;
        }
    }
    false
}

let api_rule = PrefixRule("/api");
let health_rule = ExactRule("/health");
let rules: [&dyn AccessRule; 2] = [&api_rule, &health_rule];

println!(
    "api={} | health={} | admin={}",
    any_allows(&rules, "/api/v1"),
    any_allows(&rules, "/health"),
    any_allows(&rules, "/admin"),
);
// api=true | health=true | admin=false
println!("{} | {}", api_rule.labeled(1), health_rule.labeled("ok"));
// rule:1 | rule:ok
```

تقييد `labeled` بـ `where Self: Sized` يُبقي `AccessRule` متوافقةً مع `dyn AccessRule` دون حذفها عن الأنواع الملموسة؛ فتجمع `rules` مرجعَين ديناميكيَّين إلى `PrefixRule` و`ExactRule` وتتحقّق `any_allows` من المسارين المقبولَين والمسار المرفوض `"/admin"` بينما تُستدعى `labeled` ساكنًا.

</details>

---

- اختر `type Item;` / `type Error;` عندما يكون للنوع ناتج واحد منطقيًا لتبسيط التوقيعات (مثل `TryFrom::Error`، مع `<T as Trait>::Item` لفضّ الغموض)، واختر `Trait<T>` عند تعدد الأهداف.
- `&dyn Trait` و `&mut dyn Trait` مؤشرات عريضة (`16B` على 64-بت) تتطلب توافق السمة مع `dyn`؛ ويمكن استثناء دالة مفردة بـ `where Self: Sized`.
- في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md) ننتقل إلى المؤشرات الذكية المالكة (`Box<dyn Trait>`)؛ وراجع تطبيق `TaskRepository` في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 10, 18, 20)](https://doc.rust-lang.org/book/)، [The Rust Reference — Trait Objects & Dyn Compatibility](https://doc.rust-lang.org/reference/items/traits.html#dyn-compatibility)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [2.2 التعميم، قيود السمات، والعموميات الثابتة](02-generics-and-trait-bounds.md) | **التالي:** [2.4 المؤشرات الذكية والتعديل الداخلي](04-smart-pointers-and-interior-mutability.md) | **الدليل:** [دليل المستوى](./README.md)
