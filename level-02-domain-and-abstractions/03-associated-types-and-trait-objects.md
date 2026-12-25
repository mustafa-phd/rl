# 2.3 الأنواع المرتبطة وكائنات السمات (`type Item` و `type Error` مقابل `dyn Trait`)

استخدم **النوع المرتبط (`type Item;` أو `type Error;`)** عندما يملك كل نوع ناتجًا وحيدًا منطقيًا للسمة، واستخدم **المعامل العام (`Trait<T>`)** عندما يطبّق النوع السمة لعدة أهداف؛ ولا تنتقل من التوزيع الساكن إلى **`&dyn Trait`** و **`&mut dyn Trait`** عبر `vtable` إلا عند الحاجة لأنواع مختلطة وقت التشغيل.

**خريطة الدرس:** نبدأ بحسم القرار بين `type Item` و`Trait<T>` في مثال ذري مصغّر ثم نطبّق `type Error` عبر **`TryFrom`** والصيغة المؤهلة `<T as Trait>::Item`، ثم نشرح المؤشر السمين `&dyn Trait` و`vtable`، ثم نجمع المفهومين في **مثال عملي** موحّد مع خطأ قريب (`E0038`)، ثم نفكّك أعمار كائنات السمات المرجعية وقواعد `Dyn-Compatibility` وترقية كائنات السمات (`Trait Upcasting`).

## 1. الأنواع المرتبطة (`type Item`) مقابل معاملات السمات العامة (`Trait<T>`)

القاعدة الذهبية من المبادئ الأولى:
- **النوع المرتبط = «نوع إخراج» يحدّده النوع الملموس `Self` مرة واحدة فقط:** مثل `Iterator::Item` (مكرّر فوق `Vec<u8>` يعيد دائمًا `u8`) أو `TaskRepository::Key` في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/). لا يُجبر المستدعي على تكرار معامل نوع إضافي في كل توقيع دالة.
- **المعامل العام = «نوع إدخال» يتيح تطبيقات متعددة للنوع نفسه:** مثل `From<u16>` و `From<u32>` على نفس النوع، أو `Add<Rhs>` لجمع متجه مع عدد أو مع متجه آخر.

أصغر مثال يوضح «النوع المرتبط» كنوع إخراج وحيد يحدّده المُطبِّق:

```rust
trait Parser {
    type Item;
    fn parse(&self, raw: &[u8]) -> Self::Item;
}
struct LenParser;
impl Parser for LenParser {
    type Item = usize;
    fn parse(&self, raw: &[u8]) -> usize { raw.len() }
}
println!("len={}", LenParser.parse(b"rust"));
// len=4
```

### مصفوفة القرار السريع

| السؤال التصميمي | اختر `type Item;` (نوع مرتبط) | اختر `Trait<T>` (معامل عام) |
| --- | --- | --- |
| كم تطبيقًا منطقيًا للسمة على النوع `S` نفسه؟ | **تطبيق واحد فقط** (`Iterator`, `Deref`, `Future`) | **تطبيقات متعددة** (`From<T>`, `AsRef<T>`, `Add<Rhs>`) |
| من يختار النوع الفرعي؟ | مُطبِّق السمة (`impl Parser for S`) | المستدعي عند موقع الاستخدام (`x.into()` أو `Add<f64>`) |
| نظافة توقيعات الدوال العامة | `fn run<P: Parser>(p: &P) -> P::Item` (نظيف) | `fn run<T, P: Parser<T>>(p: &P) -> T` (معامل زائد) |
| إمكانية تثبيت النوع في القيد | نعم: `P: Parser<Item = usize>` | نعم: `P: Parser<usize>` |

### التحويل القابل للفشل عبر `TryFrom<T>` والنوع المرتبط `type Error`

تجمع سمة **`TryFrom<T>`** في المكتبة القياسية بين المفهومين معًا: معامل إدخال عام `<T>` (لأن نوعك قد يتحوّل من `u16` ومن `&str`) ونوع إخراج مرتبط **`type Error`** يحدّد نوع الخطأ لكل تحويل. (وبالآلية نفسها تحدّد `std::ops::Add<Rhs = Self>` نوع الناتج عبر `type Output`):

```rust
#[derive(Debug, PartialEq)]
struct ValidPort(u16);

impl TryFrom<u16> for ValidPort {
    type Error = &'static str;
    fn try_from(port: u16) -> Result<Self, Self::Error> {
        if port >= 1024 { Ok(Self(port)) } else { Err("port must be >= 1024") }
    }
}

assert_eq!(ValidPort::try_from(8080), Ok(ValidPort(8080)));
println!("bad={:?}", ValidPort::try_from(80));
// bad=Err("port must be >= 1024")
```

### إسقاط الأنواع المرتبطة (`T::Item`) والصيغة المؤهلة بالكامل (`<T as Trait>::Item`)

- **الإسقاط المباشر (`T::Item`):** عندما يقيّد التوقيع `T: Parser` ولم يتكرر اسم `Item` في سمة أخرى، يكفي كتابة `T::Item` (ومع تقييد إضافي مثل `where T: Parser, T::Item: Display`).
- **الصيغة المؤهلة بالكامل (`Fully Qualified Syntax` / UFCS — `<T as Trait>::Item`):** عندما يطبّق `T` سمتين تملكان نفس اسم النوع المرتبط أو نفس اسم الدالة، يزيل `<T as Trait>::...` أي غموض لدى المترجم:

```rust
trait RawCodec {
    type Output;
    fn encode(&self) -> Self::Output;
}
trait TextCodec {
    type Output;
    fn encode(&self) -> Self::Output;
}

struct Token(u16);
impl RawCodec for Token {
    type Output = u16;
    fn encode(&self) -> u16 { self.0 }
}
impl TextCodec for Token {
    type Output = String;
    fn encode(&self) -> String { format!("T{}", self.0) }
}

fn extract_both<T: RawCodec + TextCodec>(
    val: &T,
) -> (<T as RawCodec>::Output, <T as TextCodec>::Output) {
    (<T as RawCodec>::encode(val), <T as TextCodec>::encode(val))
}

let (raw, text) = extract_both(&Token(42));
println!("raw={raw} | text={text}");
// raw=42 | text=T42
```

---

## 2. تشريح كائن السمة `dyn Trait`: المؤشر السمين والـ `Vtable`

نوع `dyn Trait` نفسه **غير معلوم الحجم وقت الترجمة (`?Sized` / DST)** لأنه قد يُخفي وراءه `XorHash` (0 بايت) أو بنيةً حجمها 128 بايت؛ لذا لا يُوضع مباشرةً على المكدس، بل خلف مرجع (**`&dyn Trait`** أو **`&mut dyn Trait`**) أو خلف مؤشر ذكي مالك على الكومة (كما سندرسه بالتفصيل مع `Box<dyn Trait>` في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md)).

كل مؤشر لكائن سمة هو **مؤشر سمين (`Fat Pointer`)** بحجم **16 بايت** على معمارية 64-بت:

```text
  &dyn Hasher (16 بايت على المكدس)
  ┌──────────────────┬──────────────────┐
  │  data_ptr (8B)   │  vtable_ptr (8B) │
  └────────┬─────────┴────────┬─────────┘
           │                  │
           ▼                  ▼   جدول Vtable ثابت في .data.rel.ro (لكل زوج Type+Trait)
   ┌───────────────┐   ┌──────────────────────────────────────────┐
   │  بيانات الكائن  │   │ +0x00: drop_in_place::<ConcreteType>     │
   │  (Stack/Heap) │   │ +0x08: size  (usize)                     │
   └───────────────┘   │ +0x10: align (usize)                     │
                       │ +0x18: ConcreteType::digest  (مؤشر دالة)  │
                       └──────────────────────────────────────────┘
```

عند استدعاء `h.digest(data)`، يقرأ المعالج مؤشر الدالة من `vtable_ptr + 0x18` ثم يقفز إليه بشكل غير مباشر ممرّرًا `data_ptr` كمعامل `self`. (تخطيط الحقول الدقيق تفصيل داخلي في `rustc` وليس ABI مضمونًا، لكن ثنائية `(data_ptr, vtable_ptr)` وحجم `2 * size_of::<usize>()` ثابتة معماريًا).

يُبرز المخطط التالي الفارق البنيوي بين مسار التوزيع الساكن (`Monomorphization`) ومسار التوزيع الديناميكي (`Fat Pointer + Vtable`) عند الاستدعاء:

```text
  التوزيع الساكن (fn f<H: Hasher>(h: &H))       التوزيع الديناميكي (fn f(h: &dyn Hasher))
  ────────────────────────────────────────       ──────────────────────────────────────────
  h: &XorHash (8B مؤشر نحيف)                     h: [data_ptr (8B) | vtable_ptr (8B)] (16B)
         │                                                     │            │
         ▼ استدعاء مباشر + Inlining                            │            ▼ قراءة عنوان الدالة
  call XorHash::digest (ثابت وقت الترجمة)                      └──► call [vtable_ptr + 0x18](data_ptr)
```

---

## مثال عملي: دمج `type Item` والتوزيع الساكن (`<H: Hasher>`) والديناميكي (`&[&dyn Hasher]`)

الآن نجمع النوع المرتبط (`Parser::Item`) والتوزيع الساكن (`<H: Hasher>`) والديناميكي (`&[&dyn Hasher]`) في مثال واحد قابل للتشغيل:

```rust
trait Parser {
    type Item;
    fn parse(&self, raw: &[u8]) -> Self::Item;
}
struct LenParser;
impl Parser for LenParser {
    type Item = usize;
    fn parse(&self, raw: &[u8]) -> usize { raw.len() }
}

trait Hasher { fn digest(&self, data: &[u8]) -> u64; }
struct XorHash;
impl Hasher for XorHash {
    fn digest(&self, data: &[u8]) -> u64 {
        let mut acc = 0u64;
        for &b in data { acc ^= u64::from(b); }
        acc
    }
}
struct SumHash;
impl Hasher for SumHash {
    fn digest(&self, data: &[u8]) -> u64 {
        let mut acc = 0u64;
        for &b in data { acc += u64::from(b); }
        acc
    }
}

fn hash_static<H: Hasher>(h: &H, data: &[u8]) -> u64 { h.digest(data) }
fn hash_all(list: &[&dyn Hasher], data: &[u8]) -> Vec<u64> {
    let mut out = Vec::with_capacity(list.len());
    for h in list { out.push(h.digest(data)); }
    out
}

let payload = b"rust";
println!(
    "len={} | static={} | dyn={:?}",
    LenParser.parse(payload),
    hash_static(&XorHash, payload),
    hash_all(&[&XorHash, &SumHash], payload),
);
// len=4 | static=0 | dyn=[0, 462]
```

### خطأ قريب (Near-Miss): سمة غير متوافقة مع `dyn` (`E0038`)

يحتاج الإرسال الديناميكي (`dyn Trait`) إلى مستقبل مثل `&self` للوصول إلى جدول الدوال (`vtable`)، وإلى حجم معروف للقيم المُعادة؛ لذا ترفض Rust تحويل سمة تحتوي دالة مرتبطة بلا مستقبل وتُعيد `Self` إلى `dyn`:

```rust
trait Factory { fn create() -> Self; } // ❌ بدون &self → السمة غير متوافقة مع dyn
fn build(f: &dyn Factory) { let _ = f; } // E0038: `Factory` is not dyn compatible
```

**لماذا يفشل؟** الاستدعاء عبر `dyn Trait` يمر بجدول `vtable` مرتبط بكائن حي (`&self`)؛ الدالة `create() -> Self` لا تملك مستقبلًا (`Receiver`) للوصول إلى الـ `vtable`، كما تعيد `Self` بحجم غير معروف وقت الترجمة، فيرفضها المترجم بالخطأ **`E0038`**.

---

## 3. أعمار كائنات السمات المرجعية (`&'a dyn Trait` و `&mut dyn Trait`)

عندما تكتب مرجعًا لكائن سمة مثل **`&'a dyn Hasher`** أو **`&'a mut dyn Sink`**، يُخفي `dyn` النوع الملموس الذي قد يحتوي مراجع داخلية؛ لذا يربط المترجم تلقائيًا عمر الكائن بعمر المرجع:
- **`&'a dyn Trait`** تُفهم تلقائيًا كـ **`&'a (dyn Trait + 'a)`** — أي أن النوع الملموس المختبئ خلف المرجع مضمون البقاء حيًا طوال `'a` على الأقل.
- **`&'a mut dyn Trait`** تتيح استدعاء دوال `&mut self` عبر الـ `vtable` لتعديل الكائن في مكانه دون أي تخصيص على الكومة (`Heap`).
- **متى تحتاج ملكية على الكومة؟** إذا أردت إرجاع كائن سمة من دالة أو تخزينه داخل `Vec` يملك عناصره دون مراجع خارجية، فستحتاج المؤشر المالك `Box<dyn Trait + Send + Sync + 'static>` الذي نفكّكه بالكامل في [الدرس 2.4 (المؤشرات الذكية)](04-smart-pointers-and-interior-mutability.md).

```rust
trait Meter {
    fn bump(&mut self);
    fn total(&self) -> u32;
}
struct StepMeter(u32);
impl Meter for StepMeter {
    fn bump(&mut self) { self.0 += 1; }
    fn total(&self) -> u32 { self.0 }
}

fn tick(target: &mut dyn Meter) { target.bump(); }

let mut m = StepMeter(0);
tick(&mut m);
tick(&mut m);
println!("total={}", m.total());
// total=2
```

---

## 4. قواعد التوافق مع `dyn` (`Dyn-Compatibility` — سابقًا `Object Safety`)

لكي يسمح المترجم ببناء `dyn MyTrait` (أي بناء `vtable` ثابت الحجم)، يجب أن تحقق السمة ودوالها **جميع** الشروط التالية، وإلا يرفضها بالخطأ **`E0038`**:

1. **السمة نفسها لا تشترط `Self: Sized`:** لأن `dyn MyTrait` غير معلوم الحجم (`!Sized`)، فلو اشترطت `trait MyTrait: Sized` لاستحال أن يطبّق `dyn MyTrait` سمته الخاصة.
2. **كل دالة قابلة للاستدعاء عبر `dyn` تملك مستقبلًا (`Receiver`):** مثل `&self` أو `&mut self` (أو المؤشرات الذكية التي سندرسها في الدرس 2.4) — لأن الـ `vtable` يُجلب من مؤشر المستقبل نفسه.
3. **لا توجد دوال عامة (`fn decode<T>(&self, x: T)`):** جدول `vtable` مصفوفة عناوين ثابتة الحجم وقت الترجمة، بينما الدالة العامة تنتج عددًا غير محصور من النسخ المخصّصة (`Monomorphization`).
4. **قيود `Self` و `GATs` و `async fn`:**
   - تمرير `self` بالقيمة (`fn consume(self)`) لا يمنع توافق السمة مع `dyn`، لكن استدعاءه على كائن مملوك يفشل بـ **`E0161`** ما لم تستثنِ الدالة بـ **`where Self: Sized`** (أو تستخدم مستقبلًا مملوكًا على الكومة في الدرس 2.4).
   - أما إرجاع `Self` بالقيمة أو المقارنة بـ `other: &Self` (مثل `Clone`/`PartialEq`) و`GATs` (`type Ref<'a>`) فتمنع `dyn` مباشرةً (**`E0038`**).
   - ودوال **`async fn` في السمات غير متوافقة مع `dyn` مطلقًا** (**`E0038`**)؛ ونعالج التوزيع الديناميكي غير المتزامن في المستوى 4.
5. **لا تحتوي على ثوابت مرتبطة (`const N: usize`)، ويجب تثبيت الأنواع المرتبطة عند كتابة الكائن** (مثل `&dyn Parser<Item = usize>`).

### ترقية كائنات السمات (`Trait Upcasting` — مستقرة منذ Rust `1.86.0`)

منذ **Rust `1.86.0`**، إذا كانت لديك سمة فرعية `trait SubTrait: SuperTrait` وكلتاهما متوافقة مع `dyn`، يمكنك تحويل `&dyn SubTrait` مباشرةً إلى **`&dyn SuperTrait`** دون حيل `fn as_super(&self)` اليدوية — لأن المترجم يضمّن مؤشر `vtable` السمة الفائقة داخل `vtable` السمة الفرعية:

```rust
trait BaseMetric { fn name(&self) -> &'static str; }
trait DetailedMetric: BaseMetric { fn value(&self) -> u64; }

struct CpuLoad(u64);
impl BaseMetric for CpuLoad { fn name(&self) -> &'static str { "cpu" } }
impl DetailedMetric for CpuLoad { fn value(&self) -> u64 { self.0 } }

let cpu = CpuLoad(85);
let detailed: &dyn DetailedMetric = &cpu;
let base: &dyn BaseMetric = detailed; // Trait Upcasting (Rust 1.86+)
println!("metric={} val={}", base.name(), detailed.value());
// metric=cpu val=85
```

### الحيلة الهندسية: استثناء دالة محددة عبر `where Self: Sized`

إذا كانت سمتك متوافقة مع `dyn` باستثناء دالة مساعدة واحدة (مثل دالة عامة)، أضف **`where Self: Sized`** على تلك الدالة وحدها؛ فيستبعدها المترجم من الـ `vtable` وتبقى السمة صالحة لـ `dyn Trait` (هكذا تبقى `Iterator` متوافقة مع `dyn` رغم امتلاكها دوال عامة!):

```rust
trait Plugin {
    fn name(&self) -> &'static str;
    fn tag_with<T: std::fmt::Display>(&self, tag: T) -> String where Self: Sized {
        format!("{}:{tag}", self.name())
    }
}

struct AuthPlugin;
impl Plugin for AuthPlugin { fn name(&self) -> &'static str { "auth" } }

let p = AuthPlugin;
let dyn_ref: &dyn Plugin = &p; // يعمل بفضل `where Self: Sized` على `tag_with`
println!("dyn={} | static={}", dyn_ref.name(), p.tag_with(2026));
// dyn=auth | static=auth:2026
```

---

## مقارنة: `Trait<T>` مقابل `type Item` مقابل `&dyn Trait`

| الأداة | عدد التطبيقات للنوع | التوزيع والأداء | متى تختارها؟ |
| --- | --- | --- | --- |
| معامل عام (`Trait<T>`) | متعدد (`From<u16>` و `From<u32>`) | ساكن (`Monomorphization` + Inlining) | حين ينفّذ النوع السمة لعدة أنواع مختلفة |
| نوع مرتبط (`type Item`) | **واحد فقط** لكل نوع (`Iterator::Item`) | ساكن (توقيع أنظف بلا `<T>`) | حين يكون الناتج ثابتًا ومحددًا بطبيعة النوع |
| كائن سمة (`&dyn Trait`) | يجمع أنواعًا مختلفة في مجموعة واحدة | ديناميكي (`vtable`، بلا Inlining غالبًا) | الإضافات والشرائح المختلطة `&[&dyn Trait]` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **التوزيع الساكن مقابل الديناميكي:** التوزيع الساكن أسرع في المسارات الساخنة (يتيح التضمين `Inlining` والتوجيه الثابت لفروع المعالج `Branch Prediction`)، لكنه يزيد حجم الثنائي؛ أما `dyn Trait` فيصغّر حجم الكود ويسمح بتعددية غير متجانسة وقت التشغيل، لكنه يضيف قفزة غير مباشرة عبر `vtable`.
- **متى يتوقف `dyn Trait`؟** عند الحلقات الضيقة الحساسة لزمن الاستجابة، أو مع سمات تخرق قواعد التوافق مع `dyn` (مثل `Clone` أو `Eq`). إذا كانت الأنواع الممكنة مجموعة **مغلقة ومعروفة مسبقًا**، فـ `enum` أسرع من `dyn Trait` ويتجنّب الـ `vtable` تمامًا!

## خطأ شائع

> **الخطأ:** استخدام `&dyn Trait` في كل مكان مثل واجهات Java/C# بدافع العادة، أو خلط متى نختار `type Item` مقابل `Trait<T>`.
> **التصحيح:** ابدأ بالتوزيع الساكن (`impl Trait` أو `T: Trait`) أو `enum` لمجموعة أنواع مغلقة، ولا تستخدم `dyn` إلا للتعددية المفتوحة غير المتجانسة وقت التشغيل؛ واختر `type Item` عندما يكون لكل نوع ملموس ناتج وحيد منطقيًا.

## توقّع النتيجة

ما حجم `&dyn Hasher` مقارنة بـ `&XorHash` على معمارية 64 بت؟

```rust
use std::mem::size_of;
trait Hasher { fn digest(&self) -> u64; }
struct XorHash;
impl Hasher for XorHash { fn digest(&self) -> u64 { 0 } }
let _ = (&XorHash as &dyn Hasher).digest();
println!("&XorHash={} | &dyn Hasher={}", size_of::<&XorHash>(), size_of::<&dyn Hasher>());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&XorHash=8 | &dyn Hasher=16`**؛ المرجع العادي مؤشر واحد (8 بايت)، بينما `&dyn Trait` مؤشر سمين (**Fat Pointer**: مؤشر البيانات + مؤشر `vtable`). وبفضل **تحسين الفجوات (`Niche Optimization`)** على مؤشر `data_ptr` غير الفارغ، يظل حجم **`Option<&dyn Hasher>`** مساويًا لـ **16 بايت** أيضًا (0 بايت إضافية للوسم!).
</details>

## تحدي

عرّف سمة `AccessRule` بدالة `fn allows(&self, path: &str) -> bool` ودالة مساعدة عامة `fn labeled<T: std::fmt::Display>(&self, id: T) -> String where Self: Sized` (كي تبقى السمة متوافقة مع `dyn`)، ثم طبّقها على `PrefixRule(&'static str)` و `ExactRule(&'static str)`، واكتب `fn any_allows(rules: &[&dyn AccessRule], path: &str) -> bool` واختبرها.

<details>
<summary>الحل المقترح</summary>

```rust
trait AccessRule {
    fn allows(&self, path: &str) -> bool;
    fn labeled<T: std::fmt::Display>(&self, id: T) -> String where Self: Sized {
        format!("rule#{id}")
    }
}

struct PrefixRule(&'static str);
struct ExactRule(&'static str);

impl AccessRule for PrefixRule {
    fn allows(&self, path: &str) -> bool { path.starts_with(self.0) }
}
impl AccessRule for ExactRule {
    fn allows(&self, path: &str) -> bool { path == self.0 }
}

fn any_allows(rules: &[&dyn AccessRule], path: &str) -> bool {
    for r in rules {
        if r.allows(path) {
            return true;
        }
    }
    false
}

let (p, e) = (PrefixRule("/api/"), ExactRule("/health"));
let rules: [&dyn AccessRule; 2] = [&p, &e];
assert!(
    any_allows(&rules, "/api/v1")
        && any_allows(&rules, "/health")
        && !any_allows(&rules, "/admin")
);
println!("{} | allowed={}", p.labeled(1), any_allows(&rules, "/api/v1"));
// rule#1 | allowed=true
```
</details>

---

- اختر `type Item;` / `type Error;` عندما يكون للنوع ناتج واحد منطقيًا لتبسيط التوقيعات (مثل `TryFrom::Error`، مع `<T as Trait>::Item` لفضّ الغموض)، واختر `Trait<T>` عند تعدد الأهداف.
- `&dyn Trait` و`&mut dyn Trait` مؤشرات سمينة (`16B` على 64-بت: `data_ptr` + `vtable_ptr`) تتطلب توافق السمة (`Dyn-Compatibility`؛ ويمكن استثناء دالة مفردة بـ `where Self: Sized`).
- في [الدرس 2.4](04-smart-pointers-and-interior-mutability.md) سننتقل من المراجع إلى المؤشرات الذكية المالكة (`Box<dyn Trait + Send + Sync + 'static>`)؛ وراجع تطبيق `TaskRepository` بالأنواع المرتبطة في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 10, 18, 20)](https://doc.rust-lang.org/book/)، [The Rust Reference — Trait Objects & Dyn Compatibility](https://doc.rust-lang.org/reference/items/traits.html#dyn-compatibility)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [2.2 التعميم، قيود السمات، والعموميات الثابتة](02-generics-and-trait-bounds.md) | **التالي:** [2.4 المؤشرات الذكية والتعديل الداخلي](04-smart-pointers-and-interior-mutability.md) | **الدليل:** [دليل المستوى](./README.md)
