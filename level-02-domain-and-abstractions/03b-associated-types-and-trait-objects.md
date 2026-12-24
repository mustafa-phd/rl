# 2.3ب الأنواع المرتبطة وكائنات السمات (`type Item` مقابل `dyn Trait`)

استخدم **النوع المرتبط (`type Item;`)** عندما يملك كل نوع ناتجًا وحيدًا منطقيًا للسمة، واستخدم **المعامل العام (`Trait<T>`)** عندما يطبّق النوع السمة لعدة أهداف؛ ولا تنتقل من التوزيع الساكن إلى **`&dyn Trait`** عبر `vtable` إلا عند الحاجة لأنواع مختلطة وقت التشغيل.

**خريطة الدرس:** نبدأ بالنوع المرتبط (`type Item`) ثم التوزيع الساكن مقابل `&dyn Trait` خطوةً بخطوة، ثم نحسم القرار بين `type Item` و`Trait<T>` مع الصيغة `<T as Trait>::Item`، ونشرح المؤشر السمين `dyn Trait` و`vtable` وتوقيع `Box<dyn Trait + Send + Sync + 'static>`، ونختم بقواعد `Dyn-Compatibility` (`E0038`).

## مثال عملي: النوع المرتبط (`type Item`) ثم التوزيع الديناميكي (`&dyn Trait`)

### 1. النوع المرتبط (`type Item`) لسمة لها ناتج وحيد لكل نوع

عندما يملك كل نوع يطبّق السمة **نوع ناتج واحدًا محددًا** (مثل محلّل يعيد طول الحزمة `usize`)، نعرّف **`type Item;`** داخل السمة ونشير إليه بـ **`Self::Item`** حتى لا نُجبر المستدعي على تمرير معامل نوع إضافي في كل توقيع:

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

fn main() {
    assert_eq!(LenParser.parse(b"rust"), 4);
}
```

### 2. التوزيع الساكن (`<H: Hasher>`) مقابل التوزيع الديناميكي (`&[&dyn Hasher]`)

في التوزيع الساكن (`hash_static<H: Hasher>`) يخصّص المترجم نسخة لكل نوع وقت الترجمة. أمّا عندما تحتاج إلى شريحة واحدة تجمع **أنواعًا مختلفة** تطبّق نفس السمة (`XorHash` و`SumHash` معًا)، نستخدم **`&dyn Hasher`** (مؤشر سمين يضم مؤشر البيانات ومؤشر جدول الدوال `vtable`):

```rust
trait Hasher { fn digest(&self, data: &[u8]) -> u64; }
struct XorHash;
impl Hasher for XorHash {
    fn digest(&self, data: &[u8]) -> u64 { data.iter().fold(0u64, |a, &b| a ^ b as u64) }
}
struct SumHash;
impl Hasher for SumHash {
    fn digest(&self, data: &[u8]) -> u64 { data.iter().map(|&b| b as u64).sum() }
}

fn hash_static<H: Hasher>(h: &H, data: &[u8]) -> u64 { h.digest(data) }
fn hash_all(list: &[&dyn Hasher], data: &[u8]) -> Vec<u64> {
    list.iter().map(|h| h.digest(data)).collect()
}

fn main() {
    let payload = b"rust";
    println!("static={} | dyn={:?}", hash_static(&XorHash, payload), hash_all(&[&XorHash, &SumHash], payload));
}
```

### خطأ قريب (Near-Miss)

```rust
trait Factory { fn create() -> Self; } // ❌ بدون &self → السمة غير متوافقة مع dyn
fn build(f: &dyn Factory) { let _ = f; } // E0038: `Factory` is not dyn compatible
fn main() {}
```

**لماذا يفشل؟** الاستدعاء عبر `dyn Trait` يمر بجدول `vtable` مرتبط بكائن حي (`&self`)؛ الدالة `create() -> Self` لا تملك مستقبلًا (`Receiver`) للوصول إلى الـ `vtable`، كما تعيد `Self` بحجم غير معروف وقت الترجمة، فيرفضها المترجم بالخطأ **`E0038`**.

---

## الأنواع المرتبطة (`type Item`) مقابل معاملات السمات العامة (`Trait<T>`)

القاعدة الذهبية من المبادئ الأولى:
- **النوع المرتبط = «نوع إخراج» يحدّده النوع الملموس `Self` مرة واحدة فقط:** مثل `Iterator::Item` (مكرّر فوق `Vec<u8>` يعيد دائمًا `u8`) أو `TaskRepository::Key` في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/). لا يُجبر المستدعي على تكرار معامل نوع إضافي في كل توقيع دالة.
- **المعامل العام = «نوع إدخال» يتيح تطبيقات متعددة للنوع نفسه:** مثل `From<u16>` و `From<u32>` على نفس النوع، أو `Add<Rhs>` لجمع متجه مع عدد أو مع متجه آخر.

### مصفوفة القرار السريع

| السؤال التصميمي | اختر `type Item;` (نوع مرتبط) | اختر `Trait<T>` (معامل عام) |
| --- | --- | --- |
| كم تطبيقًا منطقيًا للسمة على النوع `S` نفسه؟ | **تطبيق واحد فقط** (`Iterator`, `Deref`, `Future`) | **تطبيقات متعددة** (`From<T>`, `AsRef<T>`, `Add<Rhs>`) |
| من يختار النوع الفرعي؟ | مُطبِّق السمة (`impl Parser for S`) | المستدعي عند موقع الاستخدام (`x.into()` أو `Add<f64>`) |
| نظافة توقيعات الدوال العامة | `fn run<P: Parser>(p: &P) -> P::Item` (نظيف) | `fn run<T, P: Parser<T>>(p: &P) -> T` (معامل زائد) |
| إمكانية تثبيت النوع في القيد | نعم: `P: Parser<Item = usize>` | نعم: `P: Parser<usize>` |

### إسقاط الأنواع المرتبطة (`T::Item`) والصيغة المؤهلة بالكامل (`<T as Trait>::Item`)

- **الإسقاط المباشر (`T::Item`):** عندما يقيّد التوقيع `T: Parser` ولم يتكرر اسم `Item` في سمة أخرى، يكفي كتابة `T::Item` (ومع تقييد إضافي مثل `where T: Parser, T::Item: Display`).
- **الصيغة المؤهلة بالكامل (`Fully Qualified Syntax` / UFCS — `<T as Trait>::Item`):** عندما يطبّق `T` سمتين تملكان نفس اسم النوع المرتبط أو نفس اسم الدالة، يزيل `<T as Trait>::...` أي غموض لدى المترجم:

```rust
trait RawCodec { type Output; fn encode(&self) -> Self::Output; }
trait TextCodec { type Output; fn encode(&self) -> Self::Output; }

struct Token(u16);
impl RawCodec for Token { type Output = u16; fn encode(&self) -> u16 { self.0 } }
impl TextCodec for Token { type Output = String; fn encode(&self) -> String { format!("T{}", self.0) } }

// إسقاط نوع مرتبط بصيغة مؤهلة بالكامل لتجنب الغموض بين RawCodec::Output و TextCodec::Output
fn extract_both<T: RawCodec + TextCodec>(
    val: &T,
) -> (<T as RawCodec>::Output, <T as TextCodec>::Output) {
    (<T as RawCodec>::encode(val), <T as TextCodec>::encode(val))
}

fn main() {
    let (raw, text) = extract_both(&Token(42));
    println!("raw={raw} | text={text}");
}
```

---

## تشريح كائن السمة `dyn Trait`: المؤشر السمين والـ `Vtable`

نوع `dyn Trait` نفسه **غير معلوم الحجم وقت الترجمة (`?Sized` / DST)** لأنه قد يُخفي وراءه `XorHash` (0 بايت) أو بنيةً حجمها 128 بايت؛ لذا لا يُوضع مباشرةً على المكدس، بل خلف مؤشر (`&dyn Trait` أو `&mut dyn Trait` أو `Box<dyn Trait>` أو `Arc<dyn Trait>`).

كل مؤشر لكائن سمة هو **مؤشر سمين (Fat Pointer)** بحجم **16 بايت** على معمارية 64-بت:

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

## تفكيك التوقيع الشهير: `Box<dyn Trait + Send + Sync + 'static>`

سترى هذا التوقيع كثيرًا في مكتبات الأخطاء (`Box<dyn Error + Send + Sync + 'static>`) والمشغّلات غير المتزامنة — إليك دور كل قطعة فيه بدقة:

| القطعة | ماذا تعني بالضبط؟ | لماذا نحتاجها؟ |
| --- | --- | --- |
| **`Box<...>`** | ملكية وحيدة على `Heap` بمؤشر سمين (16 بايت) | لأن `dyn Trait` نوع `?Sized` لا يمكن تخزينه بالقيمة على المكدس أو في `Vec` مباشرة |
| **`dyn Trait`** | محو النوع الملموس واستبداله بمؤشر `vtable` | السماح بتخزين أنواع ملموسة مختلفة خلف نوع موحّد وقت التشغيل |
| **`+ Send + Sync`** | إضافة سمات علامة تلقائية (**Auto Traits**) إلى الـ `dyn` | يسمح بنقل الكائن (`Send`) ومشاركة مرجعه (`Sync`) بين الخيوط؛ لاحظ أنه لا يُسمح بدمج سمتين عاديتين مثل `dyn Read + Write` إلا عبر Supertrait، لكن Auto Traits (`Send`, `Sync`, `Unpin`) مسموحة دائمًا |
| **`+ 'static`** | قيد عمر كائن السمة (الافتراضي داخل `Box<dyn Trait>`) | **لا تعني «يعيش للأبد»!** بل تعني أن النوع الملموس المختبئ خلف `dyn` **لا يحتوي على أي مراجع مؤقتة غير `'static`** (فيجوز نقله لأي خيط أو إرجاعه من الدالة بحرية) |

> **فارق العمر الافتراضي:** `Box<dyn Trait>` يُفهم تلقائيًا كـ `Box<dyn Trait + 'static>`، بينما المرجع `&'a dyn Trait` يُفهم كـ `&'a (dyn Trait + 'a)` — فإذا كان النوع المختبئ يستعير بيانات بعمر `'a`، يمكنك وضعه في `Box<dyn Trait + 'a>` بشرط ألا يتجاوز الكائن عمر `'a`.

---

## قواعد التوافق مع `dyn` (`Dyn-Compatibility` — سابقًا `Object Safety`)

لكي يسمح المترجم ببناء `dyn MyTrait` (أي بناء `vtable` ثابت الحجم)، يجب أن تحقق السمة ودوالها **جميع** الشروط التالية، وإلا يرفضها بالخطأ **`E0038`**:

1. **السمة نفسها لا تشترط `Self: Sized`:** لأن `dyn MyTrait` غير معلوم الحجم (`!Sized`)، فلو اشترطت `trait MyTrait: Sized` لاستحال أن يطبّق `dyn MyTrait` سمته الخاصة.
2. **كل دالة قابلة للاستدعاء عبر `dyn` تملك مستقبلًا (`Receiver`):** مثل `&self`، `&mut self`، `Box<Self>`، `Rc<Self>`، `Arc<Self>`، أو `Pin<P>` — لأن الـ `vtable` يُجلب من مؤشر المستقبل نفسه. دالة ساكنة مثل `fn create() -> Self` بلا مستقبل لا تملك `vtable` للقفز إليه.
3. **لا توجد دوال عامة (`fn decode<T>(&self, x: T)`):** جدول `vtable` مصفوفة عناوين ثابتة الحجم وقت الترجمة، بينما الدالة العامة تنتج عددًا غير محصور من النسخ المخصّصة (`Monomorphization`) فلا يمكن حجز خانة واحدة لها.
4. **قيود `Self` و `GATs` و `async fn`:**
   - تمرير `self` بالقيمة (`fn consume(self)`) **لا يمنع** توافق السمة مع `dyn` (`E0038`)؛ السمة تُترجم، لكن استدعاء `x.consume()` على `Box<dyn Trait>` يفشل بـ **`E0161`** (`cannot move a value of type dyn Trait`). للتوزيع الديناميكي بالملكية استخدم **`self: Box<Self>`**، أو أضف **`where Self: Sized`** لحصر الدالة على الأنواع الملموسة.
   - أما إرجاع `Self` بالقيمة أو المقارنة بـ `other: &Self` (مثل `Clone`/`PartialEq`) و`GATs` (`type Ref<'a>`) فتمنع `dyn` مباشرةً (**`E0038`**).
   - ودوال **`async fn` في السمات غير متوافقة مع `dyn` مطلقًا** (**`E0038`: `method ... is async`**) حتى مع `self: Box<Self>`؛ النمط الإنتاجي للتوزيع الديناميكي غير المتزامن هو إرجاع مستقبل مغلّف صريحًا: **`Pin<Box<dyn Future<Output = ...> + Send + '_>>`**.
5. **لا تحتوي على ثوابت مرتبطة (`const N: usize`) بلا استثناء، ويجب تثبيت الأنواع المرتبطة عند كتابة الكائن** (مثل `&dyn Iterator<Item = u8>`).

### ترقية كائنات السمات (`Trait Upcasting` — مستقرة منذ Rust `1.86.0`)

منذ **Rust `1.86.0`**، إذا كانت لديك سمة فرعية `trait SubTrait: SuperTrait` وكلتاهما متوافقة مع `dyn`، يمكنك تحويل `&dyn SubTrait` (أو `Box<dyn SubTrait>` / `Arc<dyn SubTrait>`) مباشرةً إلى **`&dyn SuperTrait`** دون حيل `fn as_super(&self)` اليدوية — لأن المترجم يضمّن مؤشر `vtable` السمة الفائقة داخل `vtable` السمة الفرعية:

```rust
trait BaseMetric { fn name(&self) -> &'static str; }
trait DetailedMetric: BaseMetric { fn value(&self) -> u64; }

struct CpuLoad(u64);
impl BaseMetric for CpuLoad { fn name(&self) -> &'static str { "cpu" } }
impl DetailedMetric for CpuLoad { fn value(&self) -> u64 { self.0 } }

fn print_name(m: &dyn BaseMetric) { println!("metric={}", m.name()); }

fn main() {
    let cpu = CpuLoad(85);
    let detailed: &dyn DetailedMetric = &cpu;
    let base: &dyn BaseMetric = detailed; // Trait Upcasting (Rust 1.86+)
    assert_eq!(detailed.value(), 85);
    print_name(base);
}
```

### الحيلة الهندسية: استثناء دالة محددة عبر `where Self: Sized`

إذا كانت سمتك متوافقة مع `dyn` باستثناء دالة مساعدة واحدة (مثل `clone_box` أو دالة عامة)، أضف **`where Self: Sized`** على تلك الدالة وحدها؛ فيستبعدها المترجم من الـ `vtable` وتبقى السمة صالحة لـ `dyn Trait` (هكذا تبقى `Iterator` متوافقة مع `dyn` رغم امتلاكها دوال عامة مثل `map` و `fold`!):

```rust
trait Plugin {
    fn name(&self) -> &'static str;
    // هذه الدالة متاحة للأنواع الملموسة فقط وتُستبعد من Vtable كي تبقى Plugin متوافقة مع dyn!
    fn tag_with<T: std::fmt::Display>(&self, tag: T) -> String where Self: Sized {
        format!("{}:{tag}", self.name())
    }
}

struct AuthPlugin;
impl Plugin for AuthPlugin { fn name(&self) -> &'static str { "auth" } }

fn main() {
    let p = AuthPlugin;
    let dyn_ref: &dyn Plugin = &p; // يعمل بفضل `where Self: Sized` على `tag_with`
    println!("dyn={} | static={}", dyn_ref.name(), p.tag_with(2026));
}
```

---

## مقارنة: `Trait<T>` مقابل `type Item` مقابل `&dyn Trait`

| الأداة | عدد التطبيقات للنوع | التوزيع والأداء | متى تختارها؟ |
| --- | --- | --- | --- |
| معامل عام (`Trait<T>`) | متعدد (`From<u16>` و `From<u32>`) | ساكن (`Monomorphization` + Inlining) | حين ينفّذ النوع السمة لعدة أنواع مختلفة |
| نوع مرتبط (`type Item`) | **واحد فقط** لكل نوع (`Iterator::Item`) | ساكن (توقيع أنظف بلا `<T>`) | حين يكون الناتج ثابتًا ومحددًا بطبيعة النوع |
| كائن سمة (`&dyn Trait`) | يجمع أنواعًا مختلفة في مجموعة واحدة | ديناميكي (`vtable`، بلا Inlining غالبًا) | الإضافات والمصفوفات المختلطة `Vec<Box<dyn Trait>>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **التوزيع الساكن مقابل الديناميكي:** التوزيع الساكن أسرع في المسارات الساخنة (يتيح التضمين `Inlining` والتوجيه الثابت لفروع المعالج `Branch Prediction`)، لكنه يزيد حجم الثنائي وزمن الترجمة؛ أما `dyn Trait` فيصغّر حجم الكود ويسمح بتعددية غير متجانسة وقت التشغيل (إضافات، حالات خطأ مختلطة)، لكنه يضيف قفزة غير مباشرة عبر `vtable` وقد يتطلب تخصيص Heap مع `Box<dyn Trait>`.
- **متى يتوقف `dyn Trait`؟** عند الحلقات الضيقة الحساسة لزمن الاستجابة (التي تحتاج Inlining/SIMD)، أو مع سمات تخرق قواعد التوافق مع `dyn` (مثل `Clone` أو `Eq` التي تعتمد على `Self`). إذا كانت الأنواع الممكنة مجموعة **مغلقة ومعروفة مسبقًا**، فـ `enum` أسرع من `Box<dyn Trait>` ويتجنّب الـ Heap والـ `vtable` معًا!

## خطأ شائع

> **الخطأ:** استخدام `Box<dyn Trait>` في كل مكان مثل واجهات Java/C# بدافع العادة، أو الاعتقاد أن `+ 'static` تعني «كائن يعيش طوال عمر البرنامج».
> **التصحيح:** `Box<dyn Trait>` يفرض تخصيص Heap واستدعاءً غير مباشر؛ ابدأ بـ `impl Trait` أو `T: Trait` (أو `enum` لمجموعة أنواع مغلقة) ولا تستخدم `dyn` إلا للتعددية المفتوحة غير المتجانسة وقت التشغيل. وتذكّر أن `+ 'static` تعني خلوّ النوع الملموس من المراجع المؤقتة فقط.

## توقّع النتيجة

ما حجم `&dyn Hasher` مقارنة بـ `&XorHash` على معمارية 64 بت؟
```rust
use std::mem::size_of;
trait Hasher { fn digest(&self) -> u64; }
struct XorHash;
impl Hasher for XorHash { fn digest(&self) -> u64 { 0 } }
fn main() {
    let _ = (&XorHash as &dyn Hasher).digest();
    println!("&XorHash={} | &dyn Hasher={}", size_of::<&XorHash>(), size_of::<&dyn Hasher>());
}
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&XorHash=8 | &dyn Hasher=16`**؛ المرجع العادي مؤشر واحد (8 بايت)، بينما `&dyn Trait` مؤشر سمين (**Fat Pointer**: مؤشر البيانات + مؤشر `vtable`). وبفضل **تحسين الفجوات (`Niche Optimization`)** على مؤشر `data_ptr` غير الفارغ، يظل حجم **`Option<&dyn Hasher>`** مساويًا لـ **16 بايت** أيضًا (0 بايت إضافية للوسم!).
</details>

## تحدي

عرّف سمة `AccessRule` بدالة `fn allows(&self, path: &str) -> bool` ودالة مساعدة عامة `fn labeled<T: std::fmt::Display>(&self, id: T) -> String where Self: Sized` (كي تبقى السمة متوافقة مع `dyn`)، ثم طبّقها على `PrefixRule(&'static str)` و `ExactRule(&'static str)`، واكتب `fn any_allows(rules: &[&dyn AccessRule], path: &str) -> bool` واختبرها في `main`.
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
    rules.iter().any(|r| r.allows(path))
}

fn main() {
    let (p, e) = (PrefixRule("/api/"), ExactRule("/health"));
    let rules: [&dyn AccessRule; 2] = [&p, &e];
    assert!(any_allows(&rules, "/api/v1"));
    assert!(any_allows(&rules, "/health"));
    assert!(!any_allows(&rules, "/admin"));
    println!("{} | allowed={}", p.labeled(1), any_allows(&rules, "/api/v1"));
}
```
</details>

---

- اختر `type Item;` عندما يكون للنوع ناتج واحد منطقيًا لتبسيط التوقيعات (واستخدم `<T as Trait>::Item` لفضّ الغموض)، واختر `Trait<T>` عند تعدد الأهداف.
- `&dyn Trait` و `Box<dyn Trait>` مؤشرات سمينة (`16B` على 64-بت: `data_ptr` + `vtable_ptr`) تتطلب توافق السمة (`Dyn-Compatibility`؛ ويمكن استثناء دالة مفردة بـ `where Self: Sized`).
- افحص `Box<dyn Trait + Send + Sync + 'static>` كأربعة عقود مستقلة (ملكية Heap + `vtable` + أمان التزامن + خلو من مراجع مؤقتة)، وراجع تطبيق `TaskRepository` بالأنواع المرتبطة في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 10, 18, 20)](https://doc.rust-lang.org/book/)، [The Rust Reference — Trait Objects & Dyn Compatibility](https://doc.rust-lang.org/reference/items/traits.html#dyn-compatibility)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [2.3أ التعميم وقيود السمات](03a-generics-and-trait-bounds.md) | **التالي:** [2.4 المكررات والدوال المغلقة](04-iterators-and-closures.md) | **الدليل:** [دليل المستوى](./README.md)
