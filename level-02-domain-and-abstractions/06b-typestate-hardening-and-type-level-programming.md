# 2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع

بناء `Typestate` وحده لا يكفي إذا بقيت بوابات التحقق ناقصة أو إذا تسرّبت الأسرار عند المقارنة! في هذا الدرس نضبط **عقود سمات الحالة وعلامات `0` بايت**، ثم نبني **الباني المؤمَّن بالأنواع (`Typestate Builder`)** الذي يرفض نسيان الحقول الإلزامية وقت الترجمة، ونراجع التحذيرات الأمنية الأساسية للإنتاج (أما عزل الوحدات وإغلاق السمات عبر `mod sealed` فمخصّص لـ [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md)).

**خريطة الدرس:** نبدأ بعقود سمات الحالة وعلامات `0` بايت، ثم **مثال عملي** لبوابة نشر مع خطأ قريب (`E0277`)، ثم نبني **`Typestate Builder`** مع خطأ قريب (`E0599`)، ونختم بتحذيرات الإنتاج (`constant_time_eq`، `TryFrom`/`FromStr`، ومنع `Clone`/`Deserialize` غير المحروس) والمفاضلة مع آلة الحالات المحدودة (`enum` **FSM** — *Finite State Machine*).

## 1. عقود سمات الحالة وعلامات `0` بايت (تمهيد لحدود الوحدة في 3.1)

**المشكلة في جملة:** كيف نُقيّد معاملات `Typestate` بعقد سمة صريح وعلامات صفرية الحجم حتى لا يقبل الهيكل أي نوع عشوائي؟

**تشبيه حسي واضح:** عقد سمة الحالة مثل **قائمة الأختام المعتمدة على بوابة التفتيش**: لا يُسمح بمرور أي نوع إلا إذا حمل ختم السمة الصريح — وعند توزيع الكود على وحدات وحزم نُغلق القائمة نفسها بـ `mod sealed` وحقول خاصة في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) لمنع أي طرف خارجي من تزوير ختم جديد.

**كود قصير:** نعرّف سمة الحالة `ReleaseState` وعلامة صفرية الحجم `struct Pending;`:

```rust
trait ReleaseState {}
struct Pending;
impl ReleaseState for Pending {}

fn takes_state<S: ReleaseState>() {
    println!("size={}B", std::mem::size_of::<S>());
}
takes_state::<Pending>();
// size=0B
```

**ما يحدث خطوة خطوة:**
1. العلامة `struct Pending;` حجمها `0` بايت (`size=0B`) فلا تضيف أي عبء على الذاكرة.
2. تقبل الدالة `takes_state::<Pending>()` الأنواع التي تطبق `ReleaseState` وحدها، وسنركّب فوقها بوابة النشر في المثال العملي التالي.

## مثال عملي: بوابة النشر المحكومة بعقد `State`

**المشكلة في جملة:** نريد بوابة نشر لا يمكن فيها الوصول إلى `manifest` إلا بعد المرور الصريح عبر `approve`، مع منع تمرير أنواع غير معتمدة في مكان الحالة.

**تشبيه حسي واضح:** مثل بوابة تدقيق لا تصدر تصريح الإطلاق إلا بعد استلام وثيقة `Pending` واستبدالها بوثيقة `Approved` — وحدود هذا التشبيه أن حماية حدود الحزم الخارجية تتطلب إغلاق السمة داخل `mod sealed` وإخفاء الحقول، وهو ما نطبّقه تفصيليًا عند شرح الوحدات في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md).

**كود قصير:** نبني أولًا بوابة الترقية الاستهلاكية من `Pending` إلى `Approved`:

```rust
// typestate-lint: allow
use std::marker::PhantomData;

trait State {}
struct Pending;
struct Approved;
impl State for Pending {}
impl State for Approved {}
struct Gate<S: State>(String, PhantomData<fn() -> S>);
fn approve(g: Gate<Pending>) -> Gate<Approved> {
    Gate(g.0, PhantomData)
}
let ready = approve(Gate("edge-api".into(), PhantomData));
println!("gate={}", ready.0);
// gate=edge-api
```

وبعد استلام `Gate<Approved>`، تصبح دالة قراءة البيان `manifest` متاحةً وحدها:

```rust
// typestate-lint: allow
use std::marker::PhantomData;

trait State {}
struct Approved;
impl State for Approved {}
struct Gate<S: State>(String, PhantomData<fn() -> S>);
fn manifest(g: &Gate<Approved>) -> String {
    format!("rel:{}", g.0)
}
let ready: Gate<Approved> = Gate("edge-api".into(), PhantomData);
assert_eq!(manifest(&ready), "rel:edge-api");
```

**ما يحدث خطوة خطوة:**
1. تستهلك `approve` بوابة `Gate<Pending>` وتنتج `Gate<Approved>` دون تكلفة ذاكرة إضافية.
2. لا تقبل `manifest` إلا `&Gate<Approved>`، ولإغلاق الحقول والسمة ضد المستهلكين الخارجيين عبر `mod sealed` راجع [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md).

### خطأ قريب (Near-Miss): تمرير نوع غير معتمد لحالة البوابة (`E0277`)

إذا حاول كود تمرير نوع لم ينفّذ سمة الحالة `State` إلى `Gate<S>`، يوقفه المترجم فورًا بـ **`E0277`**:

```rust
// typestate-lint: allow
use std::marker::PhantomData;

trait State {}
struct Pending;
impl State for Pending {}
struct Gate<S: State>(PhantomData<fn() -> S>);
struct ForgedOverride;
let _bad: Gate<ForgedOverride> = Gate(PhantomData);
// ❌ خطأ ترجمة E0277: `ForgedOverride: State` غير متحقق!
```

**لماذا يفشل؟** القيد `S: State` يرفض `ForgedOverride` وقت الترجمة (**`E0277`**). وعند تغليف هذه الآلة داخل وحدة عامة في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) تمنع `mod sealed` تنفيذ `State` من الخارج وتمنع الحقول الخاصة البناء الحرفي (**`E0451`**).

---

## 2. الباني المؤمَّن بالأنواع (`Typestate Builder`): فرض الحقول الإلزامية وقت الترجمة

**المشكلة في جملة:** في نمط `Builder` التقليدي، نسيان حقل إلزامي لا يُكتشف إلا وقت التشغيل عند استدعاء `build()`؛ نريد أن يرفض المترجم استدعاء `build()` قبل ملء الحقول الإلزامية.

**تشبيه حسي واضح:** مثل **نموذج طلب إلكتروني لا يظهر فيه زر "إرسال" أصلًا** حتى تملأ خانتَي المضيف والمنفذ — وحدود هذا التشبيه أن كل حقل إلزامي إضافي يزيد معاملات النوع في الباني، لذا نقتصر به على الحقول الحرجة أو نجمّع الحقول الاختيارية في هيكل إعدادات فرعي.

**كود قصير:** نعرّف سمة الخانة `Slot` وحالتَي `Unset` و `Set<T>`، وننقل `Builder<Unset>` إلى `Builder<Set<String>>` عبر `host`:

```rust
// typestate-lint: allow
trait Slot {}
struct Unset;
struct Set<T>(T);
impl Slot for Unset {}
impl<T> Slot for Set<T> {}
struct Builder<H: Slot>(H);
fn host(_: Builder<Unset>, h: &str) -> Builder<Set<String>> {
    Builder(Set(h.into()))
}
let ready = host(Builder(Unset), "api.internal");
assert_eq!(ready.0.0, "api.internal");
```

**ما يحدث خطوة خطوة:**
1. تقبل `Builder<H: Slot>` حالتَي `Unset` و `Set<T>` فقط وفق عقد السمة `Slot`.
2. تنقل دالة `host` الباني من الحالة `Builder<Unset>` إلى `Builder<Set<String>>` بتكلفة صفرية وقت التشغيل.

وبعد ملء خانة المضيف (`Builder<Set<String>>`)، نستخرج القيمة النهائية عبر `build`:

```rust
// typestate-lint: allow
trait Slot {}
struct Set<T>(T);
impl<T> Slot for Set<T> {}
struct Builder<H: Slot>(H);
fn build(b: Builder<Set<String>>) -> String {
    b.0.0
}
let ready = Builder(Set(String::from("api.internal")));
assert_eq!(build(ready), "api.internal");
```

**ما يحدث خطوة خطوة:**
1. تفرض السمة `Slot` ألّا يحمل `Builder<H>` إلا الحالات المعتمدة `Unset` و `Set<T>`.
2. تستهلك `host` الباني وتنتج `Builder<Set<String>>` دون أي `Option` أو تكرار لضبط الحقل نفسه.
3. لا تتوفّر `build()` إلا على `Builder<Set<String>, Set<u16>>`، لذا فإن استدعاءها قبل ضبط المنفذ يُرفض فورًا بـ **`E0599`**:

```rust
// typestate-lint: allow
trait Slot {}
struct Unset;
struct Set<T>(T);
impl Slot for Unset {}
impl<T> Slot for Set<T> {}
struct Builder<H: Slot, P: Slot>(H, P);
fn with_host(h: &str) -> Builder<Set<String>, Unset> {
    Builder(Set(h.into()), Unset)
}
let _cfg = with_host("api.internal").build(); // ❌ E0599: المنفذ ما زال Unset!
```

**لماذا يفشل؟** لأن `build()` غير معرّفة إلا على `Builder<Set<String>, Set<u16>>`، وبما أن المنفذ ما زال `Unset` يتوقف المترجم بالخطأ **`E0599`** قبل التشغيل.

---

## 3. تحذيرات أمنية حرجة عند تطبيق `Typestate` و `Newtype` في الإنتاج

**المشكلة في جملة:** حتى أقوى تصميم `Typestate` ينهار في الإنتاج إذا سُرّبت الأسرار بفروق زمن المقارنة (`==`)، أو إذا سُمح بإنشاء قيم غير مفحوصة عبر `Clone` أو فكّ التسلسل المباشر.

**تشبيه حسي واضح:** مثل قصر محصّن ببوابات فولاذية لكن له نافذة خلفية مفتوحة: عزل مقارنة الأسرار خلف بوابة زمن ثابت يغلق تسريب التوقيت، وتوجيه كل إدخال عبر `TryFrom`/`FromStr` يغلق نافذة البيانات الفاسدة — وحدود هذا التشبيه أن البوابة البرمجية وحدها لا تكفي إن استُبدل المحقّق الداخلي بمقارنة `==` العادية؛ في الإنتاج نربطها بحزمة **`subtle::ConstantTimeEq`** حصرًا.

1. **مقارنة الأسرار عبر بوابة زمن ثابت بدل `==`:** مقارنة البايتات بـ `==` تتوقف عند أول اختلاف وتسرّب طول البادئة الصحيحة عبر قناة التوقيت الجانبية (`Timing Side-Channel`). في الإنتاج استخدم **`subtle::ConstantTimeEq`** (راجع [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md) و [`examples/secret-primitives/`](../examples/secret-primitives/src/lib.rs)). المقطع التالي يوضّح عزل التحقق خلف سمة تمنع تسرب `==` إلى منطق الأعمال:

```rust
trait SecretGate {
    fn matches_byte(&self, candidate: u8) -> bool;
}
struct ByteSeal(u8);
impl SecretGate for ByteSeal {
    fn matches_byte(&self, candidate: u8) -> bool {
        std::hint::black_box(self.0 ^ candidate) == 0
    }
}
let seal = ByteSeal(0xA5);
println!("ok={} bad={}", seal.matches_byte(0xA5), seal.matches_byte(0x5A));
// ok=true bad=false
```

**ما يحدث خطوة خطوة:**
1. تحصر السمة `SecretGate` عملية التحقق خلف واجهة موحّدة فلا يتعامل المستدعي مع البايتات الخام عبر `==`.
2. يوضّح `ByteSeal` الفكرة على بايت واحد (في الإنتاج تُفوَّض مقارنة الشرائح الكاملة إلى `subtle::ConstantTimeEq`).

2. **تجنّب `Clone` / `Copy` / `Default` على المقابض الاستهلاكية لمرة واحدة (`Affine`):** استنساخ مقبض قبل الانتقال يسمح بتكرار العملية (`Replay`).
3. **فرض ثوابت `Newtype` عند كل بوابة إدخال عبر `TryFrom` و `FromStr`:** إبقاء الحقل خاصًا وتمرير كل بناء عبر `TryFrom` و `FromStr` (ومع `#[serde(try_from = "...")]` عند استخدام `serde` في المستوى 3) يمنع تسرب قيم غير صالحة مثل `0` أو `80`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidPort(u16);
impl TryFrom<u16> for ValidPort {
    type Error = &'static str;
    fn try_from(p: u16) -> Result<Self, Self::Error> {
        if p >= 1024 { Ok(Self(p)) } else { Err("port must be >= 1024") }
    }
}
impl std::str::FromStr for ValidPort {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.parse::<u16>().map_err(|_| "bad")?)
    }
}
assert_eq!("8443".parse::<ValidPort>(), Ok(ValidPort(8443)));
```

**ما يحدث خطوة خطوة:**
1. يمرّر `FromStr` النص بعد تحليله إلى `TryFrom<u16>` لفرض القاعدة `p >= 1024` من بوابة واحدة.
2. ينجح تحليل `"8443"` ويعيد `Ok(ValidPort(8443))` بينما تُرفض أي قيمة محجوزة دون استثناء.

4. **فصل مصدر الحقيقة (`AuthStore`) وسجل التدقيق الخارجي (`AuditSink`):** انظر التطبيق الإنتاجي الكامل في [`examples/level-02-auth-fsm/src/lib.rs`](../examples/level-02-auth-fsm/src/lib.rs) و [`examples/level-02-auth-fsm/src/incident.rs`](../examples/level-02-auth-fsm/src/incident.rs).

---

## مقارنة: `Typestate` مفتوح مقابل محصَّن + `Typestate` مقابل `enum` FSM

يُلخّص الجدول التالي متى تكتفي بآلة حالات ديناميكية (`enum` FSM) ومتى تحصّن البوابات بـ `Typestate` المحصَّن:

| المعيار | تصميم مفتوح / `enum` FSM ديناميكي | `Typestate` محصَّن بـ `mod sealed` + `Typestate Builder` |
| --- | --- | --- |
| تزوير حالة `Approved` من الخارج | ممكن عند وجود حقل `pub` أو سمة مفتوحة | **مستحيل وقت الترجمة** (`E0277` + `E0451`) |
| نسيان حقل إلزامي في `Builder` | يُكتشف وقت التشغيل (`Err` / `panic!`) | **يُكتشف وقت الترجمة** (`E0599` على `build()`) |
| متى تختار `enum` FSM بدلًا منه؟ | عندما تتحدد الحالة ديناميكيًا من التخزين/الشبكة (`Vec`/`BTreeMap`) | عندما يكون تسلسل البوابات ثابتًا وقت الترجمة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يعمل؟** لأن قواعد الرؤية في Rust تُفحص على حدود الوحدة (`mod`)، فتغليف السمة الفائقة `sealed::Sealed` داخل وحدة خاصة وحجب الحقول وعلامات الحالة `pub struct Approved(())` يغلق كل طرق الإنشاء غير الشرعية دون أي كلفة تشغيلية.
- **متى يتوقف `Typestate Builder`؟** إذا تجاوز عدد الحقول الإلزامية المستقلة 4–5 حقول، تتضخم معاملات النوع ورسائل الخطأ؛ عندها قسّم الإعداد إلى هياكل فرعية متماسكة أو استخدم `Builder` تقليديًا يُرجع `Result`.

## خطأ شائع

> **الخطأ:** الاكتفاء بإخفاء الحقول داخل `Gate<S>` مع ترك `pub trait State {}` مفتوحة، أو إضافة `#[derive(Clone, Deserialize)]` على أنواع `Typestate`/`Newtype` بدافع الراحة.
> **التصحيح:** اختم السمة دائمًا عبر `mod sealed { pub trait Sealed {} }`، وامنع `Clone`/`Copy`/`Default` على المقابض الاستهلاكية لمرة واحدة (`Affine`)، ووجّه `serde` عبر `#[serde(try_from = "...")]` دائمًا.

## توقّع النتيجة

ما حجم علامة الحالة `Approved` وحجم حالة الباني الفارغة `Unset` وحجم `Set<u16>` مقارنةً بـ `u16`؟

```rust
use std::mem::size_of;

struct Approved;
struct Unset;
struct Set<T>(T);
println!(
    "approved={} | unset={} | set_u16={} | u16={}",
    size_of::<Approved>(), size_of::<Unset>(),
    size_of::<Set<u16>>(), size_of::<u16>(),
);
```

<details><summary>تحقق من توقعك</summary>

تطبع الشيفرة: `approved=0 | unset=0 | set_u16=2 | u16=2`.
علامتا `Approved` و `Unset` حجمهما `0` بايت، و `Set<u16>` يحمل `u16` مباشرةً دون غلاف `Option` (`2` بايت فقط بدل `4` بايت).
</details>

## تحدي

ابنِ بانيًا مؤمَّنًا بالأنواع (`Builder<H: Slot>`) بحالتَي `Unset` و `Set<T>(T)` بحيث يقبل `host(&str)` مع رفض المضيف الفارغ بـ `Result`، وتكون دالة `build` متاحة فقط على `Builder<Set<String>>` (وسنُغلّف هذا الباني بحدود `mod sealed` في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md)).

<details><summary>الحل المقترح</summary>

```rust
// typestate-lint: allow
trait Slot {}
struct Unset;
struct Set<T>(T);
impl Slot for Unset {}
impl<T> Slot for Set<T> {}
struct Builder<H: Slot>(H);
fn host(_: Builder<Unset>, h: &str) -> Result<Builder<Set<String>>, &'static str> {
    if h.trim().is_empty() { Err("empty") } else { Ok(Builder(Set(h.into()))) }
}
fn build(b: Builder<Set<String>>) -> String {
    b.0.0
}
let cfg = host(Builder(Unset), "audit.local").unwrap();
assert_eq!(build(cfg), "audit.local");
```
</details>

---

- **تحصين حدود الرؤية إلزامي:** أبقِ الحقول والمُنشئات خاصة، واجعل علامات الحالة `pub struct State(())`، واغلق سمة الحالة بـ `mod sealed` حتى يستحيل تزوير الحالات خارج الوحدة (`E0277` + `E0451`).
- **الباني المؤمَّن (`Typestate Builder`)** ينقل التحقق من اكتمال الحقول الإلزامية إلى وقت الترجمة (`E0599`) بتكلفة `0` بايت.
- **قواعد الإنتاج الأمنية:** تجنّب `Clone`/`Copy`/`Default` على المقابض الاستهلاكية لمرة واحدة (Affine)، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`؛ وطبّق ذلك عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [Rust API Guidelines — Sealing Traits (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/future-proofing.html#c-sealed)، [Rust Design Patterns — Builder & Typestate](https://rust-unofficial.github.io/patterns/)، [Serde — Container Attributes (`try_from`)](https://serde.rs/container-attrs.html#try_from)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **التالي:** [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](07-collections-complexity-and-hashing.md) | **الدليل:** [دليل المستوى](./README.md)
