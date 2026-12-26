# 2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع

بناء `Typestate` وحده لا يكفي إذا استطاع كود خارجي تزوير الحالة المعتمدة بسهولة عبر حقل `pub` مكشوف أو سمة حالة مفتوحة! في هذا الدرس نغلق تلك الثغرات عبر **حدود الرؤية والسمات المختومة (`Sealed Traits`)**، ثم نبني **الباني المؤمَّن بالأنواع (`Typestate Builder`)** الذي يرفض نسيان الحقول الإلزامية وقت الترجمة، ونراجع التحذيرات الأمنية الأساسية للإنتاج.

**خريطة الدرس:** نبدأ بتشريح `mod sealed` والحقول الخاصة وعلامات `0` بايت، ثم **مثال عملي** مع خطأين قريبين يثبتان رفض التزوير (`E0277` و `E0451`)، ثم نبني **`Typestate Builder`**، ونختم بتحذيرات الإنتاج (`constant_time_eq`، `TryFrom`/`FromStr`، ومنع `Clone`/`Deserialize` غير المحروس) والمفاضلة مع آلة الحالات المحدودة (`enum` **FSM** — *Finite State Machine*).

## 1. لماذا يحتاج `Typestate` إلى حدود رؤية وسمة مختومة (`mod sealed`)؟

**المشكلة في جملة:** إذا تركت حقلًا `pub` أو سمة الحالة مفتوحة، فكيف تمنع مستدعيًا خارجيًا من تزوير حالة `Approved` وتجاوز بوابة الاعتماد؟

**تشبيه حسي واضح:** السمة المختومة (`mod sealed`) مثل **ختم حكومي محفوظ داخل خزنة خاصة**: يستطيع الجميع رؤية الختم والتحقق منه، لكن لا أحد خارج الدائرة يملك القالب لصنع ختم جديد مزوّر.

**كود قصير:** نضع `pub trait Sealed {}` داخل وحدة خاصة `mod sealed` ونورّثها كسمة فائقة لـ `ReleaseState`:

```rust
mod gate {
    mod sealed { pub trait Sealed {} }
    pub trait ReleaseState: sealed::Sealed {}
    pub struct Pending(());
    impl sealed::Sealed for Pending {}
    impl ReleaseState for Pending {}
}
fn takes_state<S: gate::ReleaseState>() {}
takes_state::<gate::Pending>();
println!("size={}B", std::mem::size_of::<gate::Pending>());
// size=0B
```

**ما يحدث خطوة خطوة:**
1. الحقل الخاص `()` في `pub struct Pending(());` حجمه `0` بايت (`size=0B`) لكنه يمنع الإنشاء الحرفي لقيمة `gate::Pending` من خارج وحدة `gate`.
2. لأن `mod sealed` خاصة داخل `gate`، يستحيل على أي كود خارجي تنفيذ السمة العليا `sealed::Sealed` وبالتالي يعجز عن تنفيذ `gate::ReleaseState` لنوع مزوّر.
3. تقبل الدالة `takes_state::<gate::Pending>()` العلامة المعتمدة وحدها، وسنركّب فوق هذا الختم بوابة النشر الكاملة في المثال العملي التالي.

## مثال عملي: بوابة النشر المحصَّنة بـ `mod sealed` والحقول الخاصة

**المشكلة في جملة:** نريد بوابة نشر لا يمكن فيها الوصول إلى `manifest()` إلا بعد المرور الصريح عبر `approve()`، مع إغلاق كل ثغرات التزوير الخارجي.

**تشبيه حسي واضح:** مثل خزنة بمفتاحين معًا: السمة المختومة (`mod sealed`) تمنع صنع نوع حالة مزوّر، والحقول الخاصة تمنع تجميع `Gate<Approved>` يدويًا من الخارج — وحدود هذا التشبيه أن الحماية تسري على حدود الوحدة `mod`، لذا يبقى الكود داخل `release_gate` نفسه موثوقًا ويُراجع بعناية.

**كود قصير:** نجمع طبقات التحصين الثلاث داخل وحدة `release_gate` مع بوابة الترقية الحصرية `approve(self)`:

```rust
mod release_gate {
    use std::marker::PhantomData as PD;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Pending(());
    pub struct Approved(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Approved {}
    pub struct Gate<S: State>(String, PD<fn() -> S>);
    impl Gate<Pending> { pub fn new(s: &str) -> Self { Self(s.into(), PD) } }
    impl Gate<Pending> { pub fn approve(self) -> Gate<Approved> { Gate(self.0, PD) } }
    impl Gate<Approved> { pub fn manifest(&self) -> String { format!("rel:{}", self.0) } }
}
println!("{}", release_gate::Gate::new("edge-api").approve().manifest()); // rel:edge-api
```

**ما يحدث خطوة خطوة:**
1. لا يستطيع الكود الخارجي بناء `Gate<Approved>` مباشرةً لأن حقول `Gate` خاصة، ولا ابتكار حالة مزوّرة لأن `mod sealed` خاصة.
2. المسار الوحيد المتاح خارج الوحدة هو `Gate::new("edge-api").approve().manifest()` الذي يطبع `rel:edge-api`.

### خطأ قريب (Near-Miss): `mod sealed` والحقول الخاصة ترفض التزوير وقت الترجمة

أولًا، تمنع الوحدة الخاصة `mod sealed` أي كود خارجي من تنفيذ السمة لنوع مزوّر:

```rust
mod release_gate {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Pending(());
    impl sealed::Sealed for Pending {}
    impl State for Pending {}
}
// ❌ محاولة تنفيذ السمة المختومة لنوع خارجي
struct ForgedOverride;
impl release_gate::State for ForgedOverride {}
// خطأ ترجمة E0277: `ForgedOverride: Sealed` غير متحقق!
```

ثانيًا، تمنع الحقول الخاصة بناء `Gate<Approved>` حرفيًا من خارج الوحدة:

```rust
mod release_gate {
    use std::marker::PhantomData as PD;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Approved(());
    impl sealed::Sealed for Approved {}
    pub struct Gate<S: State> { svc: String, _s: PD<fn() -> S> }
}
// ❌ محاولة بناء Gate<Approved> حرفيًا متجاوزًا approve(...)
let _forged = release_gate::Gate::<release_gate::Approved> {
    svc: "prod-db".into(),         // خطأ ترجمة E0451: الحقل خاص!
    _s: std::marker::PhantomData,  // خطأ ترجمة E0451: الحقل خاص!
};
```

**لماذا يفشل؟** `mod sealed` تمنع تزوير السمة (**`E0277`**)، والحقول الخاصة تمنع البناء الحرفي (**`E0451`**)؛ فيبقى المسار الشرعي الوحيد هو `approve(...)`.

---

## 2. الباني المؤمَّن بالأنواع (`Typestate Builder`): فرض الحقول الإلزامية وقت الترجمة

**المشكلة في جملة:** في نمط `Builder` التقليدي، نسيان حقل إلزامي لا يُكتشف إلا وقت التشغيل عند استدعاء `build()`؛ كيف نجعله خطأ ترجمة؟

**تشبيه حسي واضح:** مثل **نموذج طلب إلكتروني لا يظهر فيه زر "إرسال" أصلًا** حتى تملأ خانتَي الاسم ورقم الهاتف؛ فلا توجد فرصة لإرسال نموذج ناقص.

**كود قصير:** تحمل `Unset` صفر بايت، وتحمل `Set<T>(T)` القيمة مباشرةً بلا `Option`، ولا تُعرَّف `build()` إلا على `<Set<String>, Set<u16>>` (وفي الإنتاج نختم `H` و `P` بـ `mod sealed` كما في القسم 1):

```rust
pub struct Unset;
pub struct Set<T>(T);
pub struct Builder<H, P>(H, P);
impl Builder<Unset, Unset> { pub fn new() -> Self { Self(Unset, Unset) } }
impl<P> Builder<Unset, P> {
    pub fn host(self, h: &str) -> Builder<Set<String>, P> { Builder(Set(h.into()), self.1) }
}
impl<H> Builder<H, Unset> {
    pub fn port(self, p: u16) -> Builder<H, Set<u16>> { Builder(self.0, Set(p)) }
}
impl Builder<Set<String>, Set<u16>> {
    pub fn build(self) -> (String, u16) { (self.0.0, self.1.0) }
}
let cfg = Builder::new().port(8443).host("api.internal").build();
assert_eq!(cfg, ("api.internal".to_string(), 8443));
```

**ما يحدث خطوة خطوة:**
1. يبدأ `Builder::new()` بحالة `<Unset, Unset>`، ويمكن استدعاء `.port(8443)` أو `.host("api.internal")` بأي ترتيب لأن كل دالة تعمّم المعامل الآخر (`H` أو `P`).
2. حمل القيمة داخل `Set<T>(T)` يزيل `Option<T>` و `unwrap_or_default()` بالكامل، ويمنع تكرار ضبط الحقل نفسه مرتين لأن الدالة لا تُعرَّف إلا على `Unset`.
3. لا تتوفّر `.build()` إلا على `Builder<Set<String>, Set<u16>>` فتستخرج `("api.internal", 8443)` بأمان، وأي استدعاء لها قبل ضبط الحقلين معًا يُرفض بـ **`E0599`**:

```rust
mod tls {
    pub struct Unset(());
    pub struct Set<T>(T);
    pub struct Builder<H, P>(H, P);
    impl Builder<Unset, Unset> { pub fn new() -> Self { Self(Unset(()), Unset(())) } }
    impl<P> Builder<Unset, P> {
        pub fn host(self, h: &str) -> Builder<Set<String>, P> { Builder(Set(h.into()), self.1) }
    }
    impl Builder<Set<String>, Set<u16>> {
        pub fn build(self) -> (String, u16) { (self.0.0, self.1.0) }
    }
}
// ❌ استدعاء build() قبل ضبط المنفذ (النوع ما يزال <Set<String>, Unset>)
let _cfg = tls::Builder::new().host("api.internal").build(); // خطأ ترجمة E0599!
```

**لماذا يفشل؟** لأن `build()` غير معرّفة إلا على `Builder<Set<String>, Set<u16>>`، وبما أن المنفذ ما زال `Unset` يتوقف المترجم بالخطأ **`E0599`** قبل التشغيل.

---

## 3. تحذيرات أمنية حرجة عند تطبيق `Typestate` و `Newtype` في الإنتاج

**المشكلة في جملة:** حتى أقوى تصميم `Typestate` ينهار في الإنتاج إذا سُرّبت الأسرار بفروق زمن المقارنة (`==`)، أو إذا سُمح بإنشاء قيم غير مفحوصة عبر `Clone` أو فكّ التسلسل المباشر.

**تشبيه حسي واضح:** مثل قصر محصّن ببوابات فولاذية لكن له نافذة خلفية مفتوحة: فحص الأسرار بزمن ثابت يغلق تسريب التوقيت، وتوجيه كل إدخال عبر `TryFrom`/`FromStr` يغلق نافذة البيانات الفاسدة — وحدود هذا التشبيه أن دالة `constant_time_eq` التعليمية للتوضيح فقط وفي الإنتاج نعتمد حزمة `subtle`.

1. **مقارنة الأسرار بزمن ثابت بدل `==`:** مقارنة الرموز بـ `==` تتوقف عند أول بايت مختلف وتسرّب طول البادئة الصحيحة عبر فرق الزمن (`Timing Side-Channel`). في الإنتاج استخدم حزمة **`subtle::ConstantTimeEq`** (انظر [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md) و [`examples/secret-primitives/`](../examples/secret-primitives/src/lib.rs)). المقطع التالي يوضّح مبدأ التراكم البتّي بـ `^` و `|=` مع `black_box`:

```rust
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}
assert!(constant_time_eq(b"s3cr3t", b"s3cr3t") && !constant_time_eq(b"s3cr3t", b"s3cr3x"));
println!("ct_eq_verified=true");
// ct_eq_verified=true
```

**ما يحدث خطوة خطوة:**
1. تفحص الحلقة جميع البايتات دون خروج مبكّر وتجمع أي اختلاف بتّي داخل `diff` عبر `^` و`|=`.
2. يمنع `black_box` المترجم من تحويل الحلقة إلى خروج مبكّر، ثم يتحقق من `diff == 0` في النهاية فقط.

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

ما حجم علامة الحالة `Approved(())` وحجم حالة الباني الفارغة `Unset(())` وحجم `Set<u16>` مقارنةً بـ `u16`؟

```rust
use std::mem::size_of;

mod states {
    pub struct Approved(());
    pub struct Unset(());
    pub struct Set<T>(pub T);
}
println!(
    "approved={} | unset={} | set_u16={} | u16={}",
    size_of::<states::Approved>(), size_of::<states::Unset>(),
    size_of::<states::Set<u16>>(), size_of::<u16>(),
);
```

<details><summary>تحقق من توقعك</summary>

تطبع الشيفرة: `approved=0 | unset=0 | set_u16=2 | u16=2`.
علامتا `Approved(())` و `Unset(())` حجمهما `0` بايت، و `Set<u16>` يحمل `u16` مباشرةً دون غلاف `Option` (`2` بايت فقط بدل `4` بايت).
</details>

## تحدي

ابنِ بانيًا مؤمَّنًا بالأنواع (`Builder<H>`) داخل وحدة `audit_builder` بحالتَي `Unset(())` و `Set<T>(T)` بحيث يقبل `host(&str)` مع رفض المضيف الفارغ بـ `Result`، وتكون دالة `build(self)` متاحة فقط على `Builder<Set<String>>`.

<details><summary>الحل المقترح</summary>

```rust
mod audit_builder {
    pub struct Unset(());
    pub struct Set<T>(T);
    pub struct Builder<H>(H);
    impl Builder<Unset> {
        pub fn new() -> Self { Self(Unset(())) }
        pub fn host(self, h: &str) -> Result<Builder<Set<String>>, &'static str> {
            if h.trim().is_empty() { Err("empty") } else { Ok(Builder(Set(h.into()))) }
        }
    }
    impl Builder<Set<String>> { pub fn build(self) -> String { self.0.0 } }
}
assert_eq!(audit_builder::Builder::new().host("api").unwrap().build(), "api");
```
</details>

---

- **تحصين حدود الرؤية إلزامي:** أبقِ الحقول والمُنشئات خاصة، واجعل علامات الحالة `pub struct State(())`، واغلق سمة الحالة بـ `mod sealed` حتى يستحيل تزوير الحالات خارج الوحدة (`E0277` + `E0451`).
- **الباني المؤمَّن (`Typestate Builder`)** ينقل التحقق من اكتمال الحقول الإلزامية إلى وقت الترجمة (`E0599`) بتكلفة `0` بايت.
- **قواعد الإنتاج الأمنية:** تجنّب `Clone`/`Copy`/`Default` على المقابض الاستهلاكية لمرة واحدة (Affine)، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`؛ وطبّق ذلك عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [Rust API Guidelines — Sealing Traits (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/future-proofing.html#c-sealed)، [Rust Design Patterns — Builder & Typestate](https://rust-unofficial.github.io/patterns/)، [Serde — Container Attributes (`try_from`)](https://serde.rs/container-attrs.html#try_from)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **التالي:** [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](07-collections-complexity-and-hashing.md) | **الدليل:** [دليل المستوى](./README.md)
