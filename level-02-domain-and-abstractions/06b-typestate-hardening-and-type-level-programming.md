# 2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع

بناء `Typestate` وحده لا يكفي إذا بقيت السمة مفتوحةً للتنفيذ الخارجي أو بقيت الحقول قابلةً للتزوير! في هذا الدرس نطبّق **السمات المختومة (`Sealed Traits`) عبر `mod sealed`**، ثم نبني **الباني المؤمَّن بالأنواع (`Typestate Builder`)** الذي يرفض نسيان الحقول الإلزامية وقت الترجمة، ونراجع التحذيرات الأمنية الأساسية للإنتاج.

**خريطة الدرس:** نبدأ بإغلاق سمات الحالة عبر **`mod sealed`** وعلامات `0` بايت، ثم **مثال عملي** لبوابة نشر مختومة مع خطأ قريب (`E0277`)، ثم نبني **`Typestate Builder`** مختومًا مع خطأ قريب (`E0599`)، ونختم بتحذيرات الإنتاج (`constant_time_eq`، `TryFrom`/`FromStr`، ومنع `Clone`/`Deserialize` غير المحروس) والمفاضلة مع آلة الحالات المحدودة (`enum` **FSM** — *Finite State Machine*).

## 1. السمات المختومة (`Sealed Traits`) عبر `mod sealed` وعلامات `0` بايت

**المشكلة في جملة:** لو تركتَ `pub trait ReleaseState {}` مفتوحةً، لاستطاع أي طرف خارج وحدتك تعريف `struct Fake; impl ReleaseState for Fake {}` وتجاوز كل بوابات التحقق؛ فكيف نُغلق السمة نهائيًا؟

**تشبيه حسي واضح:** السمة المختومة مثل **ختم حكومي محفوظ داخل خزنة مغلقة (`mod sealed`)**: يرى الجميع اسم السمة العامة `ReleaseState`، لكن لأن تنفيذها يشترط السمة الخاصة `sealed::Sealed` المحجوبة داخل الوحدة، يستحيل على أي جهة خارجية تزوير حالة جديدة.

**كود قصير:** نغلق `ReleaseState` داخل `mod release` عبر `mod sealed` وعلامة صفرية الحجم بحقل خاص `pub struct Pending(())`:

```rust
mod release {
    mod sealed { pub trait Sealed {} }
    pub trait ReleaseState: sealed::Sealed {}
    pub struct Pending(());
    impl sealed::Sealed for Pending {}
    impl<T: sealed::Sealed> ReleaseState for T {}
}

fn takes_state<S: release::ReleaseState>() {
    println!("size={}B", std::mem::size_of::<S>());
    // size=0B
}
fn main() {
    takes_state::<release::Pending>();
}
```

**ما يحدث خطوة خطوة:**
1. تحجب `mod sealed` السمة الفائقة `sealed::Sealed` داخل `mod release`، فلا يمكن تنفيذ `ReleaseState` إلا للأنواع المعتمدة داخل الوحدة.
2. العلامة `pub struct Pending(());` حجمها `0` بايت (`size=0B`) ويمنع حقلها الخاص إنشاءها من الخارج.

## مثال عملي: بوابة النشر المختومة بـ `mod sealed`

**المشكلة في جملة:** نريد بوابة نشر لا يمكن فيها الوصول إلى `manifest` إلا بعد المرور الصريح عبر `approve`، مع منع تمرير أنواع غير معتمدة أو تزوير الحالة من الخارج.

**تشبيه حسي واضح:** مثل بوابة تدقيق لا تصدر تصريح الإطلاق إلا بعد استلام وثيقة `Pending` واستبدالها بوثيقة `Approved` مختومة داخل الخزنة — وحدود هذا التشبيه أن كل انتقال يجب أن يكون معروفًا وقت الترجمة.

**كود قصير:** نغلق `Gate<S>` داخل وحدة `mod deploy` مع `mod sealed` بحيث لا تتاح `manifest` إلا بعد `approve`:

```rust
mod deploy {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Approved(());
    impl sealed::Sealed for Approved {}
    impl State for Approved {}
    pub struct Gate<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn approve(s: &str) -> Gate<Approved> {
        Gate(s.into(), std::marker::PhantomData)
    }
    pub fn manifest(g: &Gate<Approved>) -> String {
        format!("rel:{}", g.0)
    }
}
println!("ready={}", deploy::manifest(&deploy::approve("edge-api"))); // ready=rel:edge-api
```

**ما يحدث خطوة خطوة:**
1. تُغلق `mod deploy` و `mod sealed` السمة `State` وعلامة `Approved(())` ضد أي تزوير خارجي.
2. تُنتج `approve` بوابة `Gate<Approved>`، فتقبلها `manifest` حصريًا وتعيد `"rel:edge-api"`.

### خطأ قريب (Near-Miss): تمرير نوع غير معتمد لحالة البوابة (`E0277`)

إذا حاول كود خارج `mod deploy` تمرير نوع غير مختوم إلى `Gate<S>`، يوقفه المترجم فورًا بـ **`E0277`**:

```rust
mod deploy {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Pending(());
    impl sealed::Sealed for Pending {}
    impl State for Pending {}
    pub struct Gate<S: State>(std::marker::PhantomData<fn() -> S>);
    pub fn new() -> Gate<Pending> {
        Gate(std::marker::PhantomData)
    }
}
struct ForgedOverride;
let _bad: deploy::Gate<ForgedOverride> = deploy::new();
// ❌ خطأ ترجمة E0277: `ForgedOverride: deploy::State` غير متحقق!
```

**لماذا يفشل؟** القيد `S: State` يرفض `ForgedOverride` وقت الترجمة (**`E0277`**)، وتمنع `mod sealed` تنفيذ `State` له من خارج `mod deploy`.

---

## 2. الباني المؤمَّن بالأنواع (`Typestate Builder`): فرض الحقول الإلزامية وقت الترجمة

**المشكلة في جملة:** في نمط `Builder` التقليدي، نسيان حقل إلزامي لا يُكتشف إلا وقت التشغيل عند استدعاء `build()`؛ نريد أن يرفض المترجم استدعاء `build()` قبل ملء الحقول الإلزامية.

**تشبيه حسي واضح:** مثل **نموذج طلب إلكتروني لا يظهر فيه زر "إرسال" أصلًا** حتى تملأ خانتَي المضيف والمنفذ — وحدود هذا التشبيه أن كل حقل إلزامي إضافي يزيد معاملات النوع في الباني، لذا نقتصر به على الحقول الحرجة أو نجمّع الحقول الاختيارية في هيكل إعدادات فرعي.

**كود قصير:** نغلق سمة الخانة `Slot` داخل `mod cfg` عبر `mod sealed` مع `pub struct Set<T>(T);`، ونبني `Builder<Set<String>>` عبر `host` ثم `build`:

```rust
mod cfg {
    mod sealed { pub trait Sealed {} }
    pub trait Slot: sealed::Sealed {}
    pub struct Set<T>(T);
    impl<T> sealed::Sealed for Set<T> {}
    impl<T> Slot for Set<T> {}
    pub struct Builder<H: Slot>(H);
    pub fn host(h: &str) -> Builder<Set<String>> {
        Builder(Set(h.into()))
    }
    pub fn build(b: Builder<Set<String>>) -> String {
        b.0.0
    }
}
println!("host={}", cfg::build(cfg::host("api.internal"))); // host=api.internal
```

**ما يحدث خطوة خطوة:**
1. تقفل `mod cfg` و `mod sealed` السمة `Slot` على `Set<T>` مع إبقاء حقول `Builder` و `Set` خاصةً.
2. تُنتج `host` بانيًا من النوع `Builder<Set<String>>` دون أي `Option` ثم تستخرج `build` القيمة النهائية.
3. لا تتوفّر `build()` إلا بعد ضبط المضيف والمنفذ معًا، لذا فإن استدعاءها قبل ضبط المنفذ (`Unset(())`) يُرفض فورًا بـ **`E0599`**:

```rust
mod cfg {
    mod sealed { pub trait Sealed {} }
    pub trait Slot: sealed::Sealed {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    impl<T: sealed::Sealed> Slot for T {}
    pub struct Builder<H: Slot, P: Slot>(H, P);
    pub fn with_host(h: &str) -> Builder<Set<String>, Unset> {
        Builder(Set(h.into()), Unset(()))
    }
}
let _cfg = cfg::with_host("api.internal").build(); // ❌ E0599: المنفذ Unset!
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
struct ValidPort(u16);
impl TryFrom<u16> for ValidPort {
    type Error = &'static str;
    fn try_from(p: u16) -> Result<Self, Self::Error> {
        (p >= 1024).then_some(Self(p)).ok_or("port must be >= 1024")
    }
}
impl std::str::FromStr for ValidPort {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.parse::<u16>().map_err(|_| "bad")?)
    }
}
println!("parsed={:?}", "8443".parse::<ValidPort>()); // parsed=Ok(ValidPort(8443))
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
struct Approved;
struct Unset;
struct Set<T>(T);
println!(
    "approved={} | unset={} | set_u16={} | u16={}",
    std::mem::size_of::<Approved>(), std::mem::size_of::<Unset>(),
    std::mem::size_of::<Set<u16>>(), std::mem::size_of::<u16>(),
);
```

<details><summary>تحقق من توقعك</summary>

تطبع الشيفرة: `approved=0 | unset=0 | set_u16=2 | u16=2`.
علامتا `Approved` و `Unset` حجمهما `0` بايت، و `Set<u16>` يحمل `u16` مباشرةً دون غلاف `Option` (`2` بايت فقط بدل `4` بايت).
</details>

## تحدي

ابنِ بانيًا مؤمَّنًا بالأنواع (`Builder<H: Slot>`) داخل `mod cfg` مع `mod sealed` وحالتَي `Unset(())` و `Set<T>(T)` بحيث يقبل `host(&str)` مع رفض المضيف الفارغ بـ `Result`، وتكون دالة `build` متاحة فقط على `Builder<Set<String>>`.

<details><summary>الحل المقترح</summary>

أولًا، نعرّف `mod cfg` مع `mod sealed` وحالتَي `Unset(())` و`Set<T>(T)` ودالة `host` التي تستهلك `Builder<Unset>` وترفض المضيف الفارغ:

```rust,lib
pub mod cfg {
    mod sealed { pub trait Sealed {} }
    pub trait Slot: sealed::Sealed {}
    impl<T: sealed::Sealed> Slot for T {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    pub struct Builder<H: Slot>(H);
    pub fn host(_: Builder<Unset>, h: &str) -> Result<Builder<Set<String>>, &'static str> {
        (!h.trim().is_empty()).then(|| Builder(Set(h.into()))).ok_or("empty")
    }
}
```

**شرح خطوةً بخطوة:**
1. تقفل `mod cfg` و`mod sealed` السمة `Slot` بحالتَي `Unset(())` و`Set<T>(T)` بحيث لا يمكن تزوير حالة خارج الوحدة.
2. تستهلك `host` الحالة `Builder<Unset>` وترفض النص الفارغ عبر `Result` قبل إرجاع `Builder<Set<String>>`.

ثانيًا، نتيح `build` حصريًا على `Builder<Set<String>>` المكتمل:

```rust,lib
pub mod cfg {
    mod sealed { pub trait Sealed {} }
    pub trait Slot: sealed::Sealed {}
    impl<T: sealed::Sealed> Slot for T {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    pub struct Builder<H: Slot>(H);
    pub fn build(b: Builder<Set<String>>) -> String {
        b.0.0
    }
}
```

**شرح خطوةً بخطوة:**
1. لا تقبل `build` إلا `Builder<Set<String>>` بعد تعبئة اسم المضيف وتفكّ القيمة المخزّنة `b.0.0`.
2. أي محاولة لاستدعاء `build` على `Builder<Unset>` يرفضها المترجم فورًا وقت الترجمة.

</details>

---

- **تحصين حدود الرؤية إلزامي:** أبقِ الحقول والمُنشئات خاصة، واجعل علامات الحالة `pub struct State(())`، واغلق سمة الحالة بـ `mod sealed` حتى يستحيل تزوير الحالات خارج الوحدة (`E0277` + `E0451`).
- **الباني المؤمَّن (`Typestate Builder`)** ينقل التحقق من اكتمال الحقول الإلزامية إلى وقت الترجمة (`E0599`) بتكلفة `0` بايت.
- **قواعد الإنتاج الأمنية:** تجنّب `Clone`/`Copy`/`Default` على المقابض الاستهلاكية لمرة واحدة (Affine)، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`؛ وطبّق ذلك عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [Rust API Guidelines — Sealing Traits (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/future-proofing.html#c-sealed)، [Rust Design Patterns — Builder & Typestate](https://rust-unofficial.github.io/patterns/)، [Serde — Container Attributes (`try_from`)](https://serde.rs/container-attrs.html#try_from)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **التالي:** [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](07-collections-complexity-and-hashing.md) | **الدليل:** [دليل المستوى](./README.md)
