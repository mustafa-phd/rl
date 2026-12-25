# 2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة

بدل فحص صحة البيانات وترتيب العمليات وقت التشغيل بعبارات `if` متناثرة، يجمع **`Newtype`** و **`Typestate`** كل ما أتقنته من سمات وتعميم وأنواع مرتبطة في الدروس `2.2`–`2.4` لنقل قواعد النطاق والأمن إلى **نظام الأنواع** بصفر تكلفة زمنية؛ بحيث تصبح الحالات غير الصالحة مستحيلة الترجمة أصلًا.

**خريطة الدرس:** نبدأ بالدالة المساعدة **`bool::then_some`** ثم نمط **`Newtype`** مع **`#[repr(transparent)]`**، ثم نبني لبنات **`Typestate`** خطوةً بخطوة (`mod sealed`، علامات الحالات صفرية الحجم، و`PhantomData<fn() -> State>`) قبل جمعها في **مثال عملي** متكامل، ثم نفكّك خطأ `E0392` وتباين `PhantomData` (وعلاقته بـ `Rc` و`Send`) والانتقالات الأفينية وفخ `#[derive(Debug)]` قبل [الدرس 2.6ب](06b-typestate-hardening-and-type-level-programming.md).

## 1. الدالة `bool::then_some` ونمط `Newtype` بـ `#[repr(transparent)]`

كثيرًا ما نريد تحويل شرط منطقي `bool` مباشرةً إلى `Option<T>`: إذا كان الشرط `true` نُعيد `Some(value)`، وإذا كان `false` نُعيد `None`. توفّر المكتبة القياسية الدالة **`bool::then_some(value)`** لتختصر `if cond { Some(value) } else { None }` في تعبير واحد واضح:

```rust
let ok: Option<u16> = (8080 >= 1024).then_some(8080);
let low: Option<u16> = (80 >= 1024).then_some(80);
println!("ok={ok:?} | low={low:?}");
// ok=Some(8080) | low=None
```

الآن تخيّل أنك تمرّر رقم منفذ `u16` عبر عشر دوال مختلفة؛ بدل تكرار `if port >= 1024` في كل دالة، تغلّف القيمة داخل هيكل صفّي خاص **`struct ValidPort(u16)`** يُنشأ عبر بوابة واحدة (`ValidPort::new`) تتحقق من الشرط مرةً واحدةً فقط (*Parse, don't validate*). وتضمن سمة **`#[repr(transparent)]`** أن الغلاف يطابق تخطيط الذاكرة والـ ABI لـ `u16` بالبايت دون أي عبء إضافي:

```rust
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
struct ValidPort(u16);

impl ValidPort {
    fn new(p: u16) -> Option<Self> { (p >= 1024).then_some(Self(p)) }
    fn get(self) -> u16 { self.0 }
}

assert!(ValidPort::new(80).is_none());
let port = ValidPort::new(8080).unwrap();
println!("valid_port={}", port.get());
// valid_port=8080
```

## 2. لبنات `Typestate` المحصَّن (`mod sealed` و `PhantomData<fn() -> State>`)

ماذا لو لم يكن الشرط على **قيمة** مثل رقم المنفذ، بل على **تسلسل عمليات** — مثل وجوب اعتماد خطة النشر (`Draft` ← `Approved` ← `Archived`) قبل قراءة بيانها؟ لتمثيل آلة حالات تُفحص وقت الترجمة بصفر بايتات إضافية، نركّب ثلاث لبنات داخل وحدة واحدة:

- **السمة المختومة (`mod sealed { pub trait Sealed {} }`):** وحدة خاصة تمنع أي شيفرة خارجية من تنفيذ `DeployState` لنوع حالة مزوّر.
- **علامات الحالات الصفرية (`pub struct Draft(());`):** هياكل بحجم `0` بايت وحقل وحدة خاص `()` يمنع إنشاءها من خارج الوحدة (`E0451`).
- **`PhantomData<fn() -> State>`:** حقل صفري الحجم يربط معامل النوع `State` بالهيكل دون امتلاكه ودون كسر `Send`/`Sync` (تجنّبًا لخطأ `E0392`).

يوضح المخطط التالي كيف يفرض `Typestate` المختوم انتقالًا خطيًا أحادي الاتجاه يستهلك الحالة السابقة بالملكية (`self`) ويمنع القفز أو التزوير وقت الترجمة:

```text
  ReleasePlan::new(svc)        approve(self, code)             archive(self)
  ─────────────────────► ┌───────────────────────┐ ─────────► ┌────────────────────────┐ ────────► ┌────────────────────────┐
                         │ ReleasePlan<Draft>    │            │ ReleasePlan<Approved>  │           │ ReleasePlan<Archived>  │
                         └───────────────────────┘            └────────────────────────┘           └────────────────────────┘
                           ✗ read_manifest() -> E0599           ✓ read_manifest(&self)               ✗ read_manifest() -> E0599
                           ✗ تزوير الحقول    -> E0451           ✗ إعادة approve   -> E0382           ✗ إعادة استخدام   -> E0382
```

تأمّل أولًا كيف تُعرّف العلامة الصفرية والسمة المختومة وحدهما في بضعة أسطر:

```rust
mod sealed { pub trait Sealed {} }
pub trait DeployState: sealed::Sealed {}
pub struct Draft(());
impl sealed::Sealed for Draft {}
impl DeployState for Draft {}

fn assert_state<S: DeployState>() {}
assert_state::<Draft>();
println!("size_of Draft = {}B", std::mem::size_of::<Draft>());
// size_of Draft = 0B
```

## مثال عملي: آلة حالات `ReleasePlan` المحصَّنة بـ `mod sealed`

بعد بناء `ValidPort` وتشريح لبنات `Typestate` على حدة، نجمع الآن الحالات الثلاث (`Draft` → `Approved` → `Archived`) في خطة نشر محصَّنة تمنع استدعاء `read_manifest()` قبل الاعتماد أو بعد الأرشفة:

```rust
mod deployment {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait DeployState: sealed::Sealed {}
    pub struct Draft(());
    pub struct Approved(());
    pub struct Archived(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl sealed::Sealed for Archived {}
    impl DeployState for Draft {}
    impl DeployState for Approved {}
    impl DeployState for Archived {}

    pub struct ReleasePlan<State: DeployState> {
        service: String,
        _state: PhantomData<fn() -> State>,
    }
    impl ReleasePlan<Draft> {
        pub fn new(service: &str) -> Self {
            Self { service: service.into(), _state: PhantomData }
        }
        pub fn approve(self, code: &str) -> Result<ReleasePlan<Approved>, &'static str> {
            // ملاحظة أمنية: `==` للتوضيح فقط؛ في الإنتاج استخدم مقارنة ثابتة الزمن (انظر 2.6ب)
            if code == "release-ok" {
                Ok(ReleasePlan { service: self.service, _state: PhantomData })
            } else { Err("رمز اعتماد غير صالح") }
        }
    }
    impl ReleasePlan<Approved> {
        pub fn read_manifest(&self) -> String {
            format!("خطة نشر معتمدة للخدمة {}", self.service)
        }
        pub fn archive(self) -> ReleasePlan<Archived> {
            ReleasePlan { service: self.service, _state: PhantomData }
        }
    }
}

let plan = deployment::ReleasePlan::new("edge-api").approve("release-ok").unwrap();
println!("{}", plan.read_manifest());
// خطة نشر معتمدة للخدمة edge-api
let _archived = plan.archive(); // يستهلك خطة النشر نهائيًا ويمنع أي read_manifest بعدها
```

- **`mod sealed` و `PhantomData<fn() -> State>`:** يغلقان الحالات الثلاث (`Draft` → `Approved` → `Archived`) بصفر بايت إضافية (وللتحصين الإنتاجي بمخزن هوية `AuthStore` وسجل تدقيق خارجي `AuditSink` راجع [الدرس 2.6ب](06b-typestate-hardening-and-type-level-programming.md) و [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)).
- **استهلاك الحالة القديمة بالملكية (`self`):** تمرير `self` بالقيمة في `approve(self, ...)` و `archive(self)` يُسقط الخطة القديمة فور الانتقال، فيستحيل استخدام `Draft` بعد اعتماده أو استدعاء `read_manifest()` بعد الأرشفة.
- **توقّع قبل القراءة:** ماذا يحدث عند استدعاء `read_manifest()` مباشرةً على `deployment::ReleasePlan::new()` قبل المرور بـ `approve(...)`؟

### خطأ قريب (Near-Miss): استدعاء دالة حالة غير مفعّلة بعد

لأن `read_manifest()` مُعرَّفة حصريًا على `ReleasePlan<Approved>`، فإن محاولة استدعائها على خطة لا تزال في حالة `Draft` تُوقَف فورًا وقت الترجمة:

```rust
mod deployment {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait DeployState: sealed::Sealed {}
    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl DeployState for Draft {}
    impl DeployState for Approved {}

    pub struct ReleasePlan<S: DeployState> { _s: PhantomData<fn() -> S> }
    impl ReleasePlan<Draft> { pub fn new() -> Self { Self { _s: PhantomData } } }
    impl ReleasePlan<Approved> {
        pub fn read_manifest(&self) -> &'static str { "signed-manifest" }
    }
}

// ❌ محاولة استدعاء read_manifest على خطة نشر لم تُعتمد بعد
let raw = deployment::ReleasePlan::new();
println!("{}", raw.read_manifest()); // خطأ ترجمة E0599: الدالة غير موجودة لهذا النوع!
```

**لماذا يفشل؟** الدالة `read_manifest` معرّفة فقط على `ReleasePlan<Approved>`؛ يستحيل نسيان الاعتماد أو تجاوزه في أي مسار كود لأن البرنامج لن يُترجم أصلًا (**`E0599`**).

---

## تفكيك `PhantomData<T>`، الخطأ `E0392`، والتباين (`Variance`)

### 1. لماذا يرفض المترجم معامل النوع غير المستخدم (`E0392`)؟

يحتاج مترجم Rust لمعرفة علاقة كل معامل نوع `State` بالهيكل `ReleasePlan<State>` كي يحدد ثلاث خصائص جوهرية: **التباين (`Variance`)**، وفحص التدمير (**`Drop Check`**)، وتوريث السمات التلقائية (**`Send`/`Sync`**). إذا أعلنت `struct ReleasePlan<State>` دون استخدام `State` في أي حقل، يرفضه المترجم فورًا بالخطأ **`E0392`** لأن أي تخمين خاطئ قد يفتح ثغرة سلامة ذاكرة أو نقلًا غير آمن بين الخيوط:

```rust
// ❌ معامل النوع State غير مستخدم في أي حقل داخل الهيكل
struct BrokenPlan<State> {
    service: String, // خطأ ترجمة E0392: type parameter `State` is never used
}
let _ = BrokenPlan::<()> { service: "edge-api".into() };
```

إضافة الحقل `_state: PhantomData<State>` تخبر المترجم «عامل الهيكل كأنه يحمل علاقة منطقية مع `State`» مع تكلفة **0 بايت** في الذاكرة (**ZST — Zero-Sized Type**).

### 2. اختيار صيغة `PhantomData`: الملكية والتباين (`Variance`) بين `PhantomData<State>` و `PhantomData<fn() -> State>`

ليست كل صيغ `PhantomData` متكافئة أمام المترجم؛ فالصيغة التي تختارها تحدّد **علاقة الملكية وفحص الإسقاط (`Drop Check`)** و **قواعد تباين الأعمار (`Lifetime Variance`)**:

- **`PhantomData<State>`:** تُقنع المترجم بأن هيكلك **يملك** قيمة حقيقية من `State`، فيفعّل فحص الإسقاط (`Drop Check`) عليها، كما يُسرّب قيود `State` إلى الهياكل التي تحويه (بما في ذلك قيود التزامن التي سندرسها في [المستوى 4](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md)).
- **`PhantomData<fn() -> State>`:** تعلن أن `State` مجرد **علامة نوع بلا ملكية** (متغيرة طرديًا — **Covariant**)، أي أن العمر الأطول (`'static`) يمكن تقليصه بأمان إلى عمر أقصر (`'a`) دون ادّعاء ملكية قيمة أو تفعيل `Drop Check`.
- **`PhantomData<fn(State) -> State>`:** علامة نوع **ثابتة التباين (`Invariant`)** بلا ملكية؛ تمنع المترجم تمامًا من تقليص أو توسيع أي عمر داخل `State` حتى عندما يتطابق اسما النوعين!

| الصيغة | الدلالة للمترجم | التباين (`Variance`) | متى تختارها؟ |
| --- | --- | --- | --- |
| `PhantomData<State>` | الهيكل **يملك** قيمة من `State` (يفعّل Drop Check) | متغير طرديًا (Covariant) | فقط عند تمثيل ملكية فعلية لقيمة `State` |
| `PhantomData<fn() -> State>` | علامة نوع **فقط** بلا ملكية (دالة تُعيد `State`) | متغير طرديًا (Covariant) | الخيار الافتراضي المثالي لـ `Typestate` |
| `PhantomData<fn(State) -> State>` | علامة نوع **ثابتة التباين** بلا ملكية | ثابت التباين (Invariant) | عندما يجب منع أي تحويل ضمني للأعمار في `State` |

### خطأ قريب: تمرير علامة ثابتة التباين (`Invariant`) حيث يُتوقَّع تقليص العمر

عندما تحمل علامة النوع عمرًا (`&'a str`) داخل `PhantomData<fn(Tag) -> Tag>`، يرفض المترجم تقليص `'static` إلى عمر محلي `'a` لأن العلامة **ثابتة التباين**:

```rust
use std::marker::PhantomData;

struct InvariantPlan<Tag> {
    service: String,
    _tag: PhantomData<fn(Tag) -> Tag>,
}

fn accept_short<'a>(_plan: InvariantPlan<&'a str>, _local: &'a str) {}

let long_lived: InvariantPlan<&'static str> = InvariantPlan {
    service: "edge-api".into(),
    _tag: PhantomData,
};
let local = String::from("staging");
// ❌ العلامة ثابتة التباين (Invariant): يرفض المترجم تقليص &'static str إلى &'a str
accept_short(long_lived, &local); // خطأ ترجمة E0597: `local` does not live long enough
```

**الإصلاح النظيف:** استخدام **`PhantomData<fn() -> Tag>`** يجعل العلامة **متغيرة طرديًا (`Covariant`)** وبلا ادّعاء ملكية، فيقبل المترجم تقليص `'static` إلى العمر المحلي `'a` بأمان تام:

```rust
use std::marker::PhantomData;

struct CovariantPlan<Tag> {
    service: String,
    _tag: PhantomData<fn() -> Tag>,
}

fn accept_short<'a>(plan: CovariantPlan<&'a str>, local: &'a str) -> String {
    format!("{}@{local}", plan.service)
}

let long_lived: CovariantPlan<&'static str> = CovariantPlan {
    service: "edge-api".into(),
    _tag: PhantomData,
};
let local = String::from("staging");
let summary = accept_short(long_lived, &local);
assert_eq!(summary, "edge-api@staging");
println!("covariant plan={summary}");
// covariant plan=edge-api@staging
```

---

## ضمان التخطيط الثنائي للـ `Newtype` عبر `#[repr(transparent)]`

بشكل افتراضي (`#[repr(Rust)]`)، **لا يضمن المترجم** أن هيكل `struct UserId(u64);` يمتلك نفس اتفاقية الاستدعاء (ABI) أو نفس التخطيط في الذاكرة لـ `u64` عند حدود FFI أو التحويلات منخفضة المستوى، حتى لو تطابق `size_of` اليوم.

إضافة **`#[repr(transparent)]`** على هيكل يحوي **حقلًا واحدًا غير صفري الحجم** (مع أي عدد من الحقول صفرية الحجم مثل `PhantomData`) تمنح ضمانًا رسميًا من المترجم بأن التمثيل والـ ABI **متطابقان 100%** مع الحقل الداخلي — فتُمرَّر القيمة في نفس سجل المعالج كـ `u16` خام:

```text
#[repr(transparent)] struct TaggedPort<Tag> { raw: u16, _tag: PhantomData<fn() -> Tag> }

تخطيط الذاكرة والـ ABI:
┌───────────────┐
│   raw: u16    │  ← 2 بايت، محاذاة 2، نفس سجل المعالج لـ u16 تمامًا
└───────────────┘    (_tag: 0 بايت، يُزال كليًا)
```

يثبت المثال التالي تطابق الحجم والمحاذاة عمليًا لـ `TaggedPort<Tls>` مع `u16` تحت `#[repr(transparent)]`:

```rust
use std::marker::PhantomData;
use std::mem::{align_of, size_of};

struct Tls;

#[repr(transparent)]
struct TaggedPort<Tag> { raw: u16, _tag: PhantomData<fn() -> Tag> }

impl<Tag> TaggedPort<Tag> {
    fn new(raw: u16) -> Self { Self { raw, _tag: PhantomData } }
    fn raw(&self) -> u16 { self.raw }
}

let p = TaggedPort::<Tls>::new(443);
assert_eq!(size_of::<TaggedPort<Tls>>(), size_of::<u16>());
assert_eq!(align_of::<TaggedPort<Tls>>(), align_of::<u16>());
println!("tls_port={} ({}B)", p.raw(), size_of::<TaggedPort<Tls>>());
// tls_port=443 (2B)
```

---

## الانتقالات الأفينية (`Affine Transitions`) وفخ `#[derive(Debug)]`

### 1. آلة حالة أفينية: منع إعادة استخدام الحالة القديمة

لأن نظام الملكية في Rust **أفيني (`Affine Type System`)** — أي تُستهلك كل قيمة غير `Copy` **مرة واحدة على الأكثر** — فإن توقيع دالة الانتقال `fn upgrade(self) -> Conn<Auth>` يستهلك `Conn<Unauth>` بالملكية (`self`). بمجرد حدوث الانتقال، يموت المقبض القديم ساكنًا ويستحيل إعادة تشغيل الانتقال (**`Replay / Use-After-Transition`**)، فيُسقط المترجم أي محاولة ثانية بالخطأ **`E0382`**:

```rust
mod conn {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait ConnState: sealed::Sealed {}
    pub struct Unauth(());
    pub struct Auth(());
    impl sealed::Sealed for Unauth {}
    impl sealed::Sealed for Auth {}
    impl ConnState for Unauth {}
    impl ConnState for Auth {}

    pub struct Conn<S: ConnState> { id: u32, _s: PhantomData<fn() -> S> }
    impl Conn<Unauth> {
        pub fn new(id: u32) -> Self { Self { id, _s: PhantomData } }
        pub fn upgrade(self) -> Conn<Auth> { Conn { id: self.id, _s: PhantomData } }
    }
}

// ❌ محاولة استخدام الحالة القديمة بعد استهلاكها في الانتقال
let c = conn::Conn::new(1);
let _upgraded = c.upgrade();
let _replay = c.upgrade(); // خطأ ترجمة E0382: use of moved value: `c`
```

### 2. فخ `#[derive(Debug)]` الزائف على هياكل `Typestate`

تقع كثير من المشاريع في فخ دقيق عند كتابة `#[derive(Debug)]` على `Pipeline<State>`: يولّد ماكرو الاشتقاق تلقائيًا قيدًا زائفًا **`impl<State: Debug> Debug for Pipeline<State>`** رغم أن الحقل `_state: PhantomData<fn() -> State>` صفري الحجم ولا يطبع أي قيمة وقت التشغيل! والنتيجة أن أي علامة حالة لا تطبّق `Debug` تعجز عن طباعة `Pipeline<State>`، بل وقد يطبع `#[derive(Debug)]` حقولًا حساسة في السجلات.

**الحل الصحيح:** نفّذ `std::fmt::Debug` **يدويًا** بدون اشتراط `State: Debug` مع استخدام `finish_non_exhaustive()` لحجب الحقول السرية أو المخفية:

```rust
mod pipeline {
    use std::fmt;
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait PipeState: sealed::Sealed {}
    pub struct Live(()); // لا يطبّق Debug عمدًا!
    impl sealed::Sealed for Live {}
    impl PipeState for Live {}

    pub struct Pipeline<S: PipeState> { service: String, _state: PhantomData<fn() -> S> }
    impl Pipeline<Live> {
        pub fn new(service: &str) -> Self {
            Self { service: service.into(), _state: PhantomData }
        }
    }
    impl<S: PipeState> fmt::Debug for Pipeline<S> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Pipeline").field("service", &self.service).finish_non_exhaustive()
        }
    }
}

let p = pipeline::Pipeline::new("edge-api");
println!("{p:?}");
// Pipeline { service: "edge-api", .. }
```

---

## مقارنة: التحقق وقت التشغيل مقابل `Newtype` / `Typestate`

| المعيار | حقول خام + `if is_auth` | `Newtype` + `Typestate` |
| --- | --- | --- |
| وقت اكتشاف الخطأ | وقت التشغيل (وقد يُنسى في فرع نادر) | **وقت الترجمة (حتمي 100%)** |
| التكلفة في الذاكرة/المعالج | فحوصات متكررة + حقل `bool` | **صفر بايت وصفر تعليمات إضافية** (`PhantomData` = ZST) |
| ضمان الـ ABI مع FFI | غير مضمون في `#[repr(Rust)]` | **مضمون 100%** مع `#[repr(transparent)]` |
| منع إعادة استخدام الحالة القديمة | يتطلب أعلامًا إضافية وفحوصات | **حتمي أفينيًا** باستهلاك `self` (`E0382`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة "حلّل ولا تتحقق فقط" (`Parse, don't validate`):** أنشئ `ValidPort` مرة واحدة عند مدخل النظام؛ بعدها كل دالة تضمن صحته رياضيًا دون تكرار `if`. وبدمج **`PhantomData<fn() -> State>`** مع استهلاك `self` يفرض المترجم تسلسل الانتقالات بصفر تكلفة ودون تسرّب `!Send`.
- **متى يتوقف؟** عندما تتحدد الحالة **ديناميكيًا وقت التشغيل** (مثل مصفوفة جلسات مختلطة من حالات مختلفة في `Vec`)؛ عندها غلّف حالات `Typestate` داخل `enum` واحد عند الحدود الديناميكية.

## خطأ شائع

> **الخطأ:** استخدام `type UserId = u64;` ظنًا أنه يمنع خلطه مع `OrderId`، أو كتابة `PhantomData<State>` تلقائيًا لكل `Typestate`.
> **التصحيح:** `type` مجرد اسم مستعار (`Type Alias`) مطابق تمامًا لـ `u64`؛ للتمييز الصارم يجب تعريف `#[repr(transparent)] struct UserId(u64);`. ولحالات `Typestate` الوهمية فضّل `PhantomData<fn() -> State>` حتى لا يسرّب نوع الحالة `!Send`/`!Sync` إلى هيكلك.

## توقّع النتيجة

ما حجم `ReleasePlan<Approved>` مقارنة بحجم `String` وحده؟

```rust
use std::mem::size_of_val;

mod deployment {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait DeployState: sealed::Sealed {}
    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl DeployState for Draft {}
    impl DeployState for Approved {}

    pub struct ReleasePlan<S: DeployState> { service: String, _s: PhantomData<fn() -> S> }
    impl ReleasePlan<Draft> {
        pub fn new(service: &str) -> Self { Self { service: service.into(), _s: PhantomData } }
        pub fn approve(self, code: &str) -> Result<ReleasePlan<Approved>, &'static str> {
            if code == "release-ok" { Ok(ReleasePlan { service: self.service, _s: PhantomData }) } else { Err("bad") }
        }
    }
    impl ReleasePlan<Approved> {
        pub fn service_name(&self) -> &String { &self.service }
    }
}

let plan = deployment::ReleasePlan::new("edge-api").approve("release-ok").unwrap();
println!("String={} | ReleasePlan={}", size_of_val(plan.service_name()), size_of_val(&plan));
```

<details><summary>تحقق من توقعك</summary>

الحجمان **متطابقان تمامًا** (`24` بايت على معمارية 64 بت). لأن `PhantomData<fn() -> S>` نوع صفري الحجم (**ZST — Zero-Sized Type**)، يُزال كليًا بعد فحص الأنواع وقت الترجمة.
</details>

## تحدي

طبّق نمط `Typestate` لبروتوكول ملف بحالتين `Closed` و `Open`: `FileHandle<Closed>` يملك `open(self) -> FileHandle<Open>`، و `FileHandle<Open>` يملك `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`، واختبر دورة فتح → كتابة → إغلاق.

<details><summary>الحل المقترح</summary>

```rust
mod fs_handle {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait FileState: sealed::Sealed {}
    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    impl FileState for Closed {}
    impl FileState for Open {}

    pub struct FileHandle<S: FileState> { buf: String, _state: PhantomData<fn() -> S> }
    impl FileHandle<Closed> {
        pub fn new() -> Self { Self { buf: String::new(), _state: PhantomData } }
        pub fn open(self) -> FileHandle<Open> {
            FileHandle { buf: self.buf, _state: PhantomData }
        }
        pub fn buf(&self) -> &str { &self.buf }
    }
    impl FileHandle<Open> {
        pub fn write(&mut self, msg: &str) { self.buf.push_str(msg); }
        pub fn close(self) -> FileHandle<Closed> {
            FileHandle { buf: self.buf, _state: PhantomData }
        }
    }
}

let mut f = fs_handle::FileHandle::new().open();
f.write("OK");
println!("saved={}", f.close().buf());
// saved=OK
```
</details>

---

- `Newtype` مع `#[repr(transparent)]` و`bool::then_some` يمنع خلط القيم ويضمن تطابق التخطيط والـ ABI مع النوع الداخلي؛ أما `type` فمجرد اسم مستعار لا يحمي شيئًا.
- `PhantomData<fn() -> State>` تحل `E0392` بتكلفة **0 بايت** دون تسرّب `!Send`/`!Sync` أو Drop Check، وتستهلك الانتقالات الأفينية (`self`) الحالة القديمة لمنع إعادة استخدامها (`E0382`).
- نفّذ `fmt::Debug` يدويًا على هياكل `Typestate` لتفادي قيد `State: Debug` الزائف وحجب الحقول الحساسة.
- لتحصين `Typestate` ضد التزوير عبر حدود الحزم وبناء `Typestate Builder`، انتقل إلى [الدرس 2.6ب](06b-typestate-hardening-and-type-level-programming.md)، ثم طبّقها عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rustonomicon — PhantomData & Subtyping](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rust Reference — Type Layout (`repr(transparent)`)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.5 المكررات والدوال المغلقة](05-iterators-and-closures.md) | **التالي:** [2.6ب تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع](06b-typestate-hardening-and-type-level-programming.md) | **الدليل:** [دليل المستوى](./README.md)
