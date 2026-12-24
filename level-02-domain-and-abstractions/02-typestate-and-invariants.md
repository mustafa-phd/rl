# 2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة

بدل فحص صحة البيانات وترتيب العمليات وقت التشغيل بعبارات `if` متناثرة، ينقل **`Newtype`** و **`Typestate`** قواعد النطاق والأمن إلى **نظام الأنواع** بصفر تكلفة زمنية؛ بحيث تصبح الحالات غير الصالحة مستحيلة الترجمة أصلًا.

**خريطة الدرس:** نبدأ من الصفر بنمط `Newtype` و `#[repr(transparent)]` في مثال مصغّر، ثم نشرح لبنات `Typestate` المحصَّن (`mod sealed` و `PhantomData<fn() -> State>`) قبل جمعها في **مثال عملي** متكامل، ثم نفكّك خطأ `E0392` والانتقالات الأفينية وفخ `#[derive(Debug)]` قبل [الدرس 2.2ب](02b-typestate-hardening-and-type-level-programming.md).

## نمط `Newtype` و `#[repr(transparent)]`: التحقق عند نقطة الإنشاء الوحيدة

بدل تمرير `u16` خام وفحص `port >= 1024` في كل دالة، تغلّف Rust القيمة داخل هيكل صفّي خاص **`struct ValidPort(u16)`** يُنشأ عبر بوابة واحدة (`ValidPort::new`) تتحقق من الشرط مرةً واحدةً فقط (*Parse, don't validate*). وتضمن سمة **`#[repr(transparent)]`** أن الغلاف يطابق تخطيط الذاكرة والـ ABI لـ `u16` بالبايت دون أي عبء إضافي:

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
assert_eq!(port.get(), 8080);
```

## لبنات `Typestate` المحصَّن (`mod sealed` و `PhantomData<fn() -> State>`)

لتمثيل آلة حالات تُفحص وقت الترجمة (مثل `Draft` ← `Approved` ← `Archived`) بصفر بايتات إضافية، نركّب ثلاث لبنات داخل وحدة واحدة:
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

## مثال عملي: دمج `ValidPort` وآلة حالات `ReleasePlan` المحصَّنة

بعد بناء `Newtype` وتشريح لبنات `Typestate`، نجمعهما هنا في خطة نشر محصَّنة تمنع استدعاء `read_manifest()` قبل الاعتماد أو بعد الأرشفة:

```rust
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
struct ValidPort(u16);
impl ValidPort {
    fn new(p: u16) -> Option<Self> { (p >= 1024).then_some(Self(p)) }
    fn get(self) -> u16 { self.0 }
}

mod deployment {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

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

        pub fn approve(self, signoff_code: &str) -> Result<ReleasePlan<Approved>, &'static str> {
            // ملاحظة أمنية: `==` هنا للتوضيح التعليمي فقط؛ في الإنتاج استخدم مخزن اعتماد ومقارنة ثابتة الزمن (انظر 2.2ب)
            if signoff_code == "release-ok" {
                Ok(ReleasePlan { service: self.service, _state: PhantomData })
            } else {
                Err("رمز اعتماد غير صالح")
            }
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

fn main() {
    let port = ValidPort::new(8080).unwrap();
    let plan = deployment::ReleasePlan::new("edge-api").approve("release-ok").unwrap();
    println!("port={} | {}", port.get(), plan.read_manifest());
    // port=8080 | خطة نشر معتمدة للخدمة edge-api
    let _archived = plan.archive(); // يستهلك خطة النشر نهائيًا ويمنع أي read_manifest بعدها
}
```

- **`mod sealed` و `PhantomData<fn() -> State>`:** يغلقان الحالات الثلاث (`Draft` → `Approved` → `Archived`) بصفر بايت إضافية (وللتحصين الإنتاجي بمخزن هوية `AuthStore` وسجل تدقيق خارجي `AuditSink` راجع [الدرس 2.2ب](02b-typestate-hardening-and-type-level-programming.md) و [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)).
- **استهلاك الحالة القديمة بالملكية (`self`):** تمرير `self` بالقيمة في `approve(self, ...)` و `archive(self)` يُسقط الخطة القديمة فور الانتقال، فيستحيل استخدام `Draft` بعد اعتماده أو استدعاء `read_manifest()` بعد الأرشفة.
- **توقّع قبل القراءة:** ماذا يحدث عند استدعاء `read_manifest()` مباشرةً على `deployment::ReleasePlan::new()` قبل المرور بـ `approve(...)`؟

### خطأ قريب (Near-Miss)

```rust
mod deployment {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait DeployState: sealed::Sealed {}

    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl DeployState for Draft {}
    impl DeployState for Approved {}

    pub struct ReleasePlan<S: DeployState> {
        _s: PhantomData<fn() -> S>,
    }

    impl ReleasePlan<Draft> {
        pub fn new() -> Self {
            Self { _s: PhantomData }
        }
    }

    impl ReleasePlan<Approved> {
        pub fn read_manifest(&self) -> &'static str {
            "signed-release-manifest"
        }
    }
}

// ❌ محاولة استدعاء read_manifest على خطة نشر لم تُعتمد بعد
fn main() {
    let raw = deployment::ReleasePlan::new();
    println!("{}", raw.read_manifest()); // خطأ ترجمة E0599: الدالة غير موجودة لهذا النوع!
}
```

**لماذا يفشل؟** الدالة `read_manifest` معرّفة فقط على `ReleasePlan<Approved>`؛ يستحيل نسيان الاعتماد أو تجاوزه في أي مسار كود لأن البرنامج لن يُترجم أصلًا (**`E0599`**).

---

## تفكيك `PhantomData<T>`، الخطأ `E0392`، والتباين (`Variance`)

### 1. لماذا يرفض المترجم معامل النوع غير المستخدم (`E0392`)؟

يحتاج مترجم Rust لمعرفة علاقة كل معامل نوع `State` بالهيكل `ReleasePlan<State>` كي يحدد ثلاث خصائص جوهرية: **التباين (Variance)**، وفحص التدمير (**Drop Check**)، وتوريث السمات التلقائية (**`Send`/`Sync`**). إذا أعلنت `struct ReleasePlan<State>` دون استخدام `State` في أي حقل، يرفضه المترجم فورًا بالخطأ **`E0392`**:
- لا يستنتج المترجم هذه الخصائص افتراضيًا لأن أي تخمين خاطئ قد يفتح ثغرة سلامة ذاكرة في أعمار المراجع (`Variance`) أو نقلًا غير آمن بين الخيوط (`Send`/`Sync`).

```rust
// ❌ معامل النوع State غير مستخدم في أي حقل داخل الهيكل
struct BrokenPlan<State> {
    service: String, // خطأ ترجمة E0392: type parameter `State` is never used
}
let _ = BrokenPlan::<()> { service: "edge-api".into() };
```

إضافة الحقل `_state: PhantomData<State>` تخبر المترجم «عامل الهيكل كأنه يحمل علاقة منطقية مع `State`» مع تكلفة **0 بايت** في الذاكرة (**ZST — Zero-Sized Type**).

### 2. فخ تسرّب السمات التلقائية: `PhantomData<State>` مقابل `PhantomData<fn() -> State>`

ليست كل صيغ `PhantomData` متكافئة؛ اختيار الصيغة الخاطئة قد يكسر قابلية استخدام نوعك عبر الخيوط:

| الصيغة | الدلالة للمترجم | التباين (`Variance`) | هل يسرّب `!Send` / `!Sync` من `State`؟ |
| --- | --- | --- | --- |
| `PhantomData<State>` | الهيكل **يملك** قيمة من `State` (يفعّل Drop Check) | متغير طرديًا (Covariant) | **نعم** — إذا كان `State` غير `Send` يصبح الهيكل كله `!Send` |
| `PhantomData<fn() -> State>` | علامة نوع **فقط** بلا ملكية (دالة تُعيد `State`) | متغير طرديًا (Covariant) | **لا** — مؤشر الدالة `Send + Sync` دائمًا، مثالي لـ `Typestate` |
| `PhantomData<fn(State) -> State>` | علامة نوع **ثابتة التباين** بلا ملكية | ثابت التباين (Invariant) | **لا** — يمنع أي تحويل ضمني للأعمار في `State` |

### خطأ قريب: تسرّب `!Send` بسبب `PhantomData<State>`

```rust
// typestate-lint: allow (intentional !Send variance demo)
use std::marker::PhantomData;
use std::rc::Rc;

struct ThreadPinned(Rc<u8>); // Rc غير آمن للنقل بين الخيوط (!Send)
struct LeakyPlan<State> {
    service: String,
    _state: PhantomData<State>, // يعامل الهيكل كأنه يملك State فعليًا!
}
fn assert_send<T: Send>(_: &T) {}

// ❌ تسرّب !Send من العلامة الوهمية إلى خطة النشر رغم أن الحقل الوحيد هو String
let p: LeakyPlan<ThreadPinned> = LeakyPlan { service: "edge-api".into(), _state: PhantomData };
assert_send(&p); // خطأ ترجمة E0277: `Rc<u8>` cannot be sent between threads safely
```

**الإصلاح النظيف:** استبدال `PhantomData<State>` بـ **`PhantomData<fn() -> State>`** يجعل `State` **متغيرًا طرديًا (`Covariant`)** مع فصل العلامة تمامًا عن الملكية وفحص `Drop` وتسرّب السمات التلقائية (`Send`/`Sync`):
- **سبب الفشل في `LeakyPlan`:** الصيغة `PhantomData<State>` تعلن ملكية منطقية لـ `ThreadPinned(Rc<u8>)` فيُورّث `!Send` ويُفعّل فحص `Drop` رغم أن `State` لا يُخزَّن فعليًا.
- **سبب النجاح في `SafePlan`:** مؤشر الدالة `fn() -> State` يحقق `Send + Sync` دائمًا بغض النظر عن `State`، فيعزل خصائص التزامن لـ `SafePlan` عن علامة الحالة.

```rust
use std::marker::PhantomData;
use std::rc::Rc;

struct ThreadPinned(Rc<u8>);
struct SafePlan<State> {
    service: String,
    _state: PhantomData<fn() -> State>, // لا ملكية -> لا تسرّب لـ !Send
}
fn assert_send<T: Send>(_: &T) {}

let p: SafePlan<ThreadPinned> = SafePlan { service: "edge-api".into(), _state: PhantomData };
assert_send(&p); // ينجح! لأن fn() -> ThreadPinned يحقق Send + Sync دائمًا
let pinned = ThreadPinned(Rc::new(1));
println!("safe send plan for {} (pinned={})", p.service, pinned.0);
// safe send plan for edge-api (pinned=1)
```

---

## ضمان التخطيط الثنائي للـ `Newtype` عبر `#[repr(transparent)]`

بشكل افتراضي (`#[repr(Rust)]`)، **لا يضمن المترجم** أن هيكل `struct UserId(u64);` يمتلك نفس اتفاقية الاستدعاء (ABI) أو نفس التخطيط في الذاكرة لـ `u64` عند حدود FFI أو التحويلات منخفضة المستوى، حتى لو تطابق `size_of` اليوم.

إضافة **`#[repr(transparent)]`** على هيكل يحوي **حقلًا واحدًا غير صفري الحجم** (مع أي عدد من الحقول صفرية الحجم مثل `PhantomData`) تمنح ضمانًا رسميًا من المترجم بأن التمثيل والـ ABI **متطابقان 100%** مع الحقل الداخلي:
- تحقّق التطابق عبر `size_of` و`align_of` وحده لا يكفي عند حدود `extern "C"`؛ وحدها `#[repr(transparent)]` تُلزم المترجم بتمرير القيمة في نفس سجل المعالج كـ `u16` خام.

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
struct TaggedPort<Tag> {
    raw: u16,
    _tag: PhantomData<fn() -> Tag>,
}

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

لأن نظام الملكية في Rust **أفيني (Affine Type System)** — أي تُستهلك كل قيمة غير `Copy` **مرة واحدة على الأكثر** — فإن توقيع دالة الانتقال `fn upgrade(self) -> Conn<Auth>` يستهلك `Conn<Unauth>` بالملكية (`self`). بمجرد حدوث الانتقال، يموت المقبض القديم ساكنًا ويستحيل إعادة تشغيل الانتقال (**Replay / Use-After-Transition**):
- استهلاك `self` بالملكية يغني عن أعلام حالة وقت التشغيل (مثل `already_upgraded: bool`) ويمنع تسرّب المقبض القديم عبر استدعاءين متتاليين.
- **نقطة الفشل المستهدفة:** أي محاولة ثانية لاستدعاء `c.upgrade()` بعد الانتقال الأول يُسقطها المترجم فورًا بالخطأ `E0382` (`use of moved value`).

```rust
mod conn {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait ConnState: sealed::Sealed {}

    pub struct Unauth(());
    pub struct Auth(());
    impl sealed::Sealed for Unauth {}
    impl sealed::Sealed for Auth {}
    impl ConnState for Unauth {}
    impl ConnState for Auth {}

    pub struct Conn<S: ConnState> {
        id: u32,
        _s: PhantomData<fn() -> S>,
    }

    impl Conn<Unauth> {
        pub fn new(id: u32) -> Self {
            Self { id, _s: PhantomData }
        }

        pub fn upgrade(self) -> Conn<Auth> {
            Conn { id: self.id, _s: PhantomData }
        }
    }
}

// ❌ محاولة استخدام الحالة القديمة بعد استهلاكها في الانتقال
fn main() {
    let c = conn::Conn::new(1);
    let _upgraded = c.upgrade();
    let _replay = c.upgrade(); // خطأ ترجمة E0382: use of moved value: `c`
}
```

### 2. فخ `#[derive(Debug)]` الزائف على هياكل `Typestate`

تقع كثير من المشاريع في فخ دقيق عند كتابة `#[derive(Debug)]` على `Pipeline<State>`: يولّد ماكرو الاشتقاق تلقائيًا قيدًا زائفًا **`impl<State: Debug> Debug for Pipeline<State>`** رغم أن الحقل `_state: PhantomData<fn() -> State>` صفري الحجم ولا يطبع أي قيمة وقت التشغيل! والنتيجة أن أي علامة حالة لا تطبّق `Debug` تعجز عن طباعة `Pipeline<State>`، بل وقد يطبع `#[derive(Debug)]` حقولًا حساسة (مثل مفاتيح التوقيع) في السجلات.

**الحل الصحيح:** نفّذ `std::fmt::Debug` **يدويًا** بدون اشتراط `State: Debug` (مع حجب الحقول السرية إن وُجدت):
- استخدام `finish_non_exhaustive()` يوضّح صراحةً وجود حقول مخفية دون تسريب أي أسرار أو رموز تشغيل إلى سجلات الأعطال و`tracing`.

```rust
mod pipeline {
    use std::fmt;
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait PipeState: sealed::Sealed {}
    pub struct Live(()); // لا يطبّق Debug عمدًا!
    impl sealed::Sealed for Live {}
    impl PipeState for Live {}

    pub struct Pipeline<S: PipeState> {
        service: String,
        _state: PhantomData<fn() -> S>,
    }

    impl Pipeline<Live> {
        pub fn new(service: &str) -> Self {
            Self { service: service.into(), _state: PhantomData }
        }
    }

    // تطبيق يدوي لـ Debug لا يفرض قيد `S: Debug` الزائف
    impl<S: PipeState> fmt::Debug for Pipeline<S> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Pipeline").field("service", &self.service).finish_non_exhaustive()
        }
    }
}

fn main() {
    let p = pipeline::Pipeline::new("edge-api");
    println!("{p:?}");
    // Pipeline { service: "edge-api", .. }
}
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

    mod sealed {
        pub trait Sealed {}
    }

    pub trait DeployState: sealed::Sealed {}

    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    impl DeployState for Draft {}
    impl DeployState for Approved {}

    pub struct ReleasePlan<S: DeployState> {
        service: String,
        _s: PhantomData<fn() -> S>,
    }

    impl ReleasePlan<Draft> {
        pub fn new(service: &str) -> Self {
            Self { service: service.into(), _s: PhantomData }
        }

        pub fn approve(self, signoff_code: &str) -> Result<ReleasePlan<Approved>, &'static str> {
            if signoff_code == "release-ok" {
                Ok(ReleasePlan { service: self.service, _s: PhantomData })
            } else {
                Err("invalid signoff")
            }
        }
    }

    impl ReleasePlan<Approved> {
        pub fn service_name(&self) -> &String {
            &self.service
        }
    }
}

fn main() {
    let plan = deployment::ReleasePlan::new("edge-api").approve("release-ok").unwrap();
    println!("String={} | ReleasePlan={}", size_of_val(plan.service_name()), size_of_val(&plan));
}
```
<details><summary>تحقق من توقعك</summary>

الحجمان **متطابقان تمامًا** (`24` بايت على معمارية 64 بت). لأن `PhantomData<fn() -> S>` نوع صفري الحجم (**ZST — Zero-Sized Type**)، يُزال كليًا بعد فحص الأنواع وقت الترجمة.
</details>

## تحدي

طبّق نمط `Typestate` لبروتوكول ملف بحالتين `Closed` و `Open`: `FileHandle<Closed>` يملك `open(self) -> FileHandle<Open>`، و `FileHandle<Open>` يملك `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`، واختبر دورة فتح → كتابة → إغلاق في `main`.
<details><summary>الحل المقترح</summary>

```rust
mod fs_handle {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait FileState: sealed::Sealed {}

    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    impl FileState for Closed {}
    impl FileState for Open {}

    pub struct FileHandle<S: FileState> {
        buf: String,
        _state: PhantomData<fn() -> S>,
    }

    impl FileHandle<Closed> {
        pub fn new() -> Self {
            Self { buf: String::new(), _state: PhantomData }
        }

        pub fn open(self) -> FileHandle<Open> {
            FileHandle { buf: self.buf, _state: PhantomData }
        }

        pub fn buf(&self) -> &str {
            &self.buf
        }
    }

    impl FileHandle<Open> {
        pub fn write(&mut self, msg: &str) {
            self.buf.push_str(msg);
        }

        pub fn close(self) -> FileHandle<Closed> {
            FileHandle { buf: self.buf, _state: PhantomData }
        }
    }
}

fn main() {
    let mut f = fs_handle::FileHandle::new().open();
    f.write("OK");
    println!("saved={}", f.close().buf());
    // saved=OK
}
```
</details>

---

- `Newtype` مع `#[repr(transparent)]` يمنع خلط القيم ويضمن تطابق التخطيط والـ ABI مع النوع الداخلي؛ أما `type` فمجرد اسم مستعار لا يحمي شيئًا.
- `PhantomData<fn() -> State>` تحل `E0392` بتكلفة **0 بايت** دون تسرّب `!Send`/`!Sync` أو Drop Check، وتستهلك الانتقالات الأفينية (`self`) الحالة القديمة لمنع إعادة استخدامها (`E0382`).
- نفّذ `fmt::Debug` يدويًا على هياكل `Typestate` لتفادي قيد `State: Debug` الزائف وحجب الحقول الحساسة.
- لتحصين `Typestate` ضد التزوير عبر حدود الحزم وبناء `Typestate Builder` ودمج `const generics`، انتقل إلى [الدرس 2.2ب](02b-typestate-hardening-and-type-level-programming.md)، ثم طبّقها عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rustonomicon — PhantomData & Subtyping](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rust Reference — Type Layout (`repr(transparent)`)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](01-structs-enums-and-adts.md) | **التالي:** [2.2ب تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع](02b-typestate-hardening-and-type-level-programming.md) | **الدليل:** [دليل المستوى](./README.md)
