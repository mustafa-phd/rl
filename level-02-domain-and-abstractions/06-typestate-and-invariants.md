# 2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة

بدل تكرار شروط `if` لفحص صحة رقم منفذ أو التأكد من اعتماد خطة نشر قبل تنفيذها في كل دالة، يتيح لك نمطا **`Newtype`** و **`Typestate`** نقل هذه القواعد إلى **نظام الأنواع نفسه**؛ فيمنع المترجم الأخطاء قبل تشغيل البرنامج وبصفر تكلفة إضافية في الذاكرة أو الأداء.

**خريطة الدرس:** نبدأ بـ **`bool::then_some`** ونمط **`Newtype`** مع **`#[repr(transparent)]`**، ثم لبنات **`Typestate`** المحصَّن (`mod sealed` و `PhantomData<fn() -> State>`) في **مثال عملي** مع خطأ قريب (`E0599`)، ثم الانتقالات الاستهلاكية لمرة واحدة (`Affine Transitions`)، ونختم بقسم متقدم اختياري حول `E0392` وتباين `PhantomData` وضمان `#[repr(transparent)]` وفخ `#[derive(Debug)]`.

## 1. الدالة `bool::then_some` ونمط `Newtype` بـ `#[repr(transparent)]`

**المشكلة في جملة:** كيف تتحقق من صحة قيمة (مثل منفذ `>= 1024`) مرة واحدة عند مدخل البرنامج دون تكرار `if` في عشر دوال لاحقة؟

**تشبيه حسي واضح:** نمط **`Newtype`** مثل **ختم الجمارك على الجواز**: يُفحص الجواز مرة واحدة عند البوابة (`ValidPort::new`)؛ وبعدها كل موظف يرى الختم يثق بصلاحيته دون إعادة الفحص.

**كود قصير:** تختصر `bool::then_some` تحويل الشرط إلى `Option`، ويغلّف `ValidPort(u16)` المنفذ خلف بوابة تحقق وحيدة:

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

**ما يحدث خطوة خطوة:**
1. تعيد `(p >= 1024).then_some(Self(p))` قيمة `Some` عند تحقق الشرط و `None` عند فشله.
2. ببقاء حقل `u16` خاصًا داخل الوحدة، لا يمكن إنشاء `ValidPort` إلا عبر `new` (*Parse, don't validate*).
3. تضمن سمة **`#[repr(transparent)]`** أن حجم الغلاف وتخطيطه مطابقان تمامًا لـ `u16` دون أي بايت إضافي.

## 2. لبنات `Typestate` المحصَّن (`mod sealed` و `PhantomData<fn() -> State>`)

**المشكلة في جملة:** كيف تمنع استدعاء عملية (مثل قراءة بيان النشر) قبل إتمام خطوة سابقة (مثل الاعتماد) وقت الترجمة لا وقت التشغيل؟

**تشبيه حسي واضح:** فكّر في **`Typestate`** مثل **تذكرة عبور تُستبدَل عند كل بوابة**: عند البوابة الأولى تسلّم تذكرة `Draft` نهائيًا وتستلم تذكرة `Approved`؛ فلا يمكنك دخول قاعة النشر بتذكرة `Draft` ولا إعادة استخدام التذكرة القديمة.

**كود قصير:** نغلق الحالات داخل وحدة خاصة `mod sealed` بعلامات صفرية الحجم (`pub struct Draft(())`):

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

**ما يحدث خطوة خطوة:**
1. الوحدة الخاصة `mod sealed` تمنع أي كود خارجي من تنفيذ `DeployState` لحالة مزوّرة.
2. الحقل الخاص `()` في `pub struct Draft(());` حجمه `0` بايت لكنه يمنع بناء الحالة حرفيًا من خارج الوحدة.
3. نربط معامل النوع `State` بهيكل الخطة عبر حقل صفري الحجم **`PhantomData<fn() -> State>`** في المثال العملي التالي.

```text
  Plan::new(svc)        approve(self, ok)          archive(self)
  ───────────────► [ Plan<Draft> ] ─────────► [ Plan<Approved> ] ──────► [ Plan<Archived> ]
                     ✗ read_manifest E0599      ✓ read_manifest(&self)     ✗ read_manifest E0599
                     ✗ تزوير الحقول  E0451      ✗ إعادة approve E0382      ✗ إعادة استخدام E0382
```

## مثال عملي: آلة حالات `ReleasePlan` المحصَّنة بـ `mod sealed`

**المشكلة في جملة:** الاعتماد على علم `is_approved: bool` يسمح بقراءة بيان النشر قبل الاعتماد عن طريق الخطأ؛ نريد نقل هذا الشرط إلى نظام الأنواع ليمنعه المترجم.

**تشبيه حسي واضح:** مثل تذكرة سفر لا تتحوّل إلى بطاقة صعود إلا عند بوابة التدقيق (`approve`)، حيث تُسحب التذكرة القديمة وتُسلّم الجديدة — وحدود هذا التشبيه أن الانتقال يجب أن يكون معروفًا وقت الترجمة؛ أما الحالات القادمة ديناميكيًا من قاعدة بيانات فتُنمذَج بـ `enum`.

**كود قصير:** نجمع الحالات والانتقال الاستهلاكي (`self`) في خطة نشر تمنع قراءة البيان قبل الاعتماد:

```rust
mod deploy {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    pub struct Plan<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn draft(s: &str) -> Plan<Draft> { Plan(s.into(), Default::default()) }
    impl Plan<Draft> {
        pub fn approve(self) -> Plan<Approved> { Plan(self.0, Default::default()) } }
    impl Plan<Approved> { pub fn manifest(&self) -> String { format!("ok:{}", self.0) } } }
println!("{}", deploy::draft("edge-api").approve().manifest());
// ok:edge-api
```

**ما يحدث خطوة خطوة:**
1. تنشئ `deploy::draft("edge-api")` خطةً في حالة `Draft` بحجم صفر بايت إضافي لعلامة الحالة `std::marker::PhantomData<fn() -> S>`.
2. تستهلك `approve(self)` الحالة القديمة بالملكية وتنتج `Plan<Approved>`، فتصبح `manifest()` متاحةً وتطبع `ok:edge-api`.

### خطأ قريب (Near-Miss): استدعاء دالة حالة غير مفعّلة بعد

لأن `manifest()` مُعرَّفة حصريًا على `Plan<Approved>`، فإن استدعاءها على `Plan<Draft>` يُوقَف فورًا وقت الترجمة:

```rust
mod deploy {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Draft(());
    pub struct Approved(());
    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Approved {}
    pub struct Plan<S: State>(PhantomData<fn() -> S>);
    impl Plan<Draft> { pub fn new() -> Self { Self(PhantomData) } }
    impl Plan<Approved> { pub fn manifest(&self) -> &'static str { "ok" } }
}
let raw = deploy::Plan::new();
println!("{}", raw.manifest()); // ❌ خطأ ترجمة E0599: الدالة غير موجودة لـ Draft!
```

**لماذا يفشل؟** الدالة `manifest` معرّفة فقط على `Plan<Approved>`؛ يستحيل تجاوز الاعتماد لأن البرنامج لن يُترجم أصلًا (**`E0599`**).

---

## 3. الانتقالات الاستهلاكية لمرة واحدة (`Affine Transitions`): منع إعادة استخدام الحالة القديمة

**المشكلة في جملة:** لو ظل المقبض القديم `Conn<Unauth>` صالحًا بعد ترقيته إلى `Conn<Auth>`، لأمكن استدعاء `upgrade()` مرتين أو استخدام اتصال أُغلق بالفعل.

**تشبيه حسي واضح:** مثل تذكرة ورقية تُثقَب وتُسحب عند البوابة فور استخدامها فلا يمكنك إدخالها في الآلة مرةً ثانيةً — وحدود هذا التشبيه أن إضافة `#[derive(Clone)]` على المقبض تعادل تصوير التذكرة وتُبطل هذه الحماية.

**كود قصير:** لأن نظام الملكية في Rust استهلاكي لمرة واحدة (`Affine Type System`)، فإن توقيع `fn upgrade(self) -> Conn<Auth>` يستهلك `Conn<Unauth>` بالملكية، فتسقط أي محاولة إعادة استخدام بـ **`E0382`**:

```rust
mod conn {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Unauth(());
    pub struct Auth(());
    impl sealed::Sealed for Unauth {}
    impl sealed::Sealed for Auth {}
    pub struct Conn<S: State>(u32, PhantomData<fn() -> S>);
    pub fn open(id: u32) -> Conn<Unauth> { Conn(id, PhantomData) }
    impl Conn<Unauth> { pub fn upgrade(self) -> Conn<Auth> { Conn(self.0, PhantomData) } }
}
let c = conn::open(1);
let (_a, _b) = (c.upgrade(), c.upgrade()); // ❌ E0382: use of moved value: `c`
```

**ما يحدث خطوة خطوة:**
1. يستهلك الاستدعاء الأول `c.upgrade()` ملكية `c` بالكامل ويحوّلها إلى `Conn<Auth>`.
2. يرفض المترجم الاستدعاء الثاني `c.upgrade()` فورًا بالخطأ `E0382` لأن القيمة القديمة قد انتقلت ملكيتها.

---

## مقارنة: التحقق وقت التشغيل مقابل `Newtype` / `Typestate`

يُلخّص الجدول التالي الفروق الحاسمة بين التحقق اليدوي وقت التشغيل ونقل القيود إلى نظام الأنواع عبر `Newtype` و`Typestate`:

| المعيار | حقول خام + `if is_auth` | `Newtype` + `Typestate` |
| --- | --- | --- |
| وقت اكتشاف الخطأ | وقت التشغيل (وقد يُنسى في فرع نادر) | **وقت الترجمة (حتمي 100%)** |
| التكلفة في الذاكرة/المعالج | فحوصات متكررة + حقل `bool` | **صفر بايت وصفر تعليمات إضافية** |
| ضمان الواجهة الثنائية (**ABI** — *Application Binary Interface*) مع واجهة الدوال الأجنبية (`FFI`) | غير مضمون في `#[repr(Rust)]` | **مضمون 100%** مع `#[repr(transparent)]` |
| منع إعادة استخدام الحالة القديمة | يتطلب أعلامًا إضافية وفحوصات | **حتمي باستهلاك `self`** (`E0382`) |

---

## قسم متقدم يمكن تخطيه: `E0392`، تباين `PhantomData`، `#[repr(transparent)]`، وفخ `#[derive(Debug)]`

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند بناء مكتبات `Typestate` عامة.

### أ) لماذا نحتاج `PhantomData<fn() -> State>`؟

إذا أعلنت `struct Plan<State>` دون استخدام `State` في أي حقل يرفضه المترجم بـ **`E0392`**. وتفاديًا لادّعاء ملكية قيمة أو تسرّب قيود تزامن غير مقصودة، نفضّل **`PhantomData<fn() -> State>`** (علامة متغيرة طرديًا بلا ملكية، `0` بايت)، بينما نستخدم `PhantomData<fn(State) -> State>` فقط عندما نريد منع تقليص الأعمار (`Invariant`):

```rust
use std::marker::PhantomData;

struct CovariantPlan<Tag> { service: String, _tag: PhantomData<fn() -> Tag> }

fn accept_short<'a>(plan: CovariantPlan<&'a str>, local: &'a str) -> String {
    format!("{}@{local}", plan.service)
}

let long_lived: CovariantPlan<&'static str> = CovariantPlan {
    service: "edge-api".into(), _tag: PhantomData,
};
let local = String::from("staging");
println!("plan={}", accept_short(long_lived, &local));
// plan=edge-api@staging
```

**ما يحدث خطوة خطوة:**
1. يجعل الحقل `PhantomData<fn() -> Tag>` الهيكل `CovariantPlan<Tag>` متغيرًا طرديًا في `Tag` دون أن يدّعي ملكية قيمة منه.
2. يسمح المترجم بتمرير `long_lived` (`&'static str`) مكان `&'a str` مع `&local` قصير العمر فتُطبع `plan=edge-api@staging`.

### ب) ضمان التخطيط الثنائي عبر `#[repr(transparent)]`

إضافة **`#[repr(transparent)]`** على هيكل يحوي حقلًا واحدًا غير صفري الحجم مع `PhantomData` تضمن تطابق الحجم والمحاذاة والـ ABI بالكامل مع الحقل الداخلي:

```rust
use std::marker::PhantomData;
use std::mem::{align_of, size_of};

struct Tls;
#[repr(transparent)]
struct TaggedPort<Tag> { raw: u16, _tag: PhantomData<fn() -> Tag> }

let p = TaggedPort::<Tls> { raw: 443, _tag: PhantomData };
assert_eq!(size_of::<TaggedPort<Tls>>(), size_of::<u16>());
assert_eq!(align_of::<TaggedPort<Tls>>(), align_of::<u16>());
println!("tls_port={} ({}B)", p.raw, size_of::<TaggedPort<Tls>>());
// tls_port=443 (2B)
```

**ما يحدث خطوة خطوة:**
1. تضمن السمة `#[repr(transparent)]` أن `TaggedPort<Tls>` يطابق `u16` تمامًا في الحجم (`2B`) والمحاذاة والـ ABI لأن `PhantomData` صفري الحجم.
2. نجمع بذلك أمان الوسم النوعي `Tls` وقت الترجمة مع كلفة ذاكرة صفرية عند التمرير عبر حدود الواجهة الثنائية.

### ج) فخ `#[derive(Debug)]` الزائف على هياكل `Typestate`

كتابة `#[derive(Debug)]` على `Pipeline<S>` تولّد قيدًا زائفًا `S: Debug` رغم أن `_state` صفري الحجم؛ نفّذ `fmt::Debug` يدويًا مع `finish_non_exhaustive()` لحجب الحقول المخفية:

```rust
mod pipe {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Live(()); // لا يطبّق Debug عمدًا!
    impl sealed::Sealed for Live {}
    pub struct Pipeline<S: State>(String, std::marker::PhantomData<fn() -> S>);
    impl Pipeline<Live> { pub fn new(s: &str) -> Self { Self(s.into(), Default::default()) } }
    impl<S: State> std::fmt::Debug for Pipeline<S> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Pipeline").field("svc", &self.0).finish_non_exhaustive()
        }
    }
}
assert_eq!(format!("{:?}", pipe::Pipeline::new("edge-api")), "Pipeline { svc: \"edge-api\", .. }");
```

**ما يحدث خطوة خطوة:**
1. لا تطبّق العلامة `Live(())` سمة `Debug` عمدًا؛ ومع ذلك ينجح تنسيق `{:?}` لأن `impl<S: State> fmt::Debug for Pipeline<S>` اليدوي لا يفرض قيد `S: Debug`.
2. يُنتج `debug_struct("Pipeline").field("svc", &self.0).finish_non_exhaustive()` اسم الخدمة ويُخفي الحقول الداخلية بالعلامة `..`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة "حلّل ولا تتحقق فقط" (`Parse, don't validate`):** أنشئ `ValidPort` مرة واحدة عند مدخل النظام؛ بعدها كل دالة تضمن صحته دون تكرار `if`. وبدمج `PhantomData<fn() -> State>` مع استهلاك `self` يفرض المترجم تسلسل الانتقالات بصفر تكلفة.
- **متى يتوقف؟** عندما تتحدد الحالة **ديناميكيًا وقت التشغيل** (مثل مصفوفة جلسات مختلطة من حالات مختلفة في `Vec`)؛ عندها غلّف حالات `Typestate` داخل `enum` واحد عند الحدود الديناميكية.

### خريطة وحدات `level-02-auth-fsm` وأدوات التحقق المشتركة

لتطبيق هذه الثوابت في نظام مصادقة ومهام واقعي دون تضخم ملف واحد، تنقسم حزمة `examples/level-02-auth-fsm/` إلى خمس وحدات إنتاجية متكاملة:

- **نموذج النطاق والهويات:** يعرّف [`examples/level-02-auth-fsm/src/domain.rs`](../examples/level-02-auth-fsm/src/domain.rs) معرّفات `Newtype` (`UserId` و`TaskId`) والأنواع الجبرية (`Role` و`TaskStatus`)، بينما يدير [`examples/level-02-auth-fsm/src/auth.rs`](../examples/level-02-auth-fsm/src/auth.rs) سجل الهويات `AuthStore` مع التسجيل (`register`) والتحقق ثابت الزمن (`verify`).
- **آلة الحالة المختومة (`session.rs`):** يفرض [`examples/level-02-auth-fsm/src/session.rs`](../examples/level-02-auth-fsm/src/session.rs) انتقالات `Session<Unauthenticated>` إلى `Session<Authenticated>` ثم `Session<Revoked>` عبر السمة المختومة `SessionState`.
- **المهام والتدقيق:** يجمع [`examples/level-02-auth-fsm/src/task.rs`](../examples/level-02-auth-fsm/src/task.rs) بين `Task` و`TaskRepository` و`TaskIndex`، بينما يوثّق [`examples/level-02-auth-fsm/src/audit.rs`](../examples/level-02-auth-fsm/src/audit.rs) الأحداث عبر `AuditEvent` و`AuditSink` و`AuditLog`.
- **أدوات الاختبار والقياس المشتركة (`[dev-dependencies]`):** تعتمد اختبارات الحزمة على [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) للتحقق السكوني من سمات التزامن والأخطاء (`assert_send_sync` و`assert_copy_error`)، وعلى [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) لإثبات أن انتقالات `Typestate` لا تفرض تخصيصات كومة إضافية.

## خطأ شائع

> **الخطأ:** استخدام `type UserId = u64;` ظنًا أنه يمنع خلطه مع `OrderId`، أو كتابة `PhantomData<State>` تلقائيًا لكل `Typestate`.
> **التصحيح:** `type` مجرد اسم مستعار مطابق تمامًا لـ `u64`؛ للتمييز الصارم يجب تعريف `#[repr(transparent)] struct UserId(u64);`. ولحالات `Typestate` الوهمية فضّل `PhantomData<fn() -> State>`.

## توقّع النتيجة

ما حجم `Plan<Approved>` مقارنة بحجم `String` وحده؟

```rust
mod deploy {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Approved(());
    impl sealed::Sealed for Approved {}
    pub struct Plan<S: State> { service: String, _s: PhantomData<fn() -> S> }
    impl Plan<Approved> {
        pub fn new(s: &str) -> Self { Self { service: s.into(), _s: PhantomData } }
        pub fn service(&self) -> &String { &self.service }
    }
}
let p = deploy::Plan::new("edge-api");
println!("String={} | Plan={}", std::mem::size_of_val(p.service()), std::mem::size_of_val(&p));
```

<details><summary>تحقق من توقعك</summary>

الحجمان **متطابقان تمامًا** (`24` بايت على معمارية 64 بت). لأن `PhantomData<fn() -> S>` نوع صفري الحجم (`0` بايت)، يُزال كليًا بعد فحص الأنواع وقت الترجمة.
</details>

## تحدي

طبّق نمط `Typestate` لبروتوكول ملف بحالتين مختومتين `Closed(())` و `Open(())` دون اشتقاق `Default` على المقبض الاستهلاكي: يملك `FileHandle<Closed>` المُنشئ الصريح `new()` ودالة `open(self) -> FileHandle<Open>`، ويملك `FileHandle<Open>` دالتَي `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`، ثم اختبر دورة فتح ← كتابة ← إغلاق.

<details><summary>الحل المقترح</summary>

أولًا: نختم الحالتين `Closed(())` و `Open(())` عبر `mod sealed`، ونوفّر المُنشئ الصريح `FileHandle::<Closed>::new()` مع الانتقال الاستهلاكي `open(self)` بدل اشتقاق `#[derive(Default)]`:

```rust
mod fs {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    pub struct FileHandle<S: State>(String, std::marker::PhantomData<fn() -> S>);
    impl FileHandle<Closed> {
        pub fn new() -> Self { Self(String::new(), std::marker::PhantomData) }
        pub fn open(self) -> FileHandle<Open> { FileHandle(self.0, std::marker::PhantomData) }
    }
}
let _open = fs::FileHandle::<fs::Closed>::new().open();
```

ثانيًا: على الحالة المفتوحة `FileHandle<Open>` نتيح الكتابة عبر `write(&mut self, msg: &str)`:

```rust
mod fs {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Open(());
    impl sealed::Sealed for Open {}
    pub struct FileHandle<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn open() -> FileHandle<Open> { FileHandle(String::new(), std::marker::PhantomData) }
    impl FileHandle<Open> {
        pub fn write(&mut self, msg: &str) { self.0.push_str(msg); }
    }
}
let mut file = fs::open();
file.write("ok");
```

ثالثًا: تستهلك `close(self)` المقبض المفتوح وتعيده إلى `FileHandle<Closed>` لمنع أي كتابة لاحقة بعد الإغلاق:

```rust
mod fs {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    pub struct FileHandle<S: State>(String, PhantomData<fn() -> S>);
    pub fn open() -> FileHandle<Open> { FileHandle(String::new(), PhantomData) }
    impl FileHandle<Open> {
        pub fn close(self) -> FileHandle<Closed> { FileHandle(self.0, PhantomData) } } }
let file = fs::open();
let _closed: fs::FileHandle<fs::Closed> = file.close();
```
</details>

---

- `Newtype` مع `#[repr(transparent)]` و `bool::then_some` يمنع خلط القيم ويضمن تطابق التخطيط والـ ABI مع النوع الداخلي؛ أما `type` فمجرد اسم مستعار لا يحمي شيئًا.
- `PhantomData<fn() -> State>` تحل `E0392` بتكلفة **0 بايت**، وتستهلك الانتقالات الاستهلاكية لمرة واحدة (`self`) الحالة القديمة لمنع إعادة استخدامها (`E0382`).
- لتحصين `Typestate` ضد التزوير عبر حدود الحزم وبناء `Typestate Builder`، انتقل إلى [الدرس 2.6ب](06b-typestate-hardening-and-type-level-programming.md)، ثم طبّقها عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rustonomicon — PhantomData & Subtyping](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rust Reference — Type Layout (`repr(transparent)`)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.5 المكررات والدوال المغلقة](05-iterators-and-closures.md) | **التالي:** [2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع](06b-typestate-hardening-and-type-level-programming.md) | **الدليل:** [دليل المستوى](./README.md)
