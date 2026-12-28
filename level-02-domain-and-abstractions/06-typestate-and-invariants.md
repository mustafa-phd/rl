# 2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة

بدل تكرار شروط `if` لفحص صحة رقم منفذ أو التأكد من اعتماد خطة نشر قبل تنفيذها في كل دالة، يتيح لك نمطا **`Newtype`** و **`Typestate`** نقل هذه القواعد إلى **نظام الأنواع نفسه**؛ فيمنع المترجم الأخطاء قبل تشغيل البرنامج وبصفر تكلفة إضافية في الذاكرة أو الأداء.

**خريطة الدرس:** نبدأ بـ **`bool::then_some`** و **`Newtype`** مع **`#[repr(transparent)]`**، ثم لبنات **`Typestate`** وإغلاق الحالات عبر **`mod sealed`** (`PhantomData<fn() -> State>`) مع خطأ قريب (`E0599`)، ثم الانتقالات الاستهلاكية (`Affine`)، ونختم بقسم متقدم اختياري حول `E0392` وفخ `#[derive(Debug)]` (وسنتوسّع في هندسة الوحدات والحزم في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md)).

## 1. الدالة `bool::then_some` ونمط `Newtype` بـ `#[repr(transparent)]`

**المشكلة في جملة:** كيف تتحقق من صحة قيمة (مثل منفذ `>= 1024`) مرة واحدة عند مدخل البرنامج دون تكرار `if` في عشر دوال لاحقة؟

**تشبيه حسي واضح:** نمط **`Newtype`** مثل **ختم الجمارك على الجواز**: يُفحص الجواز مرة واحدة عند البوابة (`ValidPort::new`)؛ وبعدها كل موظف يرى الختم يثق بصلاحيته دون إعادة الفحص.

**كود قصير:** تختصر `bool::then_some` تحويل الشرط إلى `Option`، ويغلّف `ValidPort(u16)` المنفذ خلف بوابة تحقق وحيدة:

```rust
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
struct ValidPort(u16);
impl ValidPort {
    fn new(p: u16) -> Option<Self> {
        (p >= 1024).then_some(Self(p))
    }
    fn get(self) -> u16 {
        self.0
    }
}
let port = ValidPort::new(8080).unwrap();
println!("invalid={:?}, port={}", ValidPort::new(80), port.get());
// invalid=None, port=8080
```

**ما يحدث خطوة خطوة:**
1. تعيد `(p >= 1024).then_some(Self(p))` قيمة `Some` عند تحقق الشرط و `None` عند فشله.
2. ببقاء حقل `u16` خاصًا داخل الوحدة، لا يمكن إنشاء `ValidPort` إلا عبر `new` (*Parse, don't validate*).
3. تضمن سمة **`#[repr(transparent)]`** أن حجم الغلاف وتخطيطه مطابقان تمامًا لـ `u16` دون أي بايت إضافي.

## 2. لبنات `Typestate` (علامات الحالة صفرية الحجم و `PhantomData<fn() -> State>`)

**المشكلة في جملة:** كيف تمنع استدعاء عملية (مثل قراءة بيان النشر) قبل إتمام خطوة سابقة (مثل الاعتماد) وقت الترجمة لا وقت التشغيل؟

**تشبيه حسي واضح:** فكّر في **`Typestate`** مثل **تذكرة عبور تُستبدَل عند كل بوابة**: عند البوابة الأولى تسلّم تذكرة `Draft` نهائيًا وتستلم تذكرة `Approved`؛ فلا يمكنك دخول قاعة النشر بتذكرة `Draft` ولا إعادة استخدام التذكرة القديمة.

**كود قصير:** في Rust، تُنشئ الكلمة المفتاحية **`mod`** وحدةً معزولة تكون كل عناصرها وحقولها **خاصة** افتراضيًا، ولا يُكشف للخارج إلا ما يسبقه **`pub`**.

نستخدم هذه القاعدة فورًا لبناء **سمة مختومة (`Sealed Trait`)** عبر وحدة خاصة `mod sealed { pub trait Sealed {} }` داخل `mod deploy`، فتنفّذ العلامات صفرية الحجم `pub struct Draft(());` السمة داخل الوحدة وحدها (وسنغوص في الوحدات والحزم في [الدرس 3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md)):

```rust
mod deploy {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait DeployState: sealed::Sealed {}
    pub struct Draft(());
    impl sealed::Sealed for Draft {}
    impl<T: sealed::Sealed> DeployState for T {}
}

fn show_size<S: deploy::DeployState>() {
    println!("size_of Draft = {}B", std::mem::size_of::<S>());
}
show_size::<deploy::Draft>();
// size_of Draft = 0B
```

**ما يحدث خطوة خطوة:**
1. تُبقي `mod sealed` السمة الفائقة `sealed::Sealed` خاصةً داخل `mod deploy`؛ فتصبح `DeployState` مقفولةً على الحالات المعرّفة داخل الوحدة فقط.
2. النوع الصفي ذو الحقل الخاص `pub struct Draft(());` حجمه `0` بايت ويمنع إنشاء `Draft(())` من خارج `mod deploy`.
3. نربط معامل النوع `S` بهيكل الخطة عبر حقل صفري الحجم **`std::marker::PhantomData<fn() -> S>`** في المثال العملي التالي.

```text
  draft(svc)            approve(self)              archive(self)
  ───────────────► [ Plan<Draft> ] ─────────► [ Plan<Approved> ] ──────► [ Plan<Archived> ]
                     ✗ manifest E0599           ✓ manifest(&self)          ✗ manifest E0599
                     ✗ استخدام قديم E0382        ✗ إعادة approve E0382       ✗ إعادة استخدام E0382
```

## مثال عملي: آلة حالات `ReleasePlan` بـ `PhantomData<fn() -> S>`

**المشكلة في جملة:** الاعتماد على علم `is_approved: bool` يسمح بقراءة بيان النشر قبل الاعتماد عن طريق الخطأ؛ نريد نقل هذا الشرط إلى نظام الأنواع ليمنعه المترجم.

**تشبيه حسي واضح:** مثل تذكرة سفر لا تتحوّل إلى بطاقة صعود إلا عند بوابة التدقيق (`approve`)، حيث تُسحب التذكرة القديمة وتُسلّم الجديدة — وحدود هذا التشبيه أن الانتقال يجب أن يكون معروفًا وقت الترجمة؛ أما الحالات القادمة ديناميكيًا من قاعدة بيانات فتُنمذَج بـ `enum`.

**كود قصير:** نغلّف `Plan<S>` داخل وحدة `mod release` مع `mod sealed` وحقول خاصة، بحيث لا تنشأ الخطة المعتمدة إلا عبر `approve` ولا تُقرأ إلا عبر `manifest`:

```rust
mod release {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Approved(());
    impl sealed::Sealed for Approved {}
    impl State for Approved {}
    pub struct Plan<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn approve(svc: &str) -> Plan<Approved> {
        Plan(svc.into(), std::marker::PhantomData)
    }
    pub fn manifest(p: &Plan<Approved>) -> String {
        format!("ok:{}", p.0)
    }
}
println!("ready={}", release::manifest(&release::approve("edge-api"))); // ready=ok:edge-api
```

**ما يحدث خطوة خطوة:**
1. تُغلق `mod release` و `mod sealed` السمة `State` وعلامة `Approved(())` بحيث يستحيل تزوير `Plan<Approved>` من خارج الوحدة.
2. تُنشئ `approve` خطةً معتمدةً بحجم صفر بايت إضافي لعلامة الحالة `PhantomData<fn() -> S>`.
3. تقبل `manifest` حصريًا `&Plan<Approved>` وتعيد `"ok:edge-api"`.

### خطأ قريب (Near-Miss): استدعاء دالة حالة غير مفعّلة بعد

لأن `manifest()` مُعرَّفة حصريًا على `Plan<Approved>`، فإن استدعاءها على `Plan<Draft>` يُوقَف فورًا وقت الترجمة:

```rust
mod release {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Tag<const N: u8>(());
    pub type Approved = Tag<1>;
    impl<const N: u8> sealed::Sealed for Tag<N> {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Plan<S: State>(std::marker::PhantomData<fn() -> S>);
    impl Plan<Approved> {
        pub fn manifest(&self) -> &'static str {
            "ok"
        }
    }
}
println!("{}", Option::<release::Plan<release::Tag<0>>>::None.unwrap().manifest()); // ❌ E0599
```

**لماذا يفشل؟** الدالة `manifest` معرّفة فقط على `Plan<Approved>`؛ يستحيل تجاوز الاعتماد لأن البرنامج لن يُترجم أصلًا (**`E0599`**).

---

## 3. الانتقالات الاستهلاكية لمرة واحدة (`Affine Transitions`): منع إعادة استخدام الحالة القديمة

**المشكلة في جملة:** لو ظل المقبض القديم `Conn<Unauth>` صالحًا بعد ترقيته إلى `Conn<Auth>`، لأمكن استدعاء `upgrade()` مرتين أو استخدام اتصال أُغلق بالفعل.

**تشبيه حسي واضح:** مثل تذكرة ورقية تُثقَب وتُسحب عند البوابة فور استخدامها فلا يمكنك إدخالها في الآلة مرةً ثانيةً — وحدود هذا التشبيه أن إضافة `#[derive(Clone)]` على المقبض تعادل تصوير التذكرة وتُبطل هذه الحماية.

**كود قصير:** لأن نظام الملكية في Rust استهلاكي لمرة واحدة (`Affine Type System`)، فإن دالة `close(c: Conn<Auth>)` تستهلك المقبض بالملكية، فتسقط أي محاولة إعادة استخدام بـ **`E0382`**:

```rust
mod net {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Auth(());
    impl sealed::Sealed for Auth {}
    impl State for Auth {}
    pub struct Conn<S: State>(std::marker::PhantomData<fn() -> S>);
    pub fn connect() -> Conn<Auth> {
        Conn(std::marker::PhantomData)
    }
    pub fn close(_: Conn<Auth>) {
    }
}
let c = net::connect();
let _ = (net::close(c), net::close(c)); // ❌ E0382
```

**ما يحدث خطوة خطوة:**
1. يستهلك الاستدعاء الأول `net::close(c)` ملكية المقبض `c` بالكامل.
2. يرفض المترجم الاستدعاء الثاني `net::close(c)` فورًا بالخطأ `E0382` لأن القيمة القديمة قد انتقلت ملكيتها.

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
mod plan {
    mod sealed { pub trait Sealed {} }
    pub trait Tag: sealed::Sealed {}
    impl sealed::Sealed for &str {}
    impl<T: sealed::Sealed> Tag for T {}
    pub struct CovariantPlan<T: Tag>(String, std::marker::PhantomData<fn() -> T>);
    pub fn new<T: Tag>(s: &str) -> CovariantPlan<T> {
        CovariantPlan(s.into(), Default::default())
    }
    pub fn label<'a>(p: CovariantPlan<&'a str>, loc: &'a str) -> String {
        format!("{}@{loc}", p.0)
    }
}
let local = String::from("staging");
println!("plan={}", plan::label(plan::new::<&'static str>("edge"), &local)); // plan=edge@staging
```

**ما يحدث خطوة خطوة:**
1. يُغلق القيد `T: Tag` (عبر `pub trait Tag: sealed::Sealed`) داخل `mod plan` مجموعة الوسوم المسموحة، ويجعل `PhantomData<fn() -> T>` الهيكل `CovariantPlan<T>` متغيرًا طرديًا دون ادّعاء ملكية قيمة منه.
2. يسمح المترجم بتمرير `plan::new::<&'static str>("edge")` مكان `&'a str` إلى `plan::label` مع `&local` قصير العمر فتُطبع `plan=edge@staging`.

### ب) ضمان التخطيط الثنائي عبر `#[repr(transparent)]`

إضافة **`#[repr(transparent)]`** على هيكل يحوي حقلًا واحدًا غير صفري الحجم مع `PhantomData` تضمن تطابق الحجم والمحاذاة والـ ABI بالكامل مع الحقل الداخلي:

```rust
mod ports {
    mod sealed { pub trait Sealed {} }
    pub trait Tag: sealed::Sealed {}
    pub struct Tls(());
    impl sealed::Sealed for Tls {}
    impl<T: sealed::Sealed> Tag for T {}
    #[repr(transparent)]
    pub struct TaggedPort<T: Tag>(u16, std::marker::PhantomData<fn() -> T>);
    pub fn inspect(raw: u16) -> (u16, usize, usize) {
        let p = TaggedPort::<Tls>(raw, Default::default());
        (p.0, std::mem::size_of_val(&p), std::mem::align_of_val(&p))
    }
}
let (port, sz, al) = ports::inspect(443);
println!("tls_port={port} | size={sz}B | align={al}B"); // tls_port=443 | size=2B | align=2B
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
    pub struct Live(());
    impl sealed::Sealed for Live {}
    impl State for Live {}
    pub struct Pipeline<S: State>(&'static str, std::marker::PhantomData<fn() -> S>);
    pub const LIVE: Pipeline<Live> = Pipeline("api", std::marker::PhantomData);
    impl<S: State> std::fmt::Debug for Pipeline<S> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Pipeline").field("svc", &self.0).finish_non_exhaustive()
        }
    }
}
println!("{:?}", pipe::LIVE); // Pipeline { svc: "api", .. }
```

**ما يحدث خطوة خطوة:**
1. لا تطبّق العلامة `Live` سمة `Debug` عمدًا؛ ومع ذلك ينجح تنسيق `{:?}` لأن `impl<S: State> fmt::Debug for Pipeline<S>` اليدوي لا يفرض قيد `S: Debug`.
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
mod release {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    pub struct Approved(());
    impl sealed::Sealed for Approved {}
    impl State for Approved {}
    pub struct Plan<S: State> {
        _svc: String,
        _state: std::marker::PhantomData<fn() -> S>,
    }
}
type P = release::Plan<release::Approved>;
println!("String={} | Plan={}", std::mem::size_of::<String>(), std::mem::size_of::<P>());
```

<details><summary>تحقق من توقعك</summary>

الحجمان **متطابقان تمامًا** (`24` بايت على معمارية 64 بت). لأن `PhantomData<fn() -> S>` نوع صفري الحجم (`0` بايت)، يُزال كليًا بعد فحص الأنواع وقت الترجمة.
</details>

## تحدي

طبّق نمط `Typestate` لبروتوكول ملف بحالتين `Closed` و `Open` دون اشتقاق `Default` على المقبض الاستهلاكي: يبدأ `FileHandle<Closed>` وينتقل عبر `open` إلى `FileHandle<Open>`، ويملك `FileHandle<Open>` دالتَي `write` و `close` للعودة إلى `FileHandle<Closed>`.

<details><summary>الحل المقترح</summary>

أولًا، نغلّف `FileHandle<S: State>` داخل `pub mod fs_handle` مع `mod sealed` وعلامتَي `Closed(())` و`Open(())` لانتقال `open` من `Closed` إلى `Open`:

```rust,lib
pub mod fs_handle {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    pub struct FileHandle<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn open(h: FileHandle<Closed>) -> FileHandle<Open> {
        FileHandle(h.0, std::marker::PhantomData)
    }
}
```

**شرح خطوةً بخطوة:**
1. تقفل `mod fs_handle` و`mod sealed` السمة `State` وعلامتَي `Closed(())` و`Open(())` بحقل خاص فلا يمكن تزوير حالة خارج الوحدة.
2. تستهلك `open` المقبض المغلق `FileHandle<Closed>` بالقيمة لتعيد `FileHandle<Open>`.

ثانيًا، نتيح الكتابة `write` حصريًا على `FileHandle<Open>` داخل `pub mod fs_handle_write`:

```rust,lib
pub mod fs_handle_write {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    pub struct FileHandle<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn write(h: &mut FileHandle<Open>, msg: &str) {
        h.0.push_str(msg);
    }
}
```

**شرح خطوةً بخطوة:**
1. لا تقبل `write` إلا `&mut FileHandle<Open>`، فيستحيل الكتابة إلى مقبض مغلق وقت الترجمة.
2. تُلحق `h.0.push_str(msg)` النص بالمخزن الداخلي الخاص داخل الوحدة.

ثالثًا، نغلق المقبض استهلاكيًا عبر `close` للعودة من `FileHandle<Open>` إلى `FileHandle<Closed>` داخل `pub mod fs_handle_close`:

```rust,lib
pub mod fs_handle_close {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Closed(());
    pub struct Open(());
    impl sealed::Sealed for Closed {}
    impl sealed::Sealed for Open {}
    pub struct FileHandle<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn close(h: FileHandle<Open>) -> FileHandle<Closed> {
        FileHandle(h.0, std::marker::PhantomData)
    }
}
```

**شرح خطوةً بخطوة:**
1. تستهلك `close` المقبض المفتوح `FileHandle<Open>` بالقيمة لتعيد `FileHandle<Closed>` دون اشتقاق `Default`.
2. أي محاولة للكتابة بعد الإغلاق يرفضها المترجم فورًا (`E0382`).

</details>

---

- `Newtype` مع `#[repr(transparent)]` و `bool::then_some` يمنع خلط القيم ويضمن تطابق التخطيط والـ ABI مع النوع الداخلي؛ أما `type` فمجرد اسم مستعار لا يحمي شيئًا.
- `PhantomData<fn() -> State>` تحل `E0392` بتكلفة **0 بايت**، وتستهلك الانتقالات الاستهلاكية لمرة واحدة (`self`) الحالة القديمة لمنع إعادة استخدامها (`E0382`).
- لتحصين `Typestate` ضد التزوير عبر حدود الحزم وبناء `Typestate Builder`، انتقل إلى [الدرس 2.6ب](06b-typestate-hardening-and-type-level-programming.md)، ثم طبّقها عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rustonomicon — PhantomData & Subtyping](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rust Reference — Type Layout (`repr(transparent)`)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.5 المكررات والدوال المغلقة](05-iterators-and-closures.md) | **التالي:** [2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع](06b-typestate-hardening-and-type-level-programming.md) | **الدليل:** [دليل المستوى](./README.md)
