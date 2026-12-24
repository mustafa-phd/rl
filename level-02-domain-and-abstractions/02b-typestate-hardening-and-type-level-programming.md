# 2.2ب تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع

نمط `Typestate` و`Newtype` **ينهار أمنيًا** عبر حدود الحزم إذا تُرك حقل `pub` أو سمة الحالة مفتوحة؛ فالتحصين الحقيقي يجمع بين **حدود الرؤية والسمات المختومة (`Sealed Traits`)**، و **`Typestate Builder`**، و **`const generics`** مع إغلاق ثغرات الإنتاج (المقارنة ثابتة الزمن ومنع `Clone`/`Deserialize` غير المحروس).

**خريطة الدرس:** نبدأ من الصفر بالعموميات الثابتة (`const generics`) و `std::array::from_fn` في مثال مركّز، ثم نشرح أربع طبقات لإغلاق `Typestate` قبل جمعها في **مثال عملي** متكامل، ثم نستعرض `Typestate Builder` وحدود `const generics` وتحذيرات الإنتاج (`Timing Side-Channel`، `AuthStore`/`AuditSink`) والمفاضلة بين `Typestate` و `enum` FSM.

## العموميات الثابتة (`const generics`) و `std::array::from_fn`

تسمح **العموميات الثابتة (`const generics`)** بإدخال قيمة عددية ثابتة وقت الترجمة (مثل طول مصفوفة `const N: usize`) في هوية النوع نفسه. عند دمجها مع `PhantomData<fn() -> Unit>`، يصبح جمع متجهين بوحدتين مختلفتين أو بطولين مختلفين **خطأ ترجمة** بصفر تكلفة زمنية. وتبني الدالة القياسية **`std::array::from_fn(|i| ...)`** مصفوفة `[f64; N]` مباشرةً بملء كل فهرس `i` عبر إغلاق دون تهيئة مؤقتة:

```rust
use std::marker::PhantomData;

struct Meters;
struct VecN<Unit, const N: usize> {
    vals: [f64; N],
    _u: PhantomData<fn() -> Unit>,
}

impl<Unit, const N: usize> VecN<Unit, N> {
    fn new(vals: [f64; N]) -> Self { Self { vals, _u: PhantomData } }
    fn add(self, rhs: Self) -> Self {
        Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i]))
    }
}

let d = VecN::<Meters, 2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
assert_eq!(d.vals, [4.0, 6.0]);
```

## مثال عملي: بوابة النشر المحصَّنة بـ `mod sealed` والحقول الخاصة

نغلق هنا ثلاثة منافذ تزوير معًا داخل وحدة `release_hardened` قبل ربطها بالتدفّق التنفيذي:

- **وحدة الختم الخاصة (`mod sealed { pub trait Sealed {} }`):** تمنع أي كود خارج الوحدة من تنفيذ `ReleaseState` لنوع مزوّر مثل `ForgedOverride`.
- **الحقول الخاصة وعلامات `0` بايت (`pub struct Approved(());`):** تمنع البناء الحرفي لـ `ReleaseGate::<Approved>` أو إنشاء علامة `Approved` من خارج الوحدة مع بقاء حجم العلامة `0` بايت.
- **بوابة الترقية الحصرية (`approve(self, ...)`):** تستهلك `ReleaseGate<Pending>` بالقيمة ولا تنتج `ReleaseGate<Approved>` إلا بعد اجتياز التحقق.

```rust
mod release_hardened {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait ReleaseState: sealed::Sealed {}

    pub struct Pending(());
    pub struct Approved(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Approved {}
    impl ReleaseState for Pending {}
    impl ReleaseState for Approved {}

    pub struct ReleaseGate<S: ReleaseState> {
        service: String,
        _state: PhantomData<fn() -> S>,
    }

    impl ReleaseGate<Pending> {
        pub fn new(service: &str) -> Self {
            Self { service: service.into(), _state: PhantomData }
        }

        pub fn approve(self, signoff_code: &str) -> Result<ReleaseGate<Approved>, &'static str> {
            // في الإنتاج استخدم مقارنة ثابتة الزمن (انظر قسم التحذيرات الأمنية أدناه)
            if signoff_code == "release-ok" {
                Ok(ReleaseGate { service: self.service, _state: PhantomData })
            } else {
                Err("invalid signoff")
            }
        }
    }

    impl ReleaseGate<Approved> {
        pub fn manifest(&self) -> String {
            format!("release:{}", self.service)
        }
    }
}

fn main() {
    let approved = release_hardened::ReleaseGate::new("edge-api")
        .approve("release-ok")
        .expect("valid signoff");
    assert_eq!(approved.manifest(), "release:edge-api");
    assert_eq!(std::mem::size_of::<release_hardened::Approved>(), 0);
    println!("hardened={}", approved.manifest());
    // hardened=release:edge-api
}
```

- **لماذا حجم `Approved` يساوي `0` بايت؟** الحقل `()` (نوع الوحدة) لا يشغل أي مساحة في الذاكرة، ومع ذلك يحجب المُنشئ الحرفي `Approved(())` عن خارج الوحدة.
- **لماذا لم نضع `#[allow(dead_code)]` أو حقلًا عامًا؟** إخفاء الحقول داخل وحدة `release_hardened` هو الآلية الفعلية التي تجعل `approve(...)` البوابة الوحيدة للوصول إلى `ReleaseGate<Approved>`.
- **توقّع قبل القراءة:** ما الخطآن الدقيقان اللذان سيصدرهما المترجم إذا حاول كود خارجي تنفيذ `ReleaseState` لـ `ForgedOverride` أو بناء `ReleaseGate::<Approved>` حرفيًا؟

### خطأ قريب (Near-Miss): التحصين بالحقول الخاصة و `mod sealed` يرفض التزوير وقت الترجمة

أولًا، تمنع الوحدة الخاصة `mod sealed` أي كود خارجي من تنفيذ `ReleaseState` لنوع مزوّر:

```rust
mod release_hardened {
    mod sealed {
        pub trait Sealed {}
    }

    // سمة عامة للقراءة/القيود فقط، لكن يستحيل تنفيذها خارج هذه الوحدة لأن sealed خاص
    pub trait ReleaseState: sealed::Sealed {}

    pub struct Pending(());
    pub struct Approved(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Approved {}
    impl ReleaseState for Pending {}
    impl ReleaseState for Approved {}
}

// ❌ محاولة تنفيذ السمة المختومة لنوع خارجي
struct ForgedOverride;
impl release_hardened::ReleaseState for ForgedOverride {} // خطأ ترجمة E0277: `ForgedOverride: Sealed` غير متحقق!
```

ثانيًا، تمنع الحقول الخاصة داخل `ReleaseGate` بناء `ReleaseGate<Approved>` حرفيًا من خارج الوحدة:

```rust
mod release_hardened {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait ReleaseState: sealed::Sealed {}

    pub struct Pending(());
    pub struct Approved(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Approved {}
    impl ReleaseState for Pending {}
    impl ReleaseState for Approved {}

    pub struct ReleaseGate<S: ReleaseState> {
        service: String,
        _state: PhantomData<fn() -> S>,
    }

    impl ReleaseGate<Pending> {
        pub fn new(service: &str) -> Self {
            Self { service: service.into(), _state: PhantomData }
        }
    }
}

// ❌ محاولة بناء ReleaseGate<Approved> حرفيًا متجاوزًا approve(...)
fn main() {
    let _forged = release_hardened::ReleaseGate::<release_hardened::Approved> {
        service: "prod-db".into(),         // خطأ ترجمة E0451: الحقل `service` خاص!
        _state: std::marker::PhantomData,  // خطأ ترجمة E0451: الحقل `_state` خاص!
    };
}
```

**لماذا يفشل؟** لأن `mod sealed` وحدة خاصة لا يمكن استيراد `sealed::Sealed` من خارجها (**`E0277`**)، ولأن حقول `ReleaseGate` خاصة (**`E0451`**)، ولأن `ReleaseGate::new` معرّفة فقط على `ReleaseGate<Pending>`. بذلك يصبح المسار الشرعي الوحيد للوصول إلى `ReleaseGate<Approved>` هو المرور عبر `approve(...)`.

---

## حدود الرؤية (`Visibility Boundaries`) والسمات المختومة (`Sealed Traits`)

> **تحذير أمني ومعماري (Principal-Level):** أي مستدعٍ خارجي يستطيع **تزوير حالة `Approved` مباشرةً** أو اختراع حالة مخصّصة `ForgedOverride` متجاوزًا آلة الحالة بالكامل إذا تُرك حقل واحد `pub` أو سمة الحالة غير مختومة!

### أربع آليات إغلاق متكاملة لحدود الثقة

| آلية التحصين | ما الذي تمنعه بالضبط؟ | النمط المحصَّن في Rust |
| --- | --- | --- |
| **حقول خاصة (`Private Fields`)** | منع بناء `ReleaseGate<Approved> { service, _state: PhantomData }` أو `ValidPort(0)` مباشرةً من خارج الوحدة | عدم وضع `pub` على حقول الهيكل (بما فيها `_state: PhantomData<...>`) |
| **مُنشئات خاصة ومقيّدة (`pub(crate)` / Entry-Only `pub fn new`)** | منع قفز المستدعي إلى حالة متقدمة دون المرور بالانتقالات الشرعية | توفير `pub fn new(...)` على الحالة الابتدائية `ReleaseGate<Pending>` فقط، وحصر الدوال المساعدة بـ `pub(crate)` |
| **علامات حالة غير قابلة للإنشاء خارجيًا** | منع المستدعي من تمرير قيم مصطنعة لعلامات الحالة | `pub struct Approved(());` (حقل وحدة خاص، يظل حجمه **0 بايت**) |
| **السمات المختومة (`Sealed Traits`) عبر `mod sealed`** | منع أي حزمة خارجية من كتابة `impl ReleaseState for ForgedState {}` وحقن حالة غريبة في `ReleaseGate<State: ReleaseState>` | `mod sealed { pub trait Sealed {} }` مع `pub trait ReleaseState: sealed::Sealed {}` |

### ثغرة الانهيار بدون تحصين (كيف يُزوَّر `Typestate` عند وجود حقل `pub` أو سمة مفتوحة؟)

في الكود التالي، يظن المطور أنه حمى بوابة النشر بـ `Typestate`، لكن حقلًا عامًا واحدًا (`pub`) وسمة حالة غير مختومة (`pub trait OpenState`) يسمحان لأي وحدة خارجية بتجاوز الاعتماد بالكامل:

```rust
// typestate-lint: allow (intentional unsealed bypass demo)
mod release_vulnerable {
    use std::marker::PhantomData;

    pub trait OpenState {} // ⚠️ سمة مفتوحة: أي وحدة خارجية تستطيع تنفيذها!
    pub struct Approved;
    impl OpenState for Approved {}

    pub struct ReleaseGate<S: OpenState> {
        pub service: String,                // ⚠️ حقل عام يفتح التزوير المباشر!
        pub _state: PhantomData<fn() -> S>, // ⚠️ يسمح ببناء ReleaseGate<Approved> بلا اعتماد!
    }

    impl ReleaseGate<Approved> {
        pub fn manifest(&self) -> String {
            format!("release:{}", self.service)
        }
    }
}

// ⚠️ ثغرة معمارية: مستدعٍ خارجي يزوّر ReleaseGate<Approved> ويخترع حالة ForgedState!
struct ForgedState;
impl release_vulnerable::OpenState for ForgedState {}

fn main() {
    let forged = release_vulnerable::ReleaseGate::<release_vulnerable::Approved> {
        service: "prod-db".into(),
        _state: std::marker::PhantomData,
    };
    let _custom: release_vulnerable::ReleaseGate<ForgedState> = release_vulnerable::ReleaseGate {
        service: "untrusted".into(),
        _state: std::marker::PhantomData,
    };
    assert_eq!(forged.manifest(), "release:prod-db"); // تم تجاوز الاعتماد بالكامل!
    println!("bypassed={}", forged.manifest());
    // bypassed=release:prod-db
}
```

---

## الباني المؤمَّن بالأنواع (`Typestate Builder`): فرض الحقول الإلزامية وقت الترجمة

في نمط `Builder` التقليدي، تُخزَّن الحقول الإلزامية كـ `Option<T>` وتفشل `build()` وقت التشغيل بـ `Err` أو `panic!` (أو تُسقط قيمةً صامتة مثل `0` عبر `unwrap_or_default()` عند وجود خلل داخلي). بدمج **`Typestate`** مع **`mod sealed`** وجعل حالة **`Set<T>(T)` تحمل القيمة مباشرةً** بدل `Option<T>`، تصبح حالة الحقل المفقود **غير قابلة للتمثيل** وتختفي `Option` و`unwrap_or_default()` و`Result` من `build(self)` بالكامل:
- يختم `tls_builder` حالتي `Unset(())` (0 بايت) و`Set<T>(T)` (حقل خاص لا يُبنى من الخارج) عبر `mod sealed`، فيستحيل القفز إلى `<Set<String>, Set<u16>>` دون تمرير القيم الفعلية.
- كل دالة ضبط تستهلك `self` وتستبدل حقلًا واحدًا فقط (`Unset -> Set<T>`)، فتقرأ `build(self)` القيمتين `self.host.0` و`self.port.0` مباشرةً بضمان كامل وقت الترجمة.

يعرض المخطط التالي شبكة الانتقالات المسموحة لباني الحقلين الإلزاميين وكيف يحصر المترجم `build(self)` في العقدة النهائية وحدها:

```text
                      .host(self, ..)
    <Unset, Unset> ─────────────────────► <Set<String>, Unset>
           │                                       │
     .port(self, ..)                         .port(self, ..)
           ▼                                       ▼
    <Unset, Set<u16>> ──────────────────► <Set<String>, Set<u16>> ──► .build(self) -> TlsConfig
                      .host(self, ..)
    (أي استدعاء لـ .build() قبل <Set<String>, Set<u16>> أو تكرار .host() يُرفض وقت الترجمة بـ E0599)
```

يُجسّد المثال التالي تطبيق هذه الشبكة كاملًا داخل وحدة `tls_builder` دون أي `Option` أو `unwrap_or_default()`:

```rust
mod tls_builder {
    mod sealed {
        pub trait Sealed {}
    }

    pub trait FieldState: sealed::Sealed {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    impl FieldState for Unset {}
    impl<T> FieldState for Set<T> {}

    #[derive(Debug)]
    pub struct TlsConfig {
        host: String,
        port: u16,
    }

    impl TlsConfig {
        pub fn endpoint(&self) -> String {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub struct TlsConfigBuilder<H: FieldState, P: FieldState> {
        host: H,
        port: P,
    }

    impl TlsConfigBuilder<Unset, Unset> {
        pub fn new() -> Self {
            Self { host: Unset(()), port: Unset(()) }
        }
    }

    impl<P: FieldState> TlsConfigBuilder<Unset, P> {
        pub fn host(self, host: impl Into<String>) -> TlsConfigBuilder<Set<String>, P> {
            TlsConfigBuilder { host: Set(host.into()), port: self.port }
        }
    }

    impl<H: FieldState> TlsConfigBuilder<H, Unset> {
        pub fn port(self, port: u16) -> TlsConfigBuilder<H, Set<u16>> {
            TlsConfigBuilder { host: self.host, port: Set(port) }
        }
    }

    // `build` معرّفة فقط على `<Set<String>, Set<u16>>`: القيم موجودة حتمًا بلا `Option` أو `unwrap_or_default()`!
    impl TlsConfigBuilder<Set<String>, Set<u16>> {
        pub fn build(self) -> TlsConfig {
            TlsConfig {
                host: self.host.0,
                port: self.port.0,
            }
        }
    }
}

fn main() {
    let cfg = tls_builder::TlsConfigBuilder::new()
        .host("api.internal")
        .port(443)
        .build();
    assert_eq!(cfg.endpoint(), "api.internal:443");
    println!("tls={}", cfg.endpoint());
    // tls=api.internal:443
}
```

- حمل القيمة مباشرةً داخل `Set<T>(T)` يزيل `Option<T>` و`PhantomData` و`unwrap_or_default()` معًا؛ فلا وجود لوسم `None` ولا إمكانية لتسرب قيمة صفرية صامتة (`port: 0`) بسبب خلل داخلي، مع بقاء الترتيب حرًا بين `.host(...)` و`.port(...)`.
- حصر `host` على `<Unset, P>` وحصر `port` على `<H, Unset>` يمنع أيضًا تكرار استدعاء الدالة نفسها مرتين سهوًا في سلسلة البناء.
- **توقّع قبل القراءة:** ما نوع الباني الناتج بعد استدعاء `.host("api.internal")` فقط دون `.port(...)`، ولماذا يرفض المترجم استدعاء `.build()` عليه؟

### خطأ قريب: استدعاء `build()` قبل ضبط حقل إلزامي

```rust
mod tls_builder {
    mod sealed { pub trait Sealed {} }
    pub trait FieldState: sealed::Sealed {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    impl FieldState for Unset {}
    impl<T> FieldState for Set<T> {}

    pub struct TlsConfigBuilder<H: FieldState, P: FieldState> {
        host: H,
        port: P,
    }

    impl TlsConfigBuilder<Unset, Unset> {
        pub fn new() -> Self { Self { host: Unset(()), port: Unset(()) } }
    }

    impl<P: FieldState> TlsConfigBuilder<Unset, P> {
        pub fn host(self, host: &str) -> TlsConfigBuilder<Set<String>, P> {
            TlsConfigBuilder { host: Set(host.into()), port: self.port }
        }
    }

    impl TlsConfigBuilder<Set<String>, Set<u16>> {
        pub fn build(self) -> (String, u16) { (self.host.0, self.port.0) }
    }
}

// ❌ محاولة استدعاء build() قبل ضبط المنفذ (النوع ما يزال <Set<String>, Unset>)
fn main() {
    let _cfg = tls_builder::TlsConfigBuilder::new()
        .host("api.internal")
        .build(); // خطأ ترجمة E0599: `build` غير معرّفة على TlsConfigBuilder<Set<String>, Unset>
}
```

**لماذا يفشل؟** الدالة `build` معرّفة حصريًا على `TlsConfigBuilder<Set<String>, Set<u16>>`؛ كما أن تعريف `host` على `<Unset, P>` يمنع حتى **تكرار ضبط الحقل نفسه مرتين** وقت الترجمة (**`E0599`**).

---

## البرمجة على مستوى الأنواع مع `const generics` (`const N: usize`)

في `struct VecN<Unit, const N: usize> { vals: [f64; N], _u: PhantomData<fn() -> Unit> }`:
- **`const N: usize`** معامل ثابت وقت الترجمة يُعامل كجزء من **هوية النوع** نفسها؛ أي أن `VecN<Meters, 2>` و `VecN<Meters, 3>` **نوعان مختلفان تمامًا** يولّد لهما المترجم نسخًا مخصصة عبر `Monomorphization`.
- يستطيع المترجم استنتاج `N` تلقائيًا من مصفوفة ثابتة الطول `[f64; 2]` دون كتابته، ويرفض أي عملية تجمع أطوالًا أو وحدات غير متطابقة وقت الترجمة.
- **قيد Rust المستقرة:** لا تدعم `const generics` المستقرة حتى الآن **التعبيرات الحسابية الاعتباطية على المعاملات الثابتة** في التوقيعات (مثل إرجاع `[f64; N + 1]` أو `VecN<Unit, { N * 2 }>`)؛ فميزة `generic_const_exprs` ما تزال غير مستقرة (`nightly` فقط).

### خطأ قريب: جمع متجهين ببُعدين مختلفين (`E0308`)

```rust
use std::marker::PhantomData;
struct Meters;
struct VecN<Unit, const N: usize> { vals: [f64; N], _u: PhantomData<fn() -> Unit> }
impl<Unit, const N: usize> VecN<Unit, N> {
    fn new(vals: [f64; N]) -> Self { Self { vals, _u: PhantomData } }
    fn add(self, rhs: Self) -> Self { Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i])) }
}
// ❌ جمع متجه ثنائي الأبعاد مع متجه ثلاثي الأبعاد
let a = VecN::<Meters, 2>::new([1.0, 2.0]);
let b = VecN::<Meters, 3>::new([3.0, 4.0, 5.0]);
let _ = a.add(b); // خطأ ترجمة E0308: expected `VecN<Meters, 2>`, found `VecN<Meters, 3>`
```

**لماذا يفشل؟** لأن `const N` جزء من هوية النوع، فيرى المترجم `VecN<Meters, 2>` و `VecN<Meters, 3>` نوعين متنافرين تمامًا (**`E0308`**) دون أي فحص طول وقت التشغيل.

---

## تحذيرات أمنية حرجة عند تطبيق `Typestate` و `Newtype` في الإنتاج

1. **ثغرة القنوات الجانبية الزمنية (`Timing Side-Channel`) عند مقارنة الأسرار والرموز بـ `==` / `!=`:**
   - مقارنة السلاسل أو الشرائح عبر `token == expected` تتوقف فور أول بايت مختلف (**Short-Circuiting**)، ما يسرّب للمهاجم طول البادئة الصحيحة عبر قياس الفروق الدقيقة في زمن الاستجابة!
   - في الأنظمة الإنتاجية، **لا تقارن أبدًا رموز المصادقة أو مفاتيح API أو توقيعات HMAC بـ `==` أو `!=`**؛ استخدم حزمة **`subtle::ConstantTimeEq`** (التي تمنع أيضًا تحسينات LLVM من إعادة إدخال التفرّع، انظر [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md))، أو دالة مقارنة ثابتة الزمن على مستوى البايتات مع **`std::hint::black_box`** (حاجز تحسين يمنع المحسّن من طيّ العملية أو إعادة إدخال تفرّع مبكّر) في البيئات صفرية التبعيات.
   - في مساحة عمل هذا المرجع، توحّد [`examples/secret-primitives/`](../examples/secret-primitives/src/lib.rs) دالة `constant_time_eq_choice` المعيدة لـ `Choice` (المستخدمة في `AuthStore::verify` أثناء `Session::authenticate` داخل [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/src/lib.rs)) مع `Secret<T>` (`ZeroizeOnDrop` وحجب `[REDACTED]` في `Debug`/`Display` ومنع `PartialEq`):

```rust
// مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

assert!(constant_time_eq(b"s3cr3t", b"s3cr3t"));
assert!(!constant_time_eq(b"s3cr3t", b"s3cr3x"));
println!("ct_eq_verified=true");
// ct_eq_verified=true
```

2. **خطر اشتقاق `Clone` أو `Copy` أو `Default` على مقابض `Typestate` الأفينية:** تعتمد سلامة `Typestate` على استهلاك المقبض مرة واحدة عبر `self`؛ فاشتقاق `Clone` أو `Copy` يسمح باستنساخه قبل الانتقال وتكرار العملية (**Replay / State Duplication**)، بينما قد يبني `Default` حالة غير صالحة متجاوزًا `new`.

3. **ثغرة `#[derive(Deserialize)]` على `Newtype` ودور `From`/`TryFrom`:**
   توفّر المكتبة القياسية `From<T>` للتحويلات المضمونة النجاح و`TryFrom<T>` للتحويلات القابلة للفشل (`Result<Self, Self::Error>`). اشتقاق `Deserialize` مباشرةً على `struct ValidPort(u16);` يلتفّ حول `new` ويقبل `0` من JSON؛ والحل الإلزامي هو توجيه فك التسلسل عبر `TryFrom` باستخدام **`#[serde(try_from = "u16")]`**:

```rust
// [خارجي: يتطلب حزمة serde]
use serde::Deserialize;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(try_from = "u16")] // يمرّ حتميًا عبر TryFrom<u16> ويرفض القيم غير الصالحة!
#[repr(transparent)]
pub struct ValidPort(u16);

impl TryFrom<u16> for ValidPort {
    type Error = &'static str;
    fn try_from(p: u16) -> Result<Self, Self::Error> {
        if p >= 1024 { Ok(Self(p)) } else { Err("port must be >= 1024") }
    }
}
```

4. **فصل مصدر الحقيقة (`AuthStore`) وسجل التدقيق الخارجي (`AuditSink`) عن الجلسة:**
   - تمرير `Role` أو `expected_token` من المستدعي إلى `Session::new` أو `authenticate` ثغرة تصميمية قاتلة؛ إذ يستطيع أي مستدعٍ تمرير `Role::Admin` أو رمز متوقَّع مطابق لما أرسله! كما أن تخزين سجل التدقيق داخل `Session` يضيع سجلات الدخول الفاشلة فور إرجاع `Err` وإسقاط `self`.
   - في [`examples/level-02-auth-fsm/src/lib.rs`](../examples/level-02-auth-fsm/src/lib.rs)، يُفصل التحقق داخل مخزن داخلي **`AuthStore`** (يحمل الرمز السري و`Role` الموثوق)، ويُربط `Role` كنوع مرتبط `SessionState::Claims` على `Authenticated` فقط (`Unauthenticated::Claims = ()`)، بينما تُسجَّل كل المحاولات الناجحة والفاشلة في **`&dyn AuditSink`** خارجي دائم.

5. **حدود اختبارات التوثيق `compile_fail` في `rustc` المستقرة:**
   - اختبار التوثيق ```` ```compile_fail ```` في `rustdoc` على القناة المستقرة يتحقق فقط من أن الكود **فشل في الترجمة**، ولا يثبت رمز الخطأ الدقيق (`E0382` مقابل خطأ إملائي!)؛ لأن تقييد الرمز `compile_fail,E0382` ما يزال محصورًا في `nightly`. لفرض رموز الخطأ بدقة في CI، استخدم اختبارات واجهة المترجم (`trybuild`) أو أداة تحقق مخصصة تفحص خرج `rustc` (كما تفعل `scripts/verify_course.py` وحزمة [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/)).

---

## متى نختار `Typestate` وقت الترجمة، ومتى ننتقل إلى `enum` FSM وقت التشغيل؟

ليس كل انتقال حالة في هندسة الأنظمة والأمن مناسبًا لـ `Typestate`؛ القاعدة الحاسمة هي **هل تُعرف الحالة مسبقًا وقت الترجمة أم تُقرأ ديناميكيًا من التخزين أو الشبكة وقت التشغيل؟**

| النمط المعماري | أين تتحدد الحالة؟ | مثال عملي في مشروع المستوى الثاني | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Typestate` المختوم** | ثابتة خطيًا وقت الترجمة | `ReleaseGate<Pending>` → `ReleaseGate<Approved>` (و`Session` في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)) | بوابات النشر والمصادقة ومقابض الموارد التي يجب منع انتقالاتها غير المشروعة وقت الترجمة بصفر تكلفة تشغيلية |
| **`enum` FSM ديناميكي** | تُحمَّل وتُفكَّك من التخزين أو الشبكة وقت التشغيل | [`incident::IncidentStore`](../examples/level-02-auth-fsm/src/incident.rs): `Detected` → `Triaged` → `Contained` → `Resolved` | سجلات حوادث أمنية أو جلسات مستعادة أو قواعد جدار ناري/سياسات مختلطة الحالات تعيش معًا داخل `BTreeMap`/`Vec` وتتغير عبر طلبات متعددة |

---

## مقارنة: `Typestate` مفتوح مقابل محصَّن + `Builder` تقليدي مقابل `Typestate Builder`

| المعيار | تصميم مفتوح / `Builder` بـ `Option` | تصميم محصَّن بـ `mod sealed` + `Typestate Builder` + `const N` |
| --- | --- | --- |
| تزوير حالة `Approved` من حزمة خارجية | ممكن عند وجود حقل `pub` أو سمة مفتوحة | **مستحيل وقت الترجمة** (`E0277` + `E0451`) |
| نسيان حقل إلزامي في `Builder` | يُكتشف وقت التشغيل (`Err` / `panic!`) | **يُكتشف وقت الترجمة** (`E0599` على `build()`) |
| خلط الوحدات والأبعاد (`Meters` vs `Seconds`, `N=2` vs `3`) | ممكن بصمت مع `Vec<f64>` أو `u64` | **مستحيل** عبر `PhantomData<fn() -> Unit>` + `const N: usize` |
| فك تسلسل `Newtype` من مدخل غير موثوق | `#[derive(Deserialize)]` يتجاوز `new()` | **`#[serde(try_from = "...")]`** يفرض التحقق حتميًا |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يعمل؟** لأن قواعد الرؤية في Rust تُفحص على حدود الوحدة (`mod`)، فتغليف السمة الفائقة `sealed::Sealed` داخل وحدة خاصة وحجب الحقول وعلامات الحالة `pub struct Approved(())` يغلق كل طرق الإنشاء غير الشرعية دون أي كلفة تشغيلية.
- **متى يتوقف؟**
  - في **`Typestate Builder`:** إذا تجاوز عدد الحقول الإلزامية المستقلة 4–5 حقول، تتضخم معاملات النوع ورسائل الخطأ؛ عندها قسّم الإعداد إلى هياكل فرعية متماسكة أو استخدم `Builder` تقليديًا يُرجع `Result`.
  - في **`const generics`:** عندما يتحدد الطول **ديناميكيًا وقت التشغيل** (مثل حزمة قادمة من الشبكة) أو يتطلب تعبيرات حسابية على `N` غير مستقرة (`N + 1`)؛ عندها استخدم الشرائح `&[T]` أو `Vec<T>`.

## خطأ شائع

> **الخطأ:** الاكتفاء بإخفاء الحقول داخل `ReleaseGate<S>` مع ترك `pub trait ReleaseState {}` مفتوحة، أو إضافة `#[derive(Clone, Deserialize)]` على أنواع `Typestate`/`Newtype` بدافع الراحة.
> **التصحيح:** اختم السمة دائمًا عبر `mod sealed { pub trait Sealed {} }`، وامنع `Clone`/`Copy`/`Default` على المقابض الأفينية حتى لا تُستنسخ قبل الانتقال، ووجّه `serde` عبر `#[serde(try_from = "...")]` دائمًا.

## توقّع النتيجة

ما حجم علامة الحالة `release_hardened::Approved` وحجم `VecN<Meters, 3>` مقارنةً بـ `[f64; 3]`؟
```rust
use std::marker::PhantomData;
use std::mem::size_of;

mod release_hardened {
    pub struct Approved(());
}

struct Meters;
struct VecN<Unit, const N: usize> {
    vals: [f64; N],
    _u: PhantomData<fn() -> Unit>,
}

let v = VecN::<Meters, 3> { vals: [1.0, 2.0, 3.0], _u: PhantomData };
println!(
    "marker={} | VecN={} | array={} | first={}",
    size_of::<release_hardened::Approved>(),
    size_of::<VecN<Meters, 3>>(),
    size_of::<[f64; 3]>(),
    v.vals[0]
);
```
<details><summary>تحقق من توقعك</summary>

تطبع الشيفرة: `marker=0 | VecN=24 | array=24 | first=1`.
- علامة الحالة `pub struct Approved(());` تحتوي حقل وحدة خاصًا `()` حجمه **0 بايت** (ZST) فتمنع الإنشاء الخارجي دون أي كلفة في الذاكرة.
- `PhantomData<fn() -> Unit>` حجمه **0 بايت** أيضًا، لذا يتطابق `VecN<Meters, 3>` تمامًا مع `[f64; 3]` (`3 × 8 = 24` بايت).
</details>

## تحدي

ابنِ بانيًا مؤمَّنًا بالأنواع (`AuditClientBuilder<H, P>`) داخل وحدة `audit_builder` مع `mod sealed` وحالتَي `Unset(())` و`Set<T>(T)` بحيث تحمل `Set<T>` القيمة مباشرةً دون `Option` أو `unwrap_or_default()`، ويقبل `host(&str)` و`port(u16)` مع رفض المضيف الفارغ والمنفذ `0` بـ `Result`، وتكون دالة `build(self) -> AuditClient` متاحة فقط على `<Set<String>, Set<u16>>`. اختبر المسار الصالح في `main`.
<details><summary>الحل المقترح</summary>

```rust
mod audit_builder {
    mod sealed {
        pub trait Sealed {}
    }

    pub trait FieldState: sealed::Sealed {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    impl FieldState for Unset {}
    impl<T> FieldState for Set<T> {}

    pub struct AuditClient {
        host: String,
        port: u16,
    }

    impl AuditClient {
        pub fn summary(&self) -> String {
            format!("audit://{}:{}", self.host, self.port)
        }
    }

    pub struct AuditClientBuilder<H: FieldState, P: FieldState> {
        host: H,
        port: P,
    }

    impl AuditClientBuilder<Unset, Unset> {
        pub fn new() -> Self {
            Self { host: Unset(()), port: Unset(()) }
        }
    }

    impl<P: FieldState> AuditClientBuilder<Unset, P> {
        pub fn host(self, host: &str) -> Result<AuditClientBuilder<Set<String>, P>, &'static str> {
            if host.trim().is_empty() {
                return Err("empty host");
            }
            Ok(AuditClientBuilder { host: Set(host.into()), port: self.port })
        }
    }

    impl<H: FieldState> AuditClientBuilder<H, Unset> {
        pub fn port(self, port: u16) -> Result<AuditClientBuilder<H, Set<u16>>, &'static str> {
            if port == 0 {
                return Err("port must be non-zero");
            }
            Ok(AuditClientBuilder { host: self.host, port: Set(port) })
        }
    }

    impl AuditClientBuilder<Set<String>, Set<u16>> {
        pub fn build(self) -> AuditClient {
            AuditClient {
                host: self.host.0,
                port: self.port.0,
            }
        }
    }
}

fn main() {
    let client = audit_builder::AuditClientBuilder::new()
        .host("siem.corp")
        .unwrap()
        .port(8443)
        .unwrap()
        .build();
    assert_eq!(client.summary(), "audit://siem.corp:8443");
    println!("{}", client.summary());
    // audit://siem.corp:8443
}
```
</details>

---

- **تحصين حدود الرؤية إلزامي:** أبقِ حقول `Session<State>` ومُنشئاته خاصة، واجعل علامات الحالة `pub struct State(())`، واغلق سمة الحالة بـ **Sealed Trait** (`mod sealed`) حتى يستحيل تزوير الحالات خارج الوحدة (`E0277` + `E0451`).
- **الباني المؤمَّن (`Typestate Builder`)** ينقل التحقق من اكتمال الحقول الإلزامية من `Result`/`panic!` وقت التشغيل إلى فحص `E0599` وقت الترجمة بتكلفة 0 بايت.
- اجمع `PhantomData<fn() -> Unit>` مع `const N: usize` لفرض الوحدات والأبعاد وقت الترجمة (`E0308`)، مع الانتباه لعدم استقرار `generic_const_exprs` في Rust المستقرة.
- **قواعد الإنتاج الأمنية:** تجنّب `Clone`/`Copy`/`Default` على المقابض الأفينية، ولا تشتق `serde::Deserialize` على `Newtype` دون `#[serde(try_from = "...")]`، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`؛ وطبّق كل ذلك عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [Rust API Guidelines — Sealing Traits (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/future-proofing.html#c-sealed)، [The Rust Reference — Const Generics](https://doc.rust-lang.org/reference/items/generics.html#const-generics)، [Rust Design Patterns — Builder & Typestate](https://rust-unofficial.github.io/patterns/)، [Serde — Container Attributes (`try_from`)](https://serde.rs/container-attrs.html#try_from)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](02-typestate-and-invariants.md) | **التالي:** [2.3أ التعميم وقيود السمات](03a-generics-and-trait-bounds.md) | **الدليل:** [دليل المستوى](./README.md)
