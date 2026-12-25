# 2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع

نمط `Typestate` و`Newtype` **ينهار أمنيًا** عبر حدود الحزم إذا تُرك حقل `pub` أو سمة الحالة مفتوحة؛ فالتحصين الحقيقي يجمع بين **حدود الرؤية والسمات المختومة (`Sealed Traits`)**، و**الباني المؤمَّن (`Typestate Builder`)**، وإغلاق ثغرات الإنتاج (المقارنة ثابتة الزمن ومنع `Clone`/`Deserialize` غير المحروس).

**خريطة الدرس:** نبدأ بتشريح `mod sealed` والحقول الخاصة وعلامات `0` بايت، ثم **مثال عملي** مع أخطاء قريبة تثبت رفض التزوير (`E0277` و `E0451`)، ثم نبني **`Typestate Builder`** تدريجيًا، ونختم بتحذيرات الإنتاج (`constant_time_eq`، `#[serde(try_from)]`، `AuthStore`/`AuditSink`) والمفاضلة مع `enum` FSM استنادًا إلى `const generics` و`TryFrom` من [2.2](02-generics-and-trait-bounds.md) و[2.3](03-associated-types-and-trait-objects.md).

## 1. لماذا يحتاج `Typestate` إلى حدود رؤية وسمة مختومة (`mod sealed`)؟

في Rust، تُفحص قواعد الرؤية على حدود الوحدة (`mod`). إذا عرّفت `pub struct Approved;` بلا حقل خاص أو تركت `pub trait ReleaseState {}` مفتوحة، يستطيع أي مستدعٍ خارجي تزوير الحالة مباشرةً متجاوزًا بوابة الاعتماد.

اللبنة الأولى للتحصين هي **علامة حالة صفرية غير قابلة للإنشاء خارجيًا** عبر حقل وحدة خاص `()` داخل هيكل عام (`pub struct Approved(());`) — حجمها **0 بايت** بالضبط، لكنها تمنع البناء الحرفي من خارج الوحدة:

```rust
mod markers {
    pub struct Pending(());
    pub struct Approved(());
}

assert_eq!(std::mem::size_of::<markers::Pending>(), 0);
assert_eq!(std::mem::size_of::<markers::Approved>(), 0);
println!("marker_size={}B", std::mem::size_of::<markers::Approved>());
// marker_size=0B
```

واللبنة الثانية هي **السمة المختومة (`Sealed Trait`)**: نضع `pub trait Sealed {}` داخل وحدة **خاصة** `mod sealed` ثم نُورّثها كسمة فائقة (`pub trait ReleaseState: sealed::Sealed {}`). بذلك يستطيع الخارج قراءة `ReleaseState` واستخدامها في القيود، لكنه يعجز تمامًا عن تطبيقها على نوع مزوّر:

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
println!("sealed state accepted");
// sealed state accepted
```

## مثال عملي: بوابة النشر المحصَّنة بـ `mod sealed` والحقول الخاصة

الآن نجمع الطبقات الثلاث معًا داخل وحدة `release_hardened`: وحدة الختم الخاصة، علامات الحالات `0` بايت، وحقول `ReleaseGate` الخاصة مع بوابة الترقية الحصرية `approve(self, ...)`:

```rust
mod release_hardened {
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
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
        pub fn manifest(&self) -> String { format!("release:{}", self.service) }
    }
}

let approved = release_hardened::ReleaseGate::new("edge-api")
    .approve("release-ok")
    .expect("valid signoff");
assert_eq!(approved.manifest(), "release:edge-api");
println!("hardened={}", approved.manifest());
// hardened=release:edge-api
```

- **توقّع قبل القراءة:** ما الخطآن الدقيقان اللذان سيصدرهما المترجم إذا حاول كود خارجي تنفيذ `ReleaseState` لـ `ForgedOverride` أو بناء `ReleaseGate::<Approved>` حرفيًا؟

### خطأ قريب (Near-Miss): التحصين بالحقول الخاصة و `mod sealed` يرفض التزوير وقت الترجمة

أولًا، تمنع الوحدة الخاصة `mod sealed` أي كود خارجي من تنفيذ `ReleaseState` لنوع مزوّر:

```rust
mod release_hardened {
    mod sealed { pub trait Sealed {} }
    pub trait ReleaseState: sealed::Sealed {}
    pub struct Pending(());
    impl sealed::Sealed for Pending {}
    impl ReleaseState for Pending {}
}

// ❌ محاولة تنفيذ السمة المختومة لنوع خارجي
struct ForgedOverride;
impl release_hardened::ReleaseState for ForgedOverride {}
// خطأ ترجمة E0277: `ForgedOverride: Sealed` غير متحقق!
```

ثانيًا، تمنع الحقول الخاصة داخل `ReleaseGate` بناء `ReleaseGate<Approved>` حرفيًا من خارج الوحدة:

```rust
mod release_hardened {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait ReleaseState: sealed::Sealed {}
    pub struct Approved(());
    impl sealed::Sealed for Approved {}
    impl ReleaseState for Approved {}
    pub struct ReleaseGate<S: ReleaseState> { service: String, _state: PhantomData<fn() -> S> }
}

// ❌ محاولة بناء ReleaseGate<Approved> حرفيًا متجاوزًا approve(...)
let _forged = release_hardened::ReleaseGate::<release_hardened::Approved> {
    service: "prod-db".into(),         // خطأ ترجمة E0451: الحقل `service` خاص!
    _state: std::marker::PhantomData,  // خطأ ترجمة E0451: الحقل `_state` خاص!
};
```

**لماذا يفشل؟** لأن `mod sealed` وحدة خاصة لا يمكن استيراد `sealed::Sealed` من خارجها (**`E0277`**)، ولأن حقول `ReleaseGate` خاصة (**`E0451`**). بذلك يصبح المسار الشرعي الوحيد للوصول إلى `ReleaseGate<Approved>` هو المرور عبر `approve(...)`.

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

إذا ترك المطور حقلًا عامًا واحدًا (`pub service` أو `pub _state`) أو سمة حالة غير مختومة (`pub trait OpenState {}`), ينهار نموذج الثقة بالكامل دون أي تحذير من المترجم؛ إذ يفتح ذلك مسارَي تجاوز مباشرين:

```text
[ثغرة 1: حقل pub مكشوف]
  ReleaseGate { pub service, pub _state: PhantomData }
    --> أي مستدعٍ يبني ReleaseGate::<Approved> حرفيًا متجاوزًا approve(...)!

[ثغرة 2: سمة حالة مفتوحة بدون mod sealed]
  pub trait OpenState {}
    --> أي حزمة خارجية تكتب: impl OpenState for ForgedState {}
    --> وتحقن ReleaseGate<ForgedState> خارج آلة الحالة المعتمدة!
```

| نقطة الانهيار بدون تحصين | النتيجة في الكود الضعيف | كيف يوقفها التحصين الرباعي (المثبت أعلاه)؟ |
| --- | --- | --- |
| حقول الهيكل `pub` | بناء `ReleaseGate<Approved>` مباشر بلا اعتماد | حقول خاصة تُسقط التزوير بالخطأ **`E0451`** |
| سمة حالة غير مختومة | حقن `ForgedState` من خارج الوحدة | `mod sealed` يُسقط التنفيذ الخارجي بالخطأ **`E0277`** |
| علامة وحدة مكشوفة `pub struct Approved;` | تمرير قيم مصطنعة لعلامات الحالة | `pub struct Approved(());` بحقل خاص وحجم `0` بايت |

---

## الباني المؤمَّن بالأنواع (`Typestate Builder`): فرض الحقول الإلزامية وقت الترجمة

في نمط `Builder` التقليدي، تُخزَّن الحقول الإلزامية كـ `Option<T>` وتفشل `build()` وقت التشغيل بـ `Err` أو `panic!` (أو تُسقط قيمةً صامتة مثل `0` عبر `unwrap_or_default()`). بدمج **`Typestate`** مع **`mod sealed`** وجعل حالة **`Set<T>(T)` تحمل القيمة مباشرةً** بدل `Option<T>`، تصبح حالة الحقل المفقود **غير قابلة للتمثيل** وتختفي `Option` و`unwrap_or_default()` و`Result` من `build(self)` بالكامل.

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

الفكرة المحورية أن `Unset(())` يشغل **0 بايت** بينما `Set<T>(T)` يحمل القيمة الفعلية مباشرةً بلا غلاف `Option`:

```rust
struct Unset(());
struct Set<T>(T);

let port_state = Set(443u16);
assert_eq!((std::mem::size_of::<Unset>(), std::mem::size_of::<Set<u16>>()), (0, 2));
println!("port={}", port_state.0);
// port=443
```

والآن نطبّق الشبكة كاملةً داخل وحدة `tls_builder` بحيث تقرأ `build(self)` القيمتين `self.host.0` و`self.port.0` مباشرةً بضمان كامل وقت الترجمة:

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

    pub struct TlsConfig { host: String, port: u16 }
    impl TlsConfig {
        pub fn endpoint(&self) -> String { format!("{}:{}", self.host, self.port) }
    }

    pub struct TlsConfigBuilder<H: FieldState, P: FieldState> { host: H, port: P }
    impl TlsConfigBuilder<Unset, Unset> {
        pub fn new() -> Self { Self { host: Unset(()), port: Unset(()) } }
    }
    impl<P: FieldState> TlsConfigBuilder<Unset, P> {
        pub fn host(self, host: &str) -> TlsConfigBuilder<Set<String>, P> {
            TlsConfigBuilder { host: Set(host.into()), port: self.port }
        }
    }
    impl<H: FieldState> TlsConfigBuilder<H, Unset> {
        pub fn port(self, port: u16) -> TlsConfigBuilder<H, Set<u16>> {
            TlsConfigBuilder { host: self.host, port: Set(port) }
        }
    }
    impl TlsConfigBuilder<Set<String>, Set<u16>> {
        pub fn build(self) -> TlsConfig { TlsConfig { host: self.host.0, port: self.port.0 } }
    }
}

let cfg = tls_builder::TlsConfigBuilder::new().host("api.internal").port(443).build();
assert_eq!(cfg.endpoint(), "api.internal:443");
println!("tls={}", cfg.endpoint());
// tls=api.internal:443
```

- حمل القيمة مباشرةً داخل `Set<T>(T)` يزيل `Option<T>` و`PhantomData` و`unwrap_or_default()` معًا؛ فلا وجود لوسم `None` ولا إمكانية لتسرب قيمة صفرية صامتة (`port: 0`)، مع بقاء الترتيب حرًا بين `.host(...)` و`.port(...)` ومنع تكرار الدالة نفسها مرتين.
- **توقّع قبل القراءة:** ما نوع الباني الناتج بعد استدعاء `.host("api.internal")` فقط دون `.port(...)`، ولماذا يرفض المترجم استدعاء `.build()` عليه؟

### خطأ قريب: استدعاء `build()` قبل ضبط حقل إلزامي

لأن `build()` معرَّفة حصريًا على `TlsBuilder<Set<String>, Set<u16>>`، فإن نسيان ضبط `port(...)` يُبقي النوع على `TlsBuilder<Set<String>, Unset>` فيرفض المترجم البناء قبل التشغيل:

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

    pub struct TlsConfigBuilder<H: FieldState, P: FieldState> { host: H, port: P }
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
let _cfg = tls_builder::TlsConfigBuilder::new()
    .host("api.internal")
    .build(); // خطأ ترجمة E0599: `build` غير معرّفة على TlsConfigBuilder<Set<String>, Unset>
```

**لماذا يفشل؟** الدالة `build` معرّفة حصريًا على `TlsConfigBuilder<Set<String>, Set<u16>>`؛ كما أن تعريف `host` على `<Unset, P>` يمنع حتى **تكرار ضبط الحقل نفسه مرتين** وقت الترجمة (**`E0599`**).

---

## تحذيرات أمنية حرجة عند تطبيق `Typestate` و `Newtype` في الإنتاج

1. **ثغرة القنوات الجانبية الزمنية (`Timing Side-Channel`) عند مقارنة الأسرار والرموز بـ `==` / `!=`:**
   - مقارنة السلاسل أو الشرائح عبر `token == expected` تتوقف فور أول بايت مختلف (**`Short-Circuiting`**)، ما يسرّب للمهاجم طول البادئة الصحيحة عبر قياس الفروق الدقيقة في زمن الاستجابة!
   - في الأنظمة الإنتاجية، **لا تقارن أبدًا رموز المصادقة أو مفاتيح API أو توقيعات HMAC بـ `==` أو `!=`**؛ استخدم حزمة **`subtle::ConstantTimeEq`** (انظر [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md))، أو دالة مقارنة ثابتة الزمن على مستوى البايتات مع **`std::hint::black_box`** في البيئات صفرية التبعيات.
   - في مساحة عمل هذا المرجع، توحّد [`examples/secret-primitives/`](../examples/secret-primitives/src/lib.rs) دالة `constant_time_eq_choice` (المستخدمة في `AuthStore::verify` داخل [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/src/lib.rs)) مع `Secret<T>` (`ZeroizeOnDrop` وحجب `[REDACTED]` في `Debug`/`Display` ومنع `PartialEq`).
   - **آلية البتات في `constant_time_eq`:** يحسب المعامل **`^`** (**XOR** بتّيًا) الفرق بين كل بايتين (`0` عند التطابق و`1` عند أي بتّ مختلف)، بينما يراكم المعامل **`|=`** (**OR** التراكمي، اختصار لـ `diff = diff | ...`) كل اختلاف داخل `diff` دون خروج مبكر (وعلى النحو نفسه يعمل نظيره **`^=`** لـ XOR التراكمي في خوارزميات التجزئة)، ثم نفحص `diff == 0` في النهاية:

```rust
// مقارنة تعليمية ثابتة الزمن بـ std فقط — في الإنتاج
// استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2)
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

assert!(constant_time_eq(b"s3cr3t", b"s3cr3t"));
assert!(!constant_time_eq(b"s3cr3t", b"s3cr3x"));
println!("ct_eq_verified=true");
// ct_eq_verified=true
```

2. **خطر اشتقاق `Clone` أو `Copy` أو `Default` على مقابض `Typestate` الأفينية:** تعتمد سلامة `Typestate` على استهلاك المقبض مرة واحدة عبر `self`؛ فاشتقاق `Clone` أو `Copy` يسمح باستنساخه قبل الانتقال وتكرار العملية (**`Replay / State Duplication`**)، بينما قد يبني `Default` حالة غير صالحة متجاوزًا `new`.

3. **فرض ثوابت `Newtype` عند كل بوابة إدخال عبر `TryFrom` و `FromStr`:**
   توفّر المكتبة القياسية `From<T>` للتحويلات المضمونة النجاح، و **`TryFrom<T>`** للتحويلات العددية القابلة للفشل (`Result<Self, Self::Error>`)، و **`FromStr`** للتحليل من النصوص (`"8080".parse::<ValidPort>()`). إبقاء حقل `ValidPort(u16)` خاصًا مع توجيه كل البناء عبر `TryFrom<u16>` و `FromStr` يمنع إنشاء منفذ غير صالح مثل `0` أو `80` (وعندما تتعلّم التسلسل بحزمة `serde` في المستوى 3، ستربط فك التسلسل بالبوابة نفسها تلقائيًا):

```rust
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct ValidPort(u16);

impl ValidPort {
    pub fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for ValidPort {
    type Error = &'static str;
    fn try_from(p: u16) -> Result<Self, Self::Error> {
        if p >= 1024 {
            Ok(Self(p))
        } else {
            Err("port must be >= 1024")
        }
    }
}

impl FromStr for ValidPort {
    type Err = &'static str;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let num = raw.parse::<u16>().map_err(|_| "invalid u16 port")?;
        Self::try_from(num)
    }
}

let p1 = ValidPort::try_from(8080).unwrap();
let p2: ValidPort = "8443".parse().unwrap();
assert_eq!((p1.get(), p2.get()), (8080, 8443));
assert!(ValidPort::try_from(80).is_err());
assert!("0".parse::<ValidPort>().is_err());
println!("ports={},{}", p1.get(), p2.get());
// ports=8080,8443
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

| المعيار | تصميم مفتوح / `Builder` بـ `Option` | تصميم محصَّن بـ `mod sealed` + `Typestate Builder` |
| --- | --- | --- |
| تزوير حالة `Approved` من حزمة خارجية | ممكن عند وجود حقل `pub` أو سمة مفتوحة | **مستحيل وقت الترجمة** (`E0277` + `E0451`) |
| نسيان حقل إلزامي في `Builder` | يُكتشف وقت التشغيل (`Err` / `panic!`) | **يُكتشف وقت الترجمة** (`E0599` على `build()`) |
| فك تسلسل `Newtype` من مدخل غير موثوق | `#[derive(Deserialize)]` يتجاوز `new()` | **`#[serde(try_from = "...")]`** يفرض التحقق حتميًا |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يعمل؟** لأن قواعد الرؤية في Rust تُفحص على حدود الوحدة (`mod`)، فتغليف السمة الفائقة `sealed::Sealed` داخل وحدة خاصة وحجب الحقول وعلامات الحالة `pub struct Approved(())` يغلق كل طرق الإنشاء غير الشرعية دون أي كلفة تشغيلية.
- **متى يتوقف `Typestate Builder`؟** إذا تجاوز عدد الحقول الإلزامية المستقلة 4–5 حقول، تتضخم معاملات النوع ورسائل الخطأ؛ عندها قسّم الإعداد إلى هياكل فرعية متماسكة أو استخدم `Builder` تقليديًا يُرجع `Result`.

## خطأ شائع

> **الخطأ:** الاكتفاء بإخفاء الحقول داخل `ReleaseGate<S>` مع ترك `pub trait ReleaseState {}` مفتوحة، أو إضافة `#[derive(Clone, Deserialize)]` على أنواع `Typestate`/`Newtype` بدافع الراحة.
> **التصحيح:** اختم السمة دائمًا عبر `mod sealed { pub trait Sealed {} }`، وامنع `Clone`/`Copy`/`Default` على المقابض الأفينية حتى لا تُستنسخ قبل الانتقال، ووجّه `serde` عبر `#[serde(try_from = "...")]` دائمًا.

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
    size_of::<states::Approved>(),
    size_of::<states::Unset>(),
    size_of::<states::Set<u16>>(),
    size_of::<u16>(),
);
```

<details><summary>تحقق من توقعك</summary>

تطبع الشيفرة: `approved=0 | unset=0 | set_u16=2 | u16=2`.
- علامتا `Approved(())` و`Unset(())` تحتويان حقل وحدة خاصًا `()` حجمه **0 بايت** (ZST) فتمنعان الإنشاء الخارجي دون أي كلفة في الذاكرة.
- `Set<u16>` يحمل القيمة `u16` مباشرةً دون غلاف `Option` (فيكون حجمه 2 بايت فقط، بينما `Option<u16>` يشغل 4 بايت!).
</details>

## تحدي

ابنِ بانيًا مؤمَّنًا بالأنواع (`AuditClientBuilder<H, P>`) داخل وحدة `audit_builder` مع `mod sealed` وحالتَي `Unset(())` و`Set<T>(T)` بحيث تحمل `Set<T>` القيمة مباشرةً دون `Option` أو `unwrap_or_default()`، ويقبل `host(&str)` و`port(u16)` مع رفض المضيف الفارغ والمنفذ `0` بـ `Result`، وتكون دالة `build(self) -> AuditClient` متاحة فقط على `<Set<String>, Set<u16>>`.

<details><summary>الحل المقترح</summary>

```rust
mod audit_builder {
    mod sealed { pub trait Sealed {} }
    pub trait FieldState: sealed::Sealed {}
    pub struct Unset(());
    pub struct Set<T>(T);
    impl sealed::Sealed for Unset {}
    impl<T> sealed::Sealed for Set<T> {}
    impl FieldState for Unset {}
    impl<T> FieldState for Set<T> {}
    pub struct AuditClient { host: String, port: u16 }
    impl AuditClient {
        pub fn summary(&self) -> String { format!("audit://{}:{}", self.host, self.port) }
    }
    pub struct AuditClientBuilder<H: FieldState, P: FieldState> { host: H, port: P }
    impl AuditClientBuilder<Unset, Unset> {
        pub fn new() -> Self { Self { host: Unset(()), port: Unset(()) } }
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
            AuditClient { host: self.host.0, port: self.port.0 }
        }
    }
}
let client = audit_builder::AuditClientBuilder::new()
    .host("siem.corp").unwrap().port(8443).unwrap().build();
assert_eq!(client.summary(), "audit://siem.corp:8443");
println!("{}", client.summary());
// audit://siem.corp:8443
```
</details>

---

- **تحصين حدود الرؤية إلزامي:** أبقِ حقول `Session<State>` ومُنشئاته خاصة، واجعل علامات الحالة `pub struct State(())`، واغلق سمة الحالة بـ **Sealed Trait** (`mod sealed`) حتى يستحيل تزوير الحالات خارج الوحدة (`E0277` + `E0451`).
- **الباني المؤمَّن (`Typestate Builder`)** ينقل التحقق من اكتمال الحقول الإلزامية من `Result`/`panic!` وقت التشغيل إلى فحص `E0599` وقت الترجمة بتكلفة 0 بايت.
- **قواعد الإنتاج الأمنية:** تجنّب `Clone`/`Copy`/`Default` على المقابض الأفينية، ولا تشتق `serde::Deserialize` على `Newtype` دون `#[serde(try_from = "...")]`، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`؛ وطبّق كل ذلك عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [Rust API Guidelines — Sealing Traits (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/future-proofing.html#c-sealed)، [Rust Design Patterns — Builder & Typestate](https://rust-unofficial.github.io/patterns/)، [Serde — Container Attributes (`try_from`)](https://serde.rs/container-attrs.html#try_from)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **التالي:** [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](07-collections-complexity-and-hashing.md) | **الدليل:** [دليل المستوى](./README.md)
