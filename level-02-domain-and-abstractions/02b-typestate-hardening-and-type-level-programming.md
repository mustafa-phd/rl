# 2.2ب تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع

نمط `Typestate` و`Newtype` **ينهار أمنيًا** عبر حدود الحزم إذا تُرك حقل `pub` أو سمة الحالة مفتوحة؛ فالتحصين الحقيقي يجمع بين **حدود الرؤية والسمات المختومة (`Sealed Traits`)**، و **`Typestate Builder`**، و **`const generics`** مع إغلاق ثغرات الإنتاج (المقارنة ثابتة الزمن ومنع `Clone`/`Deserialize` غير المحروس).

**خريطة الدرس:** نبدأ بالجلسة المحصَّنة بـ `mod sealed` والمتجه `VecN<Unit, const N: usize>`، ثم نعرض آليات الإغلاق الأربع، و`Typestate Builder`، وحدود `const generics`، ونختم بتحذيرات الإنتاج (`Timing Side-Channel`، `AuthStore`/`AuditSink`، حدود `compile_fail`) والمفاضلة المعمارية مع `enum` FSM وسجل الخطافات (`HookRegistry`).

## مثال عملي

```rust
use std::marker::PhantomData;

// 1) Typestate محصَّن: وحدة مغلقة + سمة مختومة (mod sealed) + حقول خاصة + علامات غير قابلة للإنشاء خارجيًا
mod auth_hardened {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SessionState: sealed::Sealed {}

    pub struct Unauthenticated(());
    pub struct Authenticated(());
    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for Authenticated {}
    impl SessionState for Unauthenticated {}
    impl SessionState for Authenticated {}

    pub struct Session<S: SessionState> {
        user: String,
        _state: PhantomData<fn() -> S>,
    }

    impl Session<Unauthenticated> {
        pub fn new(user: &str) -> Self {
            Self { user: user.into(), _state: PhantomData }
        }

        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
            // في الإنتاج استخدم مقارنة ثابتة الزمن (انظر قسم التحذيرات الأمنية أدناه)
            if token == "s3cr3t" {
                Ok(Session { user: self.user, _state: PhantomData })
            } else {
                Err("invalid token")
            }
        }
    }

    impl Session<Authenticated> {
        pub fn read_secret(&self) -> String {
            format!("secret:{}", self.user)
        }
    }
}

// 2) البرمجة على مستوى الأنواع: دمج PhantomData (وحدة/بُعد) مع const generics (طول ثابت) بصفر تكلفة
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

fn main() {
    let authed = auth_hardened::Session::new("alice")
        .authenticate("s3cr3t")
        .expect("valid token");
    let d = VecN::<Meters, 2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
    assert_eq!(authed.read_secret(), "secret:alice");
    assert_eq!(std::mem::size_of::<auth_hardened::Authenticated>(), 0);
    println!("hardened={} | d={:?}", authed.read_secret(), d.vals);
}
```

- `auth_hardened` يغلق أربعة منافذ تزوير معًا: `mod sealed` يمنع تنفيذ `SessionState` خارجيًا، والحقول الخاصة تمنع البناء الحرفي للهيكل، و`Authenticated(())` يمنع إنشاء العلامة من الخارج مع بقاء حجمها `0` بايت.
- `VecN<Unit, const N: usize>` يدمج العلامة الصفرية (`PhantomData<fn() -> Unit>`) مع طول ثابت في هوية النوع (`const N`)، فيمنع جمع وحدات أو أبعاد مختلفة وقت الترجمة.
- **توقّع قبل القراءة:** ما الخطآن الدقيقان اللذان سيصدرهما المترجم إذا حاول كود خارجي تنفيذ `SessionState` لـ `ForgedAdmin` أو بناء `Session::<Authenticated>` حرفيًا؟

### خطأ قريب (Near-Miss): التحصين بالحقول الخاصة و `mod sealed` يرفض التزوير وقت الترجمة

أولًا، تمنع الوحدة الخاصة `mod sealed` أي كود خارجي من تنفيذ `SessionState` لنوع مزوّر:

```rust
mod auth_hardened {
    mod sealed {
        pub trait Sealed {}
    }

    // سمة عامة للقراءة/القيود فقط، لكن يستحيل تنفيذها خارج هذه الوحدة لأن sealed خاص
    pub trait SessionState: sealed::Sealed {}

    pub struct Unauthenticated(());
    pub struct Authenticated(());
    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for Authenticated {}
    impl SessionState for Unauthenticated {}
    impl SessionState for Authenticated {}
}

// ❌ محاولة تنفيذ السمة المختومة لنوع خارجي
struct ForgedAdmin;
impl auth_hardened::SessionState for ForgedAdmin {} // خطأ ترجمة E0277: `ForgedAdmin: Sealed` غير متحقق!

fn main() {}
```

ثانيًا، تمنع الحقول الخاصة داخل `Session` بناء `Session<Authenticated>` حرفيًا من خارج الوحدة:

```rust
mod auth_hardened {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SessionState: sealed::Sealed {}

    pub struct Unauthenticated(());
    pub struct Authenticated(());
    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for Authenticated {}
    impl SessionState for Unauthenticated {}
    impl SessionState for Authenticated {}

    pub struct Session<S: SessionState> {
        user: String,
        _state: PhantomData<fn() -> S>,
    }

    impl Session<Unauthenticated> {
        pub fn new(user: &str) -> Self {
            Self { user: user.into(), _state: PhantomData }
        }
    }
}

// ❌ محاولة بناء Session<Authenticated> حرفيًا متجاوزًا authenticate(...)
fn main() {
    let _forged = auth_hardened::Session::<auth_hardened::Authenticated> {
        user: "root".into(),               // خطأ ترجمة E0451: الحقل `user` خاص!
        _state: std::marker::PhantomData,  // خطأ ترجمة E0451: الحقل `_state` خاص!
    };
}
```

**لماذا يفشل؟** لأن `mod sealed` وحدة خاصة لا يمكن استيراد `sealed::Sealed` من خارجها (**`E0277`**)، ولأن حقول `Session` خاصة (**`E0451`**)، ولأن `Session::new` معرّفة فقط على `Session<Unauthenticated>`. بذلك يصبح المسار الشرعي الوحيد للوصول إلى `Session<Authenticated>` هو المرور عبر `authenticate(...)`.

---

## حدود الرؤية (`Visibility Boundaries`) والسمات المختومة (`Sealed Traits`)

> **تحذير أمني ومعماري (Principal-Level):** أي مستدعٍ خارجي يستطيع **تزوير حالة `Authenticated` مباشرةً** أو اختراع حالة مخصّصة `ForgedAdmin` متجاوزًا آلة الحالة بالكامل إذا تُرك حقل واحد `pub` أو سمة الحالة غير مختومة!

### أربع آليات إغلاق متكاملة لحدود الثقة

| آلية التحصين | ما الذي تمنعه بالضبط؟ | النمط المحصَّن في Rust |
| --- | --- | --- |
| **حقول خاصة (`Private Fields`)** | منع بناء `Session<Authenticated> { user, _state: PhantomData }` أو `ValidPort(0)` مباشرةً من خارج الوحدة | عدم وضع `pub` على حقول الهيكل (بما فيها `_state: PhantomData<...>`) |
| **مُنشئات خاصة ومقيّدة (`pub(crate)` / Entry-Only `pub fn new`)** | منع قفز المستدعي إلى حالة متقدمة دون المرور بالانتقالات الشرعية | توفير `pub fn new(...)` على الحالة الابتدائية `Session<Unauthenticated>` فقط، وحصر الدوال المساعدة بـ `pub(crate)` |
| **علامات حالة غير قابلة للإنشاء خارجيًا** | منع المستدعي من تمرير قيم مصطنعة لعلامات الحالة | `pub struct Authenticated(());` (حقل وحدة خاص، يظل حجمه **0 بايت**) |
| **السمات المختومة (`Sealed Traits`) عبر `mod sealed`** | منع أي حزمة خارجية من كتابة `impl SessionState for ForgedState {}` وحقن حالة غريبة في `Session<State: SessionState>` | `mod sealed { pub trait Sealed {} }` مع `pub trait SessionState: sealed::Sealed {}` |

### ثغرة الانهيار بدون تحصين (كيف يُزوَّر `Typestate` عند وجود حقل `pub` أو سمة مفتوحة؟)

في الكود التالي، يظن المطور أنه حمى الجلسة بـ `Typestate`، لكن حقلًا عامًا واحدًا (`pub`) وسمة حالة غير مختومة (`pub trait OpenState`) يسمحان لأي وحدة خارجية بتجاوز المصادقة بالكامل:

```rust
// typestate-lint: allow (intentional unsealed bypass demo)
mod auth_vulnerable {
    use std::marker::PhantomData;

    pub trait OpenState {} // ⚠️ سمة مفتوحة: أي وحدة خارجية تستطيع تنفيذها!
    pub struct Authenticated;
    impl OpenState for Authenticated {}

    pub struct Session<S: OpenState> {
        pub user: String,                   // ⚠️ حقل عام يفتح التزوير المباشر!
        pub _state: PhantomData<fn() -> S>, // ⚠️ يسمح ببناء Session<Authenticated> بلا مصادقة!
    }

    impl Session<Authenticated> {
        pub fn read_secret(&self) -> String {
            format!("secret:{}", self.user)
        }
    }
}

// ⚠️ ثغرة معمارية: مستدعٍ خارجي يزوّر Session<Authenticated> ويخترع حالة ForgedState!
struct ForgedState;
impl auth_vulnerable::OpenState for ForgedState {}

fn main() {
    let forged = auth_vulnerable::Session::<auth_vulnerable::Authenticated> {
        user: "root".into(),
        _state: std::marker::PhantomData,
    };
    let _custom: auth_vulnerable::Session<ForgedState> = auth_vulnerable::Session {
        user: "attacker".into(),
        _state: std::marker::PhantomData,
    };
    assert_eq!(forged.read_secret(), "secret:root"); // تم تجاوز المصادقة بالكامل!
    println!("bypassed={}", forged.read_secret());
}
```

---

## الباني المؤمَّن بالأنواع (`Typestate Builder`): فرض الحقول الإلزامية وقت الترجمة

في نمط `Builder` التقليدي، تُخزَّن الحقول الإلزامية كـ `Option<T>` وتفشل `build()` وقت التشغيل بـ `Err` أو `panic!` إذا نسي المستدعي ضبط حقل واحد. بدمج **`Typestate`** مع **`mod sealed`**، نجعل دالة `build(self)` **غير موجودة أصلًا** إلا عندما تصبح كل الحقول الإلزامية في حالة `Set`:
- بعكس `auth_vulnerable` أعلاه، يختم `tls_builder` حالتي `Missing(())` و`Set(())` عبر `mod sealed` ويخفي حقول الباني حتى يستحيل القفز إلى `<Set, Set>` دون تمرير القيم الفعلية.
- كل دالة ضبط تستهلك `self` وتنقل معامل نوع واحدًا فقط (`Missing -> Set`)، ما يزيل `Result` و`panic!` من `build(self)` بالكامل.

يعرض المخطط التالي شبكة الانتقالات المسموحة لباني الحقلين الإلزاميين وكيف يحصر المترجم `build(self)` في العقدة النهائية وحدها:

```text
                    .host(self, ..)
    <Missing, Missing> ───────────────► <Set, Missing>
           │                                   │
     .port(self, ..)                     .port(self, ..)
           ▼                                   ▼
    <Missing, Set>  ─────────────────►   <Set, Set> ──► .build(self) -> TlsConfig
                    .host(self, ..)
    (أي استدعاء لـ .build() قبل <Set, Set> أو تكرار .host() يُرفض وقت الترجمة بـ E0599)
```

يُجسّد المثال التالي تطبيق هذه الشبكة كاملًا داخل وحدة `tls_builder` مع ختم `FieldState` وحجب حقول الباني:

```rust
mod tls_builder {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait FieldState: sealed::Sealed {}
    pub struct Missing(());
    pub struct Set(());
    impl sealed::Sealed for Missing {}
    impl sealed::Sealed for Set {}
    impl FieldState for Missing {}
    impl FieldState for Set {}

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
        host: Option<String>,
        port: Option<u16>,
        _state: PhantomData<fn() -> (H, P)>,
    }

    impl TlsConfigBuilder<Missing, Missing> {
        pub fn new() -> Self {
            Self { host: None, port: None, _state: PhantomData }
        }
    }

    impl<P: FieldState> TlsConfigBuilder<Missing, P> {
        pub fn host(self, host: impl Into<String>) -> TlsConfigBuilder<Set, P> {
            TlsConfigBuilder { host: Some(host.into()), port: self.port, _state: PhantomData }
        }
    }

    impl<H: FieldState> TlsConfigBuilder<H, Missing> {
        pub fn port(self, port: u16) -> TlsConfigBuilder<H, Set> {
            TlsConfigBuilder { host: self.host, port: Some(port), _state: PhantomData }
        }
    }

    // `build` معرّفة فقط على `<Set, Set>`: يستحيل نسيان أي حقل إلزامي أو إرجاع Result!
    impl TlsConfigBuilder<Set, Set> {
        pub fn build(self) -> TlsConfig {
            TlsConfig {
                host: self.host.unwrap_or_default(),
                port: self.port.unwrap_or_default(),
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
}
```

- `PhantomData<fn() -> (H, P)>` يتتبع حالتين مستقلتين في علامة واحدة صفرية الحجم دون تسريب `!Send`، مع بقاء الترتيب حرًا بين `.host(...)` و`.port(...)`.
- حصر `host` على `<Missing, P>` وحصر `port` على `<H, Missing>` يمنع أيضًا تكرار استدعاء الدالة نفسها مرتين سهوًا في سلسلة البناء.
- **توقّع قبل القراءة:** ما نوع الباني الناتج بعد استدعاء `.host("api.internal")` فقط دون `.port(...)`، ولماذا يرفض المترجم استدعاء `.build()` عليه؟

### خطأ قريب: استدعاء `build()` قبل ضبط حقل إلزامي

```rust
mod tls_builder {
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait FieldState: sealed::Sealed {}
    pub struct Missing(());
    pub struct Set(());
    impl sealed::Sealed for Missing {}
    impl sealed::Sealed for Set {}
    impl FieldState for Missing {}
    impl FieldState for Set {}

    pub struct TlsConfigBuilder<H: FieldState, P: FieldState> {
        host: Option<String>,
        _state: PhantomData<fn() -> (H, P)>,
    }

    impl TlsConfigBuilder<Missing, Missing> {
        pub fn new() -> Self { Self { host: None, _state: PhantomData } }
    }

    impl<P: FieldState> TlsConfigBuilder<Missing, P> {
        pub fn host(self, host: &str) -> TlsConfigBuilder<Set, P> {
            TlsConfigBuilder { host: Some(host.into()), _state: PhantomData }
        }
    }

    impl TlsConfigBuilder<Set, Set> {
        pub fn build(self) -> String { self.host.unwrap_or_default() }
    }
}

// ❌ محاولة استدعاء build() قبل ضبط المنفذ (النوع ما يزال <Set, Missing>)
fn main() {
    let _cfg = tls_builder::TlsConfigBuilder::new()
        .host("api.internal")
        .build(); // خطأ ترجمة E0599: `build` غير معرّفة على TlsConfigBuilder<Set, Missing>
}
```

**لماذا يفشل؟** الدالة `build` معرّفة حصريًا على `TlsConfigBuilder<Set, Set>`؛ كما أن تعريف `host` على `<Missing, P>` يمنع حتى **تكرار ضبط الحقل نفسه مرتين** وقت الترجمة (**`E0599`**).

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
fn main() {
    let a = VecN::<Meters, 2>::new([1.0, 2.0]);
    let b = VecN::<Meters, 3>::new([3.0, 4.0, 5.0]);
    let _ = a.add(b); // خطأ ترجمة E0308: expected `VecN<Meters, 2>`, found `VecN<Meters, 3>`
}
```

**لماذا يفشل؟** لأن `const N` جزء من هوية النوع، فيرى المترجم `VecN<Meters, 2>` و `VecN<Meters, 3>` نوعين متنافرين تمامًا (**`E0308`**) دون أي فحص طول وقت التشغيل.

---

## تحذيرات أمنية حرجة عند تطبيق `Typestate` و `Newtype` في الإنتاج

1. **ثغرة القنوات الجانبية الزمنية (`Timing Side-Channel`) عند مقارنة الأسرار والرموز بـ `==` / `!=`:**
   - مقارنة السلاسل أو الشرائح عبر `token == expected` تتوقف فور أول بايت مختلف (**Short-Circuiting**)، ما يسرّب للمهاجم طول البادئة الصحيحة عبر قياس الفروق الدقيقة في زمن الاستجابة!
   - في الأنظمة الإنتاجية، **لا تقارن أبدًا رموز المصادقة أو مفاتيح API أو توقيعات HMAC بـ `==` أو `!=`**؛ استخدم حزمة **`subtle::ConstantTimeEq`** (التي تمنع أيضًا تحسينات LLVM من إعادة إدخال التفرّع، انظر [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md))، أو دالة مقارنة ثابتة الزمن على مستوى البايتات في البيئات صفرية التبعيات.
   - في مساحة عمل هذا المرجع، توحّد [`examples/secret-primitives/`](../examples/secret-primitives/src/lib.rs) دالة `constant_time_eq` (المستخدمة في `Session::authenticate` داخل [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/src/lib.rs)) إلى جانب غلاف `Secret<T>` بضمانات `ZeroizeOnDrop` وحجب `[REDACTED]` في `Debug`/`Display` ومنع `PartialEq`:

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

fn main() {
    assert!(constant_time_eq(b"s3cr3t", b"s3cr3t"));
    assert!(!constant_time_eq(b"s3cr3t", b"s3cr3x"));
    println!("ct_eq_verified=true");
}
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

## متى نختار `Typestate` وقت الترجمة، ومتى ننتقل إلى `enum` FSM أو سجل خطافات (`Hooks`)؟

ليس كل انتقال حالة في الأنظمة الحقيقية مناسبًا لـ `Typestate`؛ مهندس النظم يختار الأداة حسب **مكان تحديد الحالة ومدى انفتاح التوسيع**:

| النمط المعماري | أين تتحدد الحالة؟ | مثال عملي في مشروع المستوى الثاني | متى تختاره؟ |
| --- | --- | --- | --- |
| **`Typestate` المختوم** | ثابتة خطيًا وقت الترجمة | `Session<Unauthenticated>` → `Session<Authenticated>` → `Session<Revoked>` | بروتوكولات ومقابض قصيرة العمر حيث يضمن النظام التسلسل بصفر تكلفة |
| **`enum` FSM ديناميكي** | محفوظة في قاعدة بيانات وتُحمَّل وقت التشغيل | [`content::PostStore`](../examples/level-02-auth-fsm/src/content.rs): `Draft` → `InReview` → `Published` → `Archived` | سجلات مختلطة داخل `HashMap`/`Vec` تتغير حالتها عبر طلبات HTTP متعددة |
| **سجل خطافات (`HookRegistry`)** | إضافات مفتوحة تُسجَّل وقت التشغيل | [`hooks::HookRegistry`](../examples/level-02-auth-fsm/src/hooks.rs): `add_action` و`add_filter` عبر `HashMap<String, Vec<Box<dyn Fn...>>>` | أنظمة الإضافات وتمرير السلاسل أو الأحداث عبر خط معالجة قابل للتوسيع خارجيًا |

---

## مقارنة: `Typestate` مفتوح مقابل محصَّن + `Builder` تقليدي مقابل `Typestate Builder`

| المعيار | تصميم مفتوح / `Builder` بـ `Option` | تصميم محصَّن بـ `mod sealed` + `Typestate Builder` + `const N` |
| --- | --- | --- |
| تزوير حالة `Authenticated` من حزمة خارجية | ممكن عند وجود حقل `pub` أو سمة مفتوحة | **مستحيل وقت الترجمة** (`E0277` + `E0451`) |
| نسيان حقل إلزامي في `Builder` | يُكتشف وقت التشغيل (`Err` / `panic!`) | **يُكتشف وقت الترجمة** (`E0599` على `build()`) |
| خلط الوحدات والأبعاد (`Meters` vs `Seconds`, `N=2` vs `3`) | ممكن بصمت مع `Vec<f64>` أو `u64` | **مستحيل** عبر `PhantomData<fn() -> Unit>` + `const N: usize` |
| فك تسلسل `Newtype` من مدخل غير موثوق | `#[derive(Deserialize)]` يتجاوز `new()` | **`#[serde(try_from = "...")]`** يفرض التحقق حتميًا |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يعمل؟** لأن قواعد الرؤية في Rust تُفحص على حدود الوحدة (`mod`)، فتغليف السمة الفائقة `sealed::Sealed` داخل وحدة خاصة وحجب الحقول وعلامات الحالة `pub struct Authenticated(())` يغلق كل طرق الإنشاء غير الشرعية دون أي كلفة تشغيلية.
- **متى يتوقف؟**
  - في **`Typestate Builder`:** إذا تجاوز عدد الحقول الإلزامية المستقلة 4–5 حقول، تتضخم معاملات النوع ورسائل الخطأ؛ عندها قسّم الإعداد إلى هياكل فرعية متماسكة أو استخدم `Builder` تقليديًا يُرجع `Result`.
  - في **`const generics`:** عندما يتحدد الطول **ديناميكيًا وقت التشغيل** (مثل حزمة قادمة من الشبكة) أو يتطلب تعبيرات حسابية على `N` غير مستقرة (`N + 1`)؛ عندها استخدم الشرائح `&[T]` أو `Vec<T>`.

## خطأ شائع

> **الخطأ:** الاكتفاء بإخفاء الحقول داخل `Session<S>` مع ترك `pub trait SessionState {}` مفتوحة، أو إضافة `#[derive(Clone, Deserialize)]` على أنواع `Typestate`/`Newtype` بدافع الراحة.
> **التصحيح:** اختم السمة دائمًا عبر `mod sealed { pub trait Sealed {} }`، وامنع `Clone`/`Copy`/`Default` على المقابض الأفينية حتى لا تُستنسخ قبل الانتقال، ووجّه `serde` عبر `#[serde(try_from = "...")]` دائمًا.

## توقّع النتيجة

ما حجم علامة الحالة `auth_hardened::Authenticated` وحجم `VecN<Meters, 3>` مقارنةً بـ `[f64; 3]`؟
```rust
use std::marker::PhantomData;
use std::mem::size_of;

mod auth_hardened {
    pub struct Authenticated(());
}

struct Meters;
struct VecN<Unit, const N: usize> {
    vals: [f64; N],
    _u: PhantomData<fn() -> Unit>,
}

fn main() {
    let v = VecN::<Meters, 3> { vals: [1.0, 2.0, 3.0], _u: PhantomData };
    println!(
        "marker={} | VecN={} | array={} | first={}",
        size_of::<auth_hardened::Authenticated>(),
        size_of::<VecN<Meters, 3>>(),
        size_of::<[f64; 3]>(),
        v.vals[0]
    );
}
```
<details><summary>تحقق من توقعك</summary>

تطبع الشيفرة: `marker=0 | VecN=24 | array=24 | first=1`.
- علامة الحالة `pub struct Authenticated(());` تحتوي حقل وحدة خاصًا `()` حجمه **0 بايت** (ZST) فتمنع الإنشاء الخارجي دون أي كلفة في الذاكرة.
- `PhantomData<fn() -> Unit>` حجمه **0 بايت** أيضًا، لذا يتطابق `VecN<Meters, 3>` تمامًا مع `[f64; 3]` (`3 × 8 = 24` بايت).
</details>

## تحدي

ابنِ بانيًا مؤمَّنًا بالأنواع (`AuditClientBuilder<H, P>`) داخل وحدة `audit_builder` مع `mod sealed` وعلامتَي `Missing(())` و `Set(())`، بحيث يقبل `host(&str)` و `port(u16)` ويرفض `port == 0` بـ `Option` (أو `Result`)، وتكون دالة `build(self) -> AuditClient` متاحة فقط على `<Set, Set>`. اختبر المسار الصالح في `main`.
<details><summary>الحل المقترح</summary>

```rust
mod audit_builder {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait FieldState: sealed::Sealed {}
    pub struct Missing(());
    pub struct Set(());
    impl sealed::Sealed for Missing {}
    impl sealed::Sealed for Set {}
    impl FieldState for Missing {}
    impl FieldState for Set {}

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
        host: Option<String>,
        port: Option<u16>,
        _state: PhantomData<fn() -> (H, P)>,
    }

    impl AuditClientBuilder<Missing, Missing> {
        pub fn new() -> Self {
            Self { host: None, port: None, _state: PhantomData }
        }
    }

    impl<P: FieldState> AuditClientBuilder<Missing, P> {
        pub fn host(self, host: &str) -> Result<AuditClientBuilder<Set, P>, &'static str> {
            if host.trim().is_empty() {
                return Err("empty host");
            }
            Ok(AuditClientBuilder { host: Some(host.into()), port: self.port, _state: PhantomData })
        }
    }

    impl<H: FieldState> AuditClientBuilder<H, Missing> {
        pub fn port(self, port: u16) -> Result<AuditClientBuilder<H, Set>, &'static str> {
            if port == 0 {
                return Err("port must be non-zero");
            }
            Ok(AuditClientBuilder { host: self.host, port: Some(port), _state: PhantomData })
        }
    }

    impl AuditClientBuilder<Set, Set> {
        pub fn build(self) -> AuditClient {
            AuditClient {
                host: self.host.unwrap_or_default(),
                port: self.port.unwrap_or_default(),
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
}
```
</details>

---

- **تحصين حدود الرؤية إلزامي:** أبقِ حقول `Session<State>` ومُنشئاته خاصة، واجعل علامات الحالة `pub struct State(())`، واغلق سمة الحالة بـ **Sealed Trait** (`mod sealed`) حتى يستحيل تزوير الحالات خارج الوحدة (`E0277` + `E0451`).
- **الباني المؤمَّن (`Typestate Builder`)** ينقل التحقق من اكتمال الحقول الإلزامية من `Result`/`panic!` وقت التشغيل إلى فحص `E0599` وقت الترجمة بتكلفة 0 بايت.
- اجمع `PhantomData<fn() -> Unit>` مع `const N: usize` لفرض الوحدات والأبعاد وقت الترجمة (`E0308`)، مع الانتباه لعدم استقرار `generic_const_exprs` في Rust المستقرة.
- **قواعد الإنتاج الأمنية:** تجنّب `Clone`/`Copy`/`Default` على المقابض الأفينية، ولا تشتق `serde::Deserialize` على `Newtype` دون `#[serde(try_from = "...")]`، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`؛ وطبّق كل ذلك عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [Rust API Guidelines — Sealing Traits (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/future-proofing.html#c-sealed)، [The Rust Reference — Const Generics](https://doc.rust-lang.org/reference/items/generics.html#const-generics)، [Rust Design Patterns — Builder & Typestate](https://rust-unofficial.github.io/patterns/)، [Serde — Container Attributes (`try_from`)](https://serde.rs/container-attrs.html#try_from)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](02-typestate-and-invariants.md) | **التالي:** [2.3أ التعميم وقيود السمات](03a-generics-and-trait-bounds.md) | **الدليل:** [دليل المستوى](./README.md)
