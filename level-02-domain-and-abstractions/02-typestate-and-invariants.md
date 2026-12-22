# 2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، والبرمجة على مستوى الأنواع

بدل فحص صحة البيانات وترتيب العمليات والأبعاد وقت التشغيل بعبارات `if` متناثرة، ينقل **`Newtype`** و **`Typestate`** و**البرمجة على مستوى الأنواع (Type-Level Programming)** بدمج **`PhantomData`** و **`const generics`** قواعد النطاق والأمن إلى **نظام الأنواع** بصفر تكلفة زمنية.

**خريطة الدرس:** نبدأ بالمثال العملي الموحّد لـ `Newtype` و `Typestate` و `const N: usize`، ثم نفكّك من المبادئ الأولى لماذا يحتاج المترجم `PhantomData<T>` (`E0392`)، ثم نضبط **التباين (Variance)** ومنع تسرّب السمات التلقائية (`Send`/`Sync`) عبر `PhantomData<fn() -> State>`، ثم نتحقق من ضمانات التخطيط الثنائي بـ **`#[repr(transparent)]`**، وبعدها نفكّك **الانتقالات الخطية/الأفينية (Affine Transitions)** وقيود **`const N: usize`**، ونختم بـ **تحصين حدود الرؤية (`Visibility Boundaries`) والسمات المختومة (`Sealed Traits`)** لمنع تزوير الحالات المميّزة عبر حدود الحزم.

## مثال عملي

```rust
use std::marker::PhantomData;

// 1) Newtype: يمنع خلط المعرفات ويفرض صحة القيمة عند الإنشاء فقط (Parse, don't validate)
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
struct ValidPort(u16);
impl ValidPort {
    fn new(p: u16) -> Option<Self> { (p >= 1024).then_some(Self(p)) }
    fn get(self) -> u16 { self.0 }
}

// 2) Typestate: حالات فارغة (0 بايت) محصَّنة داخل وحدة وسمة مختومة تتحكم في العمليات وقت الترجمة
mod auth {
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

    pub struct Session<State: SessionState> {
        user: String,
        _state: PhantomData<fn() -> State>,
    }

    impl Session<Unauthenticated> {
        pub fn new(user: &str) -> Self {
            Self { user: user.into(), _state: PhantomData }
        }

        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
            // ملاحظة أمنية: `==` هنا للتوضيح التعليمي فقط؛ في الإنتاج استخدم مقارنة ثابتة الزمن (انظر التحذير أدناه)
            if token == "s3cr3t" {
                Ok(Session { user: self.user, _state: PhantomData })
            } else {
                Err("رمز غير صالح")
            }
        }
    }

    impl Session<Authenticated> {
        pub fn read_secret(&self) -> String {
            format!("بيانات حساسة للمستخدم {}", self.user)
        }
    }
}

// 3) Type-Level Programming: دمج PhantomData (وحدة/بُعد) مع const generics (حجم ثابت) بصفر تكلفة
struct Meters;
struct VecN<Unit, const N: usize> { vals: [f64; N], _u: PhantomData<fn() -> Unit> }
impl<Unit, const N: usize> VecN<Unit, N> {
    fn new(vals: [f64; N]) -> Self { Self { vals, _u: PhantomData } }
    fn add(self, rhs: Self) -> Self { Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i])) }
}

fn main() {
    let port = ValidPort::new(8080).unwrap();
    let sess = auth::Session::new("alice").authenticate("s3cr3t").unwrap();
    let d = VecN::<Meters, 2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
    println!("port={} | {} | d={:?}", port.get(), sess.read_secret(), d.vals);
}
```

### خطأ قريب (Near-Miss)

```rust
mod auth {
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
        _s: PhantomData<fn() -> S>,
    }

    impl Session<Unauthenticated> {
        pub fn new() -> Self {
            Self { _s: PhantomData }
        }
    }

    impl Session<Authenticated> {
        pub fn read_secret(&self) -> &'static str {
            "top-secret"
        }
    }
}

// ❌ محاولة استدعاء read_secret على جلسة لم تُصادَق بعد
fn main() {
    let raw = auth::Session::new();
    println!("{}", raw.read_secret()); // خطأ ترجمة E0599: الدالة غير موجودة لهذا النوع!
}
```

**لماذا يفشل؟** الدالة `read_secret` معرّفة فقط على `Session<Authenticated>`؛ يستحيل نسيان المصادقة أو تجاوزها في أي مسار كود لأن البرنامج لن يُترجم أصلًا (**`E0599`**).

---

## تفكيك `PhantomData<T>`، الخطأ `E0392`، والتباين (`Variance`)

### 1. لماذا يرفض المترجم معامل النوع غير المستخدم (`E0392`)؟

يحتاج مترجم Rust لمعرفة علاقة كل معامل نوع `State` بالهيكل `Session<State>` كي يحدد ثلاث خصائص جوهرية: **التباين (Variance)**، وفحص التدمير (**Drop Check**)، وتوريث السمات التلقائية (**`Send`/`Sync`**). إذا أعلنت `struct Session<State>` دون استخدام `State` في أي حقل، يرفضه المترجم فورًا بالخطأ **`E0392`**:

```rust
// ❌ معامل النوع State غير مستخدم في أي حقل داخل الهيكل
struct BrokenSession<State> {
    user: String, // خطأ ترجمة E0392: type parameter `State` is never used
}
fn main() { let _ = BrokenSession::<()> { user: "alice".into() }; }
```

إضافة الحقل `_state: PhantomData<State>` تخبر المترجم «عامل الهيكل كأنه يحمل علاقة منطقية مع `State`» مع تكلفة **0 بايت** في الذاكرة (ZST — Zero-Sized Type).

### 2. فخ تسرّب السمات التلقائية: `PhantomData<State>` مقابل `PhantomData<fn() -> State>`

ليست كل صيغ `PhantomData` متكافئة! اختيار الصيغة الخاطئة قد يكسر قابلية استخدام نوعك عبر الخيوط:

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

struct LocalOnly(Rc<u8>); // Rc غير آمن للنقل بين الخيوط (!Send)
struct LeakySession<State> {
    user: String,
    _state: PhantomData<State>, // يعامل الهيكل كأنه يملك State فعليًا!
}
fn assert_send<T: Send>(_: &T) {}

// ❌ تسرّب !Send من العلامة الوهمية إلى الجلسة رغم أن الحقل الوحيد هو String
fn main() {
    let s: LeakySession<LocalOnly> = LeakySession { user: "alice".into(), _state: PhantomData };
    assert_send(&s); // خطأ ترجمة E0277: `Rc<u8>` cannot be sent between threads safely
}
```

**الإصلاح النظيف:** استبدال `PhantomData<State>` بـ **`PhantomData<fn() -> State>`** يجعل `State` **متغيرًا طرديًا (`Covariant`)** مع فصل العلامة تمامًا عن الملكية وفحص `Drop` وتسرّب السمات التلقائية (`Send`/`Sync`):

```rust
use std::marker::PhantomData;
use std::rc::Rc;

struct LocalOnly(Rc<u8>);
struct SafeSession<State> {
    user: String,
    _state: PhantomData<fn() -> State>, // لا ملكية -> لا تسرّب لـ !Send
}
fn assert_send<T: Send>(_: &T) {}

fn main() {
    let s: SafeSession<LocalOnly> = SafeSession { user: "alice".into(), _state: PhantomData };
    assert_send(&s); // ينجح! لأن fn() -> LocalOnly يحقق Send + Sync دائمًا
    let local = LocalOnly(Rc::new(1));
    println!("safe send session for {} (local={})", s.user, local.0);
}
```

---

## ضمان التخطيط الثنائي للـ `Newtype` عبر `#[repr(transparent)]`

بشكل افتراضي (`#[repr(Rust)]`)، **لا يضمن المترجم** أن هيكل `struct UserId(u64);` يمتلك نفس اتفاقية الاستدعاء (ABI) أو نفس التخطيط في الذاكرة لـ `u64` عند حدود FFI أو التحويلات منخفضة المستوى، حتى لو تطابق `size_of` اليوم.

إضافة **`#[repr(transparent)]`** على هيكل يحوي **حقلًا واحدًا غير صفري الحجم** (مع أي عدد من الحقول صفرية الحجم مثل `PhantomData`) تمنح ضمانًا رسميًا من المترجم بأن التمثيل والـ ABI **متطابقان 100%** مع الحقل الداخلي:

```text
#[repr(transparent)] struct TaggedPort<Tag> { raw: u16, _tag: PhantomData<fn() -> Tag> }

تخطيط الذاكرة والـ ABI:
┌───────────────┐
│   raw: u16    │  ← 2 بايت، محاذاة 2، نفس سجل المعالج لـ u16 تمامًا
└───────────────┘    (_tag: 0 بايت، يُزال كليًا)
```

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

fn main() {
    let p = TaggedPort::<Tls>::new(443);
    assert_eq!(size_of::<TaggedPort<Tls>>(), size_of::<u16>());
    assert_eq!(align_of::<TaggedPort<Tls>>(), align_of::<u16>());
    println!("tls_port={} ({}B)", p.raw(), size_of::<TaggedPort<Tls>>());
}
```

---

## الانتقالات الأفينية (`Affine Transitions`) وقيود `const N: usize`

### 1. آلة حالة أفينية: منع إعادة استخدام الحالة القديمة

لأن نظام الملكية في Rust **أفيني (Affine Type System)** — أي تُستهلك كل قيمة غير `Copy` **مرة واحدة على الأكثر** — فإن توقيع دالة الانتقال `fn authenticate(self, ...) -> Result<Session<Authenticated>, ...>` يستهلك `Session<Unauthenticated>` بالملكية (`self`). بمجرد حدوث الانتقال، يموت المقبض القديم ساكنًا ويستحيل إعادة تشغيل الانتقال (**Replay / Use-After-Transition**):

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

تقع كثير من المشاريع في فخ دقيق عند كتابة `#[derive(Debug)]` على `Session<State>`: يولّد ماكرو الاشتقاق تلقائيًا قيدًا زائفًا **`impl<State: Debug> Debug for Session<State>`** رغم أن الحقل `_state: PhantomData<fn() -> State>` صفري الحجم ولا يطبع أي قيمة وقت التشغيل! والنتيجة أن أي علامة حالة لا تطبّق `Debug` تعجز عن طباعة `Session<State>`، بل وقد يطبع `#[derive(Debug)]` حقولًا حساسة (مثل رموز الجلسة) في السجلات.

**الحل الصحيح:** نفّذ `std::fmt::Debug` **يدويًا** بدون اشتراط `State: Debug` (مع حجب الحقول السرية إن وُجدت):

```rust
mod session {
    use std::fmt;
    use std::marker::PhantomData;

    mod sealed { pub trait Sealed {} }
    pub trait SessionState: sealed::Sealed {}
    pub struct Active(()); // لا يطبّق Debug عمدًا!
    impl sealed::Sealed for Active {}
    impl SessionState for Active {}

    pub struct Session<S: SessionState> {
        user: String,
        _state: PhantomData<fn() -> S>,
    }

    impl Session<Active> {
        pub fn new(user: &str) -> Self {
            Self { user: user.into(), _state: PhantomData }
        }
    }

    // تطبيق يدوي لـ Debug لا يفرض قيد `S: Debug` الزائف
    impl<S: SessionState> fmt::Debug for Session<S> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Session").field("user", &self.user).finish_non_exhaustive()
        }
    }
}

fn main() {
    let s = session::Session::new("alice");
    println!("{s:?}");
}
```

### 3. تفكيك `const N: usize` (Const Generics)

في `struct VecN<Unit, const N: usize> { vals: [f64; N], ... }`:
- **`const N: usize`** معامل ثابت وقت الترجمة يُعامل كجزء من **هوية النوع** نفسها؛ أي أن `VecN<Meters, 2>` و `VecN<Meters, 3>` **نوعان مختلفان تمامًا** يولّد لهما المترجم نسخًا مخصصة عبر `Monomorphization`.
- يستطيع المترجم استنتاج `N` تلقائيًا من مصفوفة ثابتة الطول `[f64; 2]` دون كتابته، ويرفض أي عملية تجمع أطوالًا غير متطابقة وقت الترجمة.
- **قيد Rust المستقرة:** لا تدعم `const generics` المستقرة حتى الآن **التعبيرات الحسابية الاعتباطية على المعاملات الثابتة** في التوقيعات (مثل إرجاع `[f64; N + 1]` أو `VecN<Unit, { N * 2 }>`)؛ فميزة `generic_const_exprs` ما تزال غير مستقرة (`nightly` فقط).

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

---

## حدود الرؤية (`Visibility Boundaries`) والسمات المختومة (`Sealed Traits`): منع تزوير حالات `Typestate`

> **تحذير أمني ومعماري (Principal-Level):** نمط `Typestate` و `Newtype` **ينهار أمنيًا بالكامل** عبر حدود الوحدات والحزم (`Crates`) إذا تركت الحقول `pub` أو تركت سمة الحالة (`SessionState`) مفتوحة للتنفيذ الخارجي؛ لأن أي مستدعٍ خارجي يستطيع عندها **تزوير حالة `Authenticated` مباشرةً** أو اختراع حالة مخصّصة `ForgedAdmin` متجاوزًا آلة الحالة بالكامل!

### أربع آليات إغلاق متكاملة لحدود الثقة

| آلية التحصين | ما الذي تمنعه بالضبط؟ | النمط المحصَّن في Rust |
| --- | --- | --- |
| **حقول خاصة (Private Fields)** | منع بناء `Session<Authenticated> { user, _state: PhantomData }` أو `ValidPort(0)` مباشرةً من خارج الوحدة | عدم وضع `pub` على حقول الهيكل (بما فيها `_state: PhantomData<...>`) |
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

### خطأ قريب (Near-Miss): التحصين بالحقول الخاصة و `mod sealed` يرفض التزوير وقت الترجمة

```rust
mod auth_hardened {
    use std::marker::PhantomData;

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

// ❌ محاولة تنفيذ السمة المختومة لنوع خارجي أو بناء Session<Authenticated> مباشرةً
struct ForgedAdmin;
impl auth_hardened::SessionState for ForgedAdmin {} // خطأ ترجمة E0277: `ForgedAdmin: Sealed` غير متحقق!

fn main() {
    let _forged = auth_hardened::Session::<auth_hardened::Authenticated> {
        user: "root".into(),               // خطأ ترجمة E0451: الحقل `user` خاص!
        _state: std::marker::PhantomData,  // خطأ ترجمة E0451: الحقل `_state` خاص!
    };
}
```

**لماذا يفشل؟** لأن `mod sealed` وحدة خاصة لا يمكن استيراد `sealed::Sealed` من خارجها، ولأن حقول `Session` خاصة، ولأن `Session::new` معرّفة فقط على `Session<Unauthenticated>`. بذلك يصبح المسار الشرعي الوحيد للوصول إلى `Session<Authenticated>` هو المرور عبر `authenticate(...)`!

### النمط المحصَّن القابل للتشغيل (`Sealed Trait` + حقول ومُنشئات خاصة)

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

        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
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

fn main() {
    let authed = auth_hardened::Session::new("alice")
        .authenticate("s3cr3t")
        .expect("valid token");
    assert_eq!(authed.read_secret(), "secret:alice");
    assert_eq!(std::mem::size_of::<auth_hardened::Authenticated>(), 0);
    println!("hardened={}", authed.read_secret());
}
```

### تحذيرات أمنية حرجة عند تطبيق `Typestate` و `Newtype` في الإنتاج

1. **ثغرة القنوات الجانبية الزمنية (`Timing Side-Channel`) عند مقارنة الأسرار والرموز بـ `==` / `!=`:**
   مقارنة السلاسل أو الشرائح عبر `token == expected` تتوقف فور أول بايت مختلف (**Short-Circuiting**)، ما يسرّب للمهاجم طول البادئة الصحيحة عبر قياس الفروق الدقيقة في زمن الاستجابة! في الأنظمة الإنتاجية، **لا تقارن أبدًا رموز المصادقة أو مفاتيح API أو توقيعات HMAC بـ `==` أو `!=`**؛ استخدم حزمة **`subtle::ConstantTimeEq`** (التي تمنع أيضًا تحسينات LLVM من إعادة إدخال التفرّع، انظر الدرس 9.2)، أو دالة مقارنة ثابتة الزمن على مستوى البايتات في البيئات صفرية التبعيات:

```rust
// دالة تعليمية صفرية التبعيات للمقارنة ثابتة الزمن (في الإنتاج استخدم `subtle::ConstantTimeEq`)
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    diff == 0
}

fn main() {
    assert!(constant_time_eq(b"s3cr3t", b"s3cr3t"));
    assert!(!constant_time_eq(b"s3cr3t", b"s3cr3x"));
    println!("ct_eq_verified=true");
}
```

2. **خطر اشتقاق `Clone` أو `Copy` أو `Default` على مقابض `Typestate` الأفينية:**
   قوة `Typestate` الأمنية تعتمد على أن المقبض **أحادي الاستخدام (`Affine`)** يُستهلك عند الانتقال (`self`). إذا أضفت `#[derive(Clone)]` أو `#[derive(Copy)]` إلى `Session<Unauthenticated>` أو `Payment<Pending>`، يستطيع المستدعي استنساخ المقبض قبل الانتقال وتكرار العملية مرتين (**ثغرة إعادة الإرسال / تضاعف الحالة — Replay / State Duplication**)! كما أن اشتقاق `#[derive(Default)]` قد يبني حالة غير صالحة أو يقفز فوق مُنشئ التحقق (`new`).
3. **ثغرة `#[derive(Deserialize)]` على هياكل `Newtype` مع `serde`:**
   إضافة `#[derive(serde::Deserialize)]` مباشرةً على `struct ValidPort(u16);` **تلتفّ بالكامل حول المُنشئ الذكي `ValidPort::new`** لأن ماكرو `serde` يبني الهيكل مباشرةً من البيانات الخام — فيسمح لمدخل JSON مثل `0` بإنتاج `ValidPort(0)` غير صالح! الحل الإلزامي هو توجيه فك التسلسل عبر `TryFrom` باستخدام **`#[serde(try_from = "u16")]`** (أو كتابة `Deserialize` يدويًا):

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

---

## مقارنة: التحقق وقت التشغيل مقابل `Newtype` / `Typestate`

| المعيار | حقول خام + `if is_auth` | `Newtype` + `Typestate` |
| --- | --- | --- |
| وقت اكتشاف الخطأ | وقت التشغيل (وقد يُنسى في فرع نادر) | **وقت الترجمة (حتمي 100%)** |
| التكلفة في الذاكرة/المعالج | فحوصات متكررة + حقل `bool` | **صفر بايت وصفر تعليمات إضافية** (`PhantomData` = ZST) |
| ضمان الـ ABI مع FFI | غير مضمون في `#[repr(Rust)]` | **مضمون 100%** مع `#[repr(transparent)]` |
| خلط الوحدات والأبعاد (`Meters` vs `Seconds`, `N=2` vs `3`) | ممكن بصمت مع `Vec<f64>` أو `u64` | **مستحيل** عبر `PhantomData<fn() -> Unit>` + `const N: usize` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة "حلّل ولا تتحقق فقط" (Parse, don't validate):** أنشئ `ValidPort` مرة واحدة عند مدخل النظام؛ بعدها كل دالة تضمن صحته رياضيًا. وبدمج **`PhantomData<fn() -> Unit>`** مع **`const generics`** (`VecN<Unit, const N: usize>`) يرفض المترجم جمع وحدات أو أطوال مختلفة بصفر تكلفة ودون تسرّب `!Send`.
- **متى يتوقف؟** عندما تتحدد الحالة أو الحجم **ديناميكيًا وقت التشغيل** (مثل مصفوفة جلسات مختلطة أو طول قادم من الشبكة)؛ عندها استخدم `enum` أو `Vec`/شرائح، أو غلّف حالات `Typestate` داخل `enum` واحد عند الحدود الديناميكية.

## خطأ شائع

> **الخطأ:** استخدام `type UserId = u64;` ظنًا أنه يمنع خلطه مع `OrderId`، أو كتابة `PhantomData<State>` تلقائيًا لكل `Typestate`.
> **التصحيح:** `type` مجرد اسم مستعار (Type Alias) مطابق تمامًا لـ `u64`؛ للتمييز الصارم يجب تعريف `#[repr(transparent)] struct UserId(u64);`. ولحالات `Typestate` الوهمية فضّل `PhantomData<fn() -> State>` حتى لا يسرّب نوع الحالة `!Send`/`!Sync` إلى هيكلك.

## توقّع النتيجة

ما حجم `Session<Authenticated>` مقارنة بحجم `String` وحده؟
```rust
use std::mem::size_of_val;

mod auth {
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
        _s: PhantomData<fn() -> S>,
    }

    impl Session<Unauthenticated> {
        pub fn new(user: &str) -> Self {
            Self { user: user.into(), _s: PhantomData }
        }

        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
            if token == "s3cr3t" {
                Ok(Session { user: self.user, _s: PhantomData })
            } else {
                Err("invalid token")
            }
        }
    }

    impl Session<Authenticated> {
        pub fn user(&self) -> &String {
            &self.user
        }
    }
}

fn main() {
    let s = auth::Session::new("alice").authenticate("s3cr3t").unwrap();
    println!("String={} | Session={}", size_of_val(s.user()), size_of_val(&s));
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
}
```
</details>

---

- `Newtype` مع `#[repr(transparent)]` يمنع خلط القيم ويضمن تطابق التخطيط والـ ABI مع النوع الداخلي؛ أما `type` فمجرد اسم مستعار لا يحمي شيئًا.
- `PhantomData<fn() -> State>` تحل `E0392` بتكلفة **0 بايت** دون تسرّب `!Send`/`!Sync`، وتستهلك الانتقالات الأفينية (`self`) الحالة القديمة لمنع إعادة استخدامها (`E0382`).
- **تحصين حدود الرؤية والأمن إلزامي:** أبقِ حقول `Session<State>` ومُنشئاته خاصة، واغلق سمة الحالة بـ **Sealed Trait** (`mod sealed`)، وتجنّب `Clone`/`Copy`/`Default` على المقابض الأفينية، ولا تشتق `serde::Deserialize` مباشرةً على `Newtype` دون `#[serde(try_from = "...")]`، وقارن الأسرار دائمًا بزمن ثابت (`subtle::ConstantTimeEq`) لا بـ `==`.
- اجمع `PhantomData` مع `const N: usize` لفرض الوحدات والأبعاد وقت الترجمة، واستخدم `enum`/`Vec` عندما تتحدد الحالة ديناميكيًا؛ وطبّقها عمليًا مع التحصين الكامل في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rustonomicon — PhantomData & Subtyping](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rust Reference — Type Layout (`repr(transparent)`)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](01-structs-enums-and-adts.md) | **التالي:** [2.3أ التعميم وقيود السمات](03a-generics-and-trait-bounds.md)
