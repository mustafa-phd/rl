# 2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة

بدل فحص صحة البيانات وترتيب العمليات وقت التشغيل بعبارات `if` متناثرة، ينقل **`Newtype`** و **`Typestate`** قواعد النطاق والأمن إلى **نظام الأنواع** بصفر تكلفة زمنية؛ بحيث تصبح الحالات غير الصالحة مستحيلة الترجمة أصلًا.

**خريطة الدرس:** نبدأ بالمثال العملي الموحّد لـ `Newtype` و`Typestate`، ثم نفكّك خطأ `E0392` وضبط التباين عبر `PhantomData<fn() -> State>`، وتطابق التخطيط بـ `#[repr(transparent)]`، ونختم بالانتقالات الأفينية وفخ `#[derive(Debug)]` قبل [الدرس 2.2ب](02b-typestate-hardening-and-type-level-programming.md).

## مثال عملي

```rust
// 1) Newtype: يمنع خلط المعرفات ويفرض صحة القيمة عند الإنشاء فقط (Parse, don't validate)
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
struct ValidPort(u16);
impl ValidPort {
    fn new(p: u16) -> Option<Self> { (p >= 1024).then_some(Self(p)) }
    fn get(self) -> u16 { self.0 }
}

// 2) Typestate: حالات صفرية الحجم (0 بايت) محصَّنة داخل وحدة وسمة مختومة تتحكم في العمليات وقت الترجمة
mod auth {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait SessionState: sealed::Sealed {}

    pub struct Unauthenticated(());
    pub struct Authenticated(());
    pub struct Revoked(());
    impl sealed::Sealed for Unauthenticated {}
    impl sealed::Sealed for Authenticated {}
    impl sealed::Sealed for Revoked {}
    impl SessionState for Unauthenticated {}
    impl SessionState for Authenticated {}
    impl SessionState for Revoked {}

    pub struct Session<State: SessionState> {
        user: String,
        _state: PhantomData<fn() -> State>,
    }

    impl Session<Unauthenticated> {
        pub fn new(user: &str) -> Self {
            Self { user: user.into(), _state: PhantomData }
        }

        pub fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
            // ملاحظة أمنية: `==` هنا للتوضيح التعليمي فقط؛ في الإنتاج استخدم مخزن هوية ومقارنة ثابتة الزمن (انظر 2.2ب)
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

        pub fn revoke(self) -> Session<Revoked> {
            Session { user: self.user, _state: PhantomData }
        }
    }
}

fn main() {
    let port = ValidPort::new(8080).unwrap();
    let sess = auth::Session::new("alice").authenticate("s3cr3t").unwrap();
    println!("port={} | {}", port.get(), sess.read_secret());
    let _revoked = sess.revoke(); // يستهلك الجلسة نهائيًا ويمنع أي read_secret بعدها
}
```

- `ValidPort(u16)` مع `#[repr(transparent)]` يفرض قاعدة النطاق (`p >= 1024`) عند نقطة الإنشاء الوحيدة (*Parse, don't validate*)، فلا تحتاج الدوال المستهلِكة إلى إعادة التحقق.
- `mod sealed` و`PhantomData<fn() -> State>` يغلقان الحالات الثلاث (`Unauthenticated` → `Authenticated` → `Revoked`) بصفر بايت إضافية، ويحصران `read_secret()` و`revoke()` على `Session<Authenticated>` فقط (وللتحصين الإنتاجي بمخزن هوية `AuthStore` وسجل تدقيق خارجي `AuditSink` راجع [الدرس 2.2ب](02b-typestate-hardening-and-type-level-programming.md) و[`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)).

يوضح المخطط التالي كيف يفرض `Typestate` المختوم انتقالًا خطيًا أحادي الاتجاه يستهلك الحالة السابقة بالملكية (`self`) ويمنع القفز أو التزوير وقت الترجمة:

```text
  Session::new(user)          authenticate(self, token)         revoke(self)
  ──────────────────► ┌─────────────────────────┐ ───────────► ┌───────────────────────┐ ──────────► ┌──────────────────┐
                      │ Session<Unauthenticated>│              │ Session<Authenticated>│             │ Session<Revoked> │
                      └─────────────────────────┘              └───────────────────────┘             └──────────────────┘
                        ✗ read_secret()  -> E0599                ✓ read_secret(&self)                  ✗ read_secret() -> E0599
                        ✗ تزوير الحقول   -> E0451                ✗ إعادة authenticate -> E0382         ✗ إعادة استخدام  -> E0382
```

- **توقّع قبل القراءة:** ماذا يحدث عند استدعاء `read_secret()` مباشرةً على `auth::Session::new()` قبل المرور بـ `authenticate(...)`؟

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
- لا يستنتج المترجم هذه الخصائص افتراضيًا لأن أي تخمين خاطئ قد يفتح ثغرة سلامة ذاكرة في أعمار المراجع (`Variance`) أو نقلًا غير آمن بين الخيوط (`Send`/`Sync`).

```rust
// ❌ معامل النوع State غير مستخدم في أي حقل داخل الهيكل
struct BrokenSession<State> {
    user: String, // خطأ ترجمة E0392: type parameter `State` is never used
}
fn main() { let _ = BrokenSession::<()> { user: "alice".into() }; }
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
- **سبب الفشل في `LeakySession`:** الصيغة `PhantomData<State>` تعلن ملكية منطقية لـ `LocalOnly(Rc<u8>)` فيُورّث `!Send` ويُفعّل فحص `Drop` رغم أن `State` لا يُخزَّن فعليًا.
- **سبب النجاح في `SafeSession`:** مؤشر الدالة `fn() -> State` يحقق `Send + Sync` دائمًا بغض النظر عن `State`، فيعزل خصائص التزامن لـ `SafeSession` عن علامة الحالة.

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

fn main() {
    let p = TaggedPort::<Tls>::new(443);
    assert_eq!(size_of::<TaggedPort<Tls>>(), size_of::<u16>());
    assert_eq!(align_of::<TaggedPort<Tls>>(), align_of::<u16>());
    println!("tls_port={} ({}B)", p.raw(), size_of::<TaggedPort<Tls>>());
}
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

تقع كثير من المشاريع في فخ دقيق عند كتابة `#[derive(Debug)]` على `Session<State>`: يولّد ماكرو الاشتقاق تلقائيًا قيدًا زائفًا **`impl<State: Debug> Debug for Session<State>`** رغم أن الحقل `_state: PhantomData<fn() -> State>` صفري الحجم ولا يطبع أي قيمة وقت التشغيل! والنتيجة أن أي علامة حالة لا تطبّق `Debug` تعجز عن طباعة `Session<State>`، بل وقد يطبع `#[derive(Debug)]` حقولًا حساسة (مثل رموز الجلسة) في السجلات.

**الحل الصحيح:** نفّذ `std::fmt::Debug` **يدويًا** بدون اشتراط `State: Debug` (مع حجب الحقول السرية إن وُجدت):
- استخدام `finish_non_exhaustive()` يوضّح صراحةً وجود حقول مخفية دون تسريب أي أسرار أو رموز جلسة إلى سجلات الأعطال و`tracing`.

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
- `PhantomData<fn() -> State>` تحل `E0392` بتكلفة **0 بايت** دون تسرّب `!Send`/`!Sync` أو Drop Check، وتستهلك الانتقالات الأفينية (`self`) الحالة القديمة لمنع إعادة استخدامها (`E0382`).
- نفّذ `fmt::Debug` يدويًا على هياكل `Typestate` لتفادي قيد `State: Debug` الزائف وحجب الحقول الحساسة.
- لتحصين `Typestate` ضد التزوير عبر حدود الحزم وبناء `Typestate Builder` ودمج `const generics`، انتقل إلى [الدرس 2.2ب](02b-typestate-hardening-and-type-level-programming.md)، ثم طبّقها عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rustonomicon — PhantomData & Subtyping](https://doc.rust-lang.org/nomicon/phantom-data.html)، [The Rust Reference — Type Layout (`repr(transparent)`)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [2.1 الهياكل، التعدادات، والأنواع الجبرية (ADTs)](01-structs-enums-and-adts.md) | **التالي:** [2.2ب تحصين `Typestate` بالسمات المختومة، الباني المؤمَّن، والبرمجة على مستوى الأنواع](02b-typestate-hardening-and-type-level-programming.md) | **الدليل:** [دليل المستوى](./README.md)
