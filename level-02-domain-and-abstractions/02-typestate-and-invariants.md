# 2.2 نمط الحالة بالأنواع (`Typestate`) و `Newtype`

بدل فحص صحة البيانات وترتيب العمليات وقت التشغيل بعبارات `if` متناثرة، ينقل نمطا **`Newtype`** و **`Typestate`** قواعد النطاق والأمن إلى **نظام الأنواع** بحيث تصبح الحالات غير الصالحة **مستحيلة الترجمة** وبصفر تكلفة زمنية.

## مثال عملي

```rust
use std::marker::PhantomData;

// 1) Newtype: يمنع خلط وحدات/معرفات مختلفة ويفرض صحة القيمة عند الإنشاء فقط
#[derive(Debug, Clone, Copy)]
struct ValidPort(u16);

impl ValidPort {
    fn new(p: u16) -> Option<Self> {
        (p >= 1024).then_some(Self(p)) // التحقق مرة واحدة على الحدود (Parse, don't validate)
    }
    fn get(self) -> u16 { self.0 }
}

// 2) Typestate: حالات فارغة بحجم 0 بايت تتحكم في العمليات المسموحة
struct Unauthenticated;
struct Authenticated;

struct Session<State> {
    user: String,
    _state: PhantomData<State>, // 0 بايت في الذاكرة؛ يربط النوع State بالهيكل
}

impl Session<Unauthenticated> {
    fn new(user: &str) -> Self {
        Self { user: user.into(), _state: PhantomData }
    }
    // يستهلك self (Move) فلا يمكن إعادة استخدام الجلسة غير المصادَق عليها!
    fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
        if token == "s3cr3t" {
            Ok(Session { user: self.user, _state: PhantomData })
        } else {
            Err("رمز غير صالح")
        }
    }
}

impl Session<Authenticated> {
    fn read_secret(&self) -> String {
        format!("بيانات حساسة للمستخدم {}", self.user)
    }
}

fn main() {
    let port = ValidPort::new(8080).unwrap();
    let sess = Session::new("alice").authenticate("s3cr3t").unwrap();
    println!("port={} | {}", port.get(), sess.read_secret());
}
```

### خطأ قريب (Near-Miss)

```rust
use std::marker::PhantomData;

struct Unauthenticated;
struct Authenticated;
struct Session<S> { _s: PhantomData<S> }

impl Session<Authenticated> {
    fn read_secret(&self) -> &'static str { "top-secret" }
}

// ❌ محاولة استدعاء read_secret على جلسة لم تُصادَق بعد
fn main() {
    let raw: Session<Unauthenticated> = Session { _s: PhantomData };
    println!("{}", raw.read_secret()); // خطأ ترجمة E0599: الدالة غير موجودة لهذا النوع!
}
```

**لماذا يفشل؟** الدالة `read_secret` معرّفة فقط على `Session<Authenticated>`؛ يستحيل نسيان المصادقة أو تجاوزها في أي مسار كود لأن البرنامج لن يُترجم أصلًا.

## مقارنة: التحقق وقت التشغيل مقابل `Newtype` / `Typestate`

| المعيار | حقول خام + `if is_auth` | `Newtype` + `Typestate` |
| --- | --- | --- |
| وقت اكتشاف الخطأ | وقت التشغيل (وقد يُنسى في فرع نادر) | **وقت الترجمة (حتمي 100%)** |
| التكلفة في الذاكرة/المعالج | فحوصات متكررة + حقل `bool` | **صفر بايت وصفر تعليمات إضافية** (`PhantomData` = ZST) |
| خلط المعاملات (`UserId` vs `OrderId`) | ممكن بسهولة إذا كانا `u64` | **مستحيل**؛ لكل منهما نوع مستقل |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة "حلّل ولا تتحقق فقط" (Parse, don't validate):** بدل فحص `port >= 1024` في 10 دوال، أنشئ `ValidPort` مرة واحدة عند مدخل النظام؛ بعدها كل دالة تستلم `ValidPort` تضمن صحته رياضيًا.
- **متى يتوقف `Typestate` عن كونه مثاليًا؟** عندما تتحدد الحالة **ديناميكيًا وقت التشغيل** (مثل مصفوفة جلسات مختلطة `Vec<...>` أو حالة قادمة من قاعدة بيانات). عندها استخدم `enum` بدل `Typestate`.

## خطأ شائع

> **الخطأ:** استخدام `type UserId = u64;` ظنًا أنه يمنع خلطه مع `OrderId`.
> **التصحيح:** `type` مجرد اسم مستعار (Type Alias) مطابق تمامًا لـ `u64`؛ للتمييز الصارم يجب تعريف `struct UserId(u64);` (Newtype).

## توقّع النتيجة

ما حجم `Session<Authenticated>` مقارنة بحجم `String` وحده؟

```rust
use std::marker::PhantomData;
use std::mem::size_of;

struct Authenticated;
struct Session<S> { user: String, _s: PhantomData<S> }

fn main() {
    println!("String={} | Session={}", size_of::<String>(), size_of::<Session<Authenticated>>());
}
```

<details>
<summary>تحقق من توقعك</summary>

الحجمان **متطابقان تمامًا** (`24` بايت على معمارية 64 بت).
لأن `PhantomData<S>` نوع صفري الحجم (**ZST — Zero-Sized Type**)، يُزال كليًا بعد فحص الأنواع وقت الترجمة.

</details>

## تحدي

طبّق نمط `Typestate` لبروتوكول ملف بحالتين `Closed` و `Open`: `FileHandle<Closed>` يملك `open(self) -> FileHandle<Open>`، و `FileHandle<Open>` يملك `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`، واختبر دورة فتح → كتابة → إغلاق في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::marker::PhantomData;

struct Closed;
struct Open;

struct FileHandle<S> {
    buf: String,
    _state: PhantomData<S>,
}

impl FileHandle<Closed> {
    fn new() -> Self { Self { buf: String::new(), _state: PhantomData } }
    fn open(self) -> FileHandle<Open> { FileHandle { buf: self.buf, _state: PhantomData } }
}

impl FileHandle<Open> {
    fn write(&mut self, msg: &str) { self.buf.push_str(msg); }
    fn close(self) -> FileHandle<Closed> { FileHandle { buf: self.buf, _state: PhantomData } }
}

fn main() {
    let mut f = FileHandle::new().open();
    f.write("OK");
    let closed = f.close();
    println!("saved={}", closed.buf);
}
```

</details>

---

- `Newtype` (`struct T(Inner)`) يمنع خلط القيم المتشابهة ويفرض الثوابت مرة واحدة عند الحدود؛ `type` مجرد اسم مستعار لا يحمي شيئًا.
- `Typestate` + `PhantomData` يمنعان استدعاء العمليات بترتيب خاطئ وقت الترجمة بتكلفة **0 بايت**.
- استخدم `Typestate` للانتقالات المعروفة وقت الترجمة، و `enum` للحالات الديناميكية وقت التشغيل.

**المصادر:** Rust Design Patterns، Effective Rust، High Assurance Rust | **التالي:** [2.3أ التعميم وقيود السمات](03a-generics-and-trait-bounds.md)
