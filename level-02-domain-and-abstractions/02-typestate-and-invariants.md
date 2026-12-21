# 2.2 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، والبرمجة على مستوى الأنواع

بدل فحص صحة البيانات وترتيب العمليات والأبعاد وقت التشغيل بعبارات `if` متناثرة، ينقل **`Newtype`** و **`Typestate`** و**البرمجة على مستوى الأنواع (Type-Level Programming)** بدمج **`PhantomData`** و **`const generics`** قواعد النطاق والأمن إلى **نظام الأنواع** بصفر تكلفة زمنية.

## مثال عملي
```rust
use std::marker::PhantomData;

// 1) Newtype: يمنع خلط المعرفات ويفرض صحة القيمة عند الإنشاء فقط (Parse, don't validate)
#[derive(Debug, Clone, Copy)]
struct ValidPort(u16);
impl ValidPort {
    fn new(p: u16) -> Option<Self> { (p >= 1024).then_some(Self(p)) }
    fn get(self) -> u16 { self.0 }
}

// 2) Typestate: حالات فارغة (0 بايت) تتحكم في العمليات المسموحة وقت الترجمة
struct Unauthenticated;
struct Authenticated;
struct Session<State> { user: String, _state: PhantomData<State> }
impl Session<Unauthenticated> {
    fn new(user: &str) -> Self { Self { user: user.into(), _state: PhantomData } }
    fn authenticate(self, token: &str) -> Result<Session<Authenticated>, &'static str> {
        if token == "s3cr3t" { Ok(Session { user: self.user, _state: PhantomData }) }
        else { Err("رمز غير صالح") }
    }
}
impl Session<Authenticated> {
    fn read_secret(&self) -> String { format!("بيانات حساسة للمستخدم {}", self.user) }
}

// 3) Type-Level Programming: دمج PhantomData (وحدة/بُعد) مع const generics (حجم ثابت) بصفر تكلفة
struct Meters;
struct VecN<Unit, const N: usize> { vals: [f64; N], _u: PhantomData<Unit> }
impl<Unit, const N: usize> VecN<Unit, N> {
    fn new(vals: [f64; N]) -> Self { Self { vals, _u: PhantomData } }
    fn add(self, rhs: Self) -> Self { Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i])) }
}

fn main() {
    let port = ValidPort::new(8080).unwrap();
    let sess = Session::new("alice").authenticate("s3cr3t").unwrap();
    let d = VecN::<Meters, 2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
    println!("port={} | {} | d={:?}", port.get(), sess.read_secret(), d.vals);
}
```

### خطأ قريب (Near-Miss)
```rust
use std::marker::PhantomData;
struct Unauthenticated;
struct Authenticated;
struct Session<S> { _s: PhantomData<S> }
impl Session<Authenticated> { fn read_secret(&self) -> &'static str { "top-secret" } }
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
| خلط الوحدات والأبعاد (`Meters` vs `Seconds`, `N=2` vs `3`) | ممكن بصمت مع `Vec<f64>` أو `u64` | **مستحيل** عبر `PhantomData<Unit>` + `const N: usize` |

## لماذا يعمل هكذا ومتى يتوقف؟
- **قاعدة "حلّل ولا تتحقق فقط" (Parse, don't validate):** أنشئ `ValidPort` مرة واحدة عند مدخل النظام؛ بعدها كل دالة تضمن صحته رياضيًا. وبدمج **`PhantomData`** مع **`const generics`** (`VecN<Unit, const N: usize>`) يرفض المترجم جمع وحدات أو أطوال مختلفة بصفر تكلفة.
- **متى يتوقف؟** عندما تتحدد الحالة أو الحجم **ديناميكيًا وقت التشغيل** (مثل مصفوفة جلسات مختلطة أو طول قادم من الشبكة)؛ عندها استخدم `enum` أو `Vec`/شرائح.

## خطأ شائع
> **الخطأ:** استخدام `type UserId = u64;` ظنًا أنه يمنع خلطه مع `OrderId`.
> **التصحيح:** `type` مجرد اسم مستعار (Type Alias) مطابق تمامًا لـ `u64`؛ للتمييز الصارم يجب تعريف `struct UserId(u64);` (Newtype).

## توقّع النتيجة
ما حجم `Session<Authenticated>` مقارنة بحجم `String` وحده؟
```rust
use std::marker::PhantomData;
use std::mem::size_of_val;
struct Authenticated;
struct Session<S> { user: String, _s: PhantomData<S> }
fn main() {
    let s: Session<Authenticated> = Session { user: "alice".into(), _s: PhantomData };
    println!("String={} | Session={}", size_of_val(&s.user), size_of_val(&s));
}
```
<details><summary>تحقق من توقعك</summary>

الحجمان **متطابقان تمامًا** (`24` بايت على معمارية 64 بت). لأن `PhantomData<S>` نوع صفري الحجم (**ZST — Zero-Sized Type**)، يُزال كليًا بعد فحص الأنواع وقت الترجمة.
</details>

## تحدي
طبّق نمط `Typestate` لبروتوكول ملف بحالتين `Closed` و `Open`: `FileHandle<Closed>` يملك `open(self) -> FileHandle<Open>`، و `FileHandle<Open>` يملك `write(&mut self, msg: &str)` و `close(self) -> FileHandle<Closed>`، واختبر دورة فتح → كتابة → إغلاق في `main`.
<details><summary>الحل المقترح</summary>

```rust
use std::marker::PhantomData;
struct Closed;
struct Open;
struct FileHandle<S> { buf: String, _state: PhantomData<S> }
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
    println!("saved={}", f.close().buf);
}
```
</details>

---
- `Newtype` (`struct T(Inner)`) يمنع خلط القيم المتشابهة؛ `type` مجرد اسم مستعار لا يحمي شيئًا.
- `Typestate` والبرمجة على مستوى الأنواع (`PhantomData` + `const generics`) تفرض الترتيب والوحدات والأحجام وقت الترجمة بتكلفة **0 بايت**.
- استخدمها للثوابت المعروفة وقت الترجمة، و `enum`/`Vec` للحالات والأحجام الديناميكية وقت التشغيل؛ وطبّقها عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/).

**المصادر:** [Rust Design Patterns](https://rust-unofficial.github.io/patterns/)، [Effective Rust](https://effective-rust.com/)، [High Assurance Rust](https://highassurance.rs/) | **التالي:** [2.3أ التعميم وقيود السمات](03a-generics-and-trait-bounds.md)
