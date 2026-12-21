# 2.3أ التعميم وقيود السمات (`Generics`, `where`, Blanket Impls)

التعميم (`Generics`) مع قيود السمات (`Trait Bounds`) يحقق **توزيعًا ساكنًا (Static Dispatch)** عبر **التخصيص الأحادي (Monomorphization)** — يولّد المترجم نسخة مخصصة لكل نوع ملموس بصفر تكلفة زمنية؛ وتجعل جمل `where` والدوال الافتراضية والتطبيقات الشاملة (`Blanket Impls`) الكود نظيفًا وقابلًا للتوسّع.

## مثال عملي

```rust
use std::fmt::Debug;

trait Summarize {
    fn title(&self) -> &str;
    fn badge(&self) -> String { format!("[{}]", self.title()) } // دالة افتراضية
}
#[derive(Debug)]
struct Alert(&'static str);
impl Summarize for Alert { fn title(&self) -> &str { self.0 } } // يرث badge()

#[derive(Debug)]
struct Metric { name: &'static str, value: u32 }
impl Summarize for Metric {
    fn title(&self) -> &str { self.name }
    fn badge(&self) -> String { format!("[{}={}]", self.name, self.value) } // تخصيص
}

// تطبيق شامل (Blanket Impl): كل نوع يحقق Summarize + Debug يكتسب AuditLog تلقائيًا
trait AuditLog { fn log_line(&self) -> String; }
impl<T: Summarize + Debug> AuditLog for T {
    fn log_line(&self) -> String { format!("{} :: {:?}", self.badge(), self) }
}
// جملة where تحافظ على قراءة التوقيع عند تعدد القيود
fn print_audit<T>(item: &T) where T: AuditLog + Summarize {
    println!("title={} -> {}", item.title(), item.log_line());
}
fn main() {
    print_audit(&Alert("disk_full"));
    print_audit(&Metric { name: "cpu", value: 92 });
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استخدام {:?} دون تقييد النوع العام بسمة Debug
fn inspect<T>(value: &T) { println!("{value:?}"); } // E0277: `T` doesn't implement `Debug`
fn main() { inspect(&42); }
```

**لماذا يفشل؟** يفحص المترجم الدالة العامة وفق **قيودها المعلنة فقط** لا أنواع الاستدعاء؛ أضف `where T: std::fmt::Debug`.

## مقارنة: صيغ قيود السمات والتطبيق الشامل

| الأداة | الصيغة | متى تستخدمها؟ |
| --- | --- | --- |
| قيد مضمّن | `fn f<T: Clone>(x: &T)` | قيد واحد قصير أو ربط معاملين بنفس النوع `T` |
| `impl Trait` | `fn f(x: &impl Clone)` | معاملات بسيطة لا تحتاج تسمية صريحة لـ `T` |
| جملة `where` | `fn f<T>(x: &T) where T: A + B` | قيود متعددة أو مركّبة للحفاظ على وضوح التوقيع |
| تطبيق شامل | `impl<T: A> B for T` | منح سمة `B` تلقائيًا لكل نوع يحقق `A` (مثل `ToString`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **التخصيص الأحادي:** يزيل أي استدعاء غير مباشر ويمكّن الـ Inlining، لكنه يزيد حجم الملف التنفيذي وزمن الترجمة مع كثرة الأنواع الملموسة.
- **تماسك التطبيق الشامل (Coherence):** يمنع تضارب التطبيقات؛ راجع الدرس التالي لقاعدة اليتيم والتوزيع الديناميكي.

## خطأ شائع

> **الخطأ:** كتابة `impl<T: Summarize> AuditLog for T` ثم إضافة `impl AuditLog for Alert` لتخصيص `Alert`.
> **التصحيح:** Rust المستقرة لا تدعم التخصيص المتداخل فترفضه بـ `E0119`؛ للتخصيص الاختياري اجعل السلوك **دالة افتراضية** داخل السمة.

## توقّع النتيجة

ما الذي سيطبعه البرنامج التالي؟
```rust
trait Tag { fn label(&self) -> &'static str { "default" } }
struct Plain;
struct Custom;
impl Tag for Plain {}
impl Tag for Custom { fn label(&self) -> &'static str { "custom" } }
fn show<T: Tag>(x: &T) -> &'static str { x.label() }
fn main() { println!("{} | {}", show(&Plain), show(&Custom)); }
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`default | custom`**؛ `Plain` ورث الدالة الافتراضية، بينما أعاد `Custom` تعريفها فأُخذت نسخته عند التخصيص الأحادي.
</details>

## تحدي

عرّف سمة `Scorable` بدالة `fn raw(&self) -> u32` ودالة افتراضية `fn passed(&self) -> bool { self.raw() >= 50 }`، ثم تطبيقًا شاملًا لسمة `Report` (`fn summary(&self) -> String`) لكل `T: Scorable`، ودالة `print_report<T>(x: &T) where T: Report` واختبرها على `Exam(75)`.
<details>
<summary>الحل المقترح</summary>

```rust
trait Scorable {
    fn raw(&self) -> u32;
    fn passed(&self) -> bool { self.raw() >= 50 }
}
trait Report { fn summary(&self) -> String; }
impl<T: Scorable> Report for T {
    fn summary(&self) -> String { format!("score={} pass={}", self.raw(), self.passed()) }
}
struct Exam(u32);
impl Scorable for Exam { fn raw(&self) -> u32 { self.0 } }
fn print_report<T>(x: &T) where T: Report { println!("{}", x.summary()); }
fn main() { print_report(&Exam(75)); }
```
</details>

---

- `Monomorphization` يمنحك تجريدًا صفري التكلفة؛ استخدم `where` عند تعدد القيود لتحسين القراءة.
- الدوال الافتراضية تقلل التكرار وتسمح بالتخصيص، بينما `Blanket Impls` توسّع عائلة كاملة من الأنواع دفعة واحدة.
- المترجم يفحص قيود الدالة العامة عند تعريفها فقط، فلا يُسمح بأي سلوك لم يُصرَّح به في القيود.

**المصادر:** [The Rust Programming Language (Ch. 10)](https://doc.rust-lang.org/book/)، [Effective Rust](https://effective-rust.com/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **التالي:** [2.3ب الأنواع المرتبطة وكائنات السمات](03b-associated-types-and-trait-objects.md)
