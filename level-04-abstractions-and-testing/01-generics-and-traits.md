# 4.1 الأنواع العامة والسمات (`Generics`, `Traits`, `Trait Bounds`)

**الأنواع العامة (`Generics`)** تكتب الكود مرة واحدة ليعمل على أي نوع، و**السمات (`Traits`)** تحدد السلوك المشترك بين الأنواع (مثل Interfaces) — وتُترجَم في Rust عبر **التخصيص وقت الترجمة (Monomorphization)** بسرعة تساوي الكود المكتوب يدويًا لكل نوع (صفر تكلفة زمنية).

## مثال عملي

```rust
// تعريف سمة (Trait) تحدد سلوكًا مشتركًا
trait Summarizable {
    fn summary(&self) -> String;
}

struct Article { title: String }
struct Tweet { user: String, text: String }

impl Summarizable for Article {
    fn summary(&self) -> String { format!("مقال: {}", self.title) }
}

impl Summarizable for Tweet {
    fn summary(&self) -> String { format!("@{}: {}", self.user, self.text) }
}

// دالة عامة مقيّدة بسمة (Trait Bound): تقبل أي نوع يطبّق Summarizable
fn notify<T: Summarizable>(item: &T) {
    println!("إشعار -> {}", item.summary());
}

fn main() {
    let a = Article { title: String::from("Rust السريع") };
    let t = Tweet { user: String::from("ali"), text: String::from("ممتاز!") };
    notify(&a);
    notify(&t);
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استخدام عملية (>) على نوع عام T دون تقييده بسمة PartialOrd
fn max_of<T>(a: T, b: T) -> T {
    if a > b { a } else { b } // ❌ خطأ: binary operation `>` cannot be applied to type `T`
}

fn main() {
    println!("{}", max_of(3, 7));
}
```

**لماذا يفشل؟** المترجم لا يفترض أن أي نوع `T` قابل للمقارنة؛ يجب التصريح بالقيد `fn max_of<T: PartialOrd>(a: T, b: T) -> T`.

## مقارنة: الاستدعاء الثابت (`impl Trait` / `<T: Trait>`) مقابل الديناميكي (`&dyn Trait`)

| الأسلوب | كيف يعمل؟ | السرعة | متى تختاره؟ |
| --- | --- | --- | --- |
| **`<T: Trait>` / `impl Trait`** | يولّد المترجم نسخة مخصصة لكل نوع (Static Dispatch) | **الأسرع** (قابل للـ Inlining) | الافتراضي في أغلب الدوال |
| **`&dyn Trait` / `Box<dyn Trait>`** | استدعاء عبر جدول دوال وقت التشغيل (Dynamic Dispatch) | تكلفة ضئيلة جدًا | عندما تحتاج مصفوفة تجمع أنواعًا مختلفة `Vec<Box<dyn Trait>>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة اليتيم (Orphan Rule):** يمكنك تطبيق سمة `Trait` لنوع `Type` فقط إذا كان **السمة أو النوع** معرّفًا داخل مشروعك (Crate). لماذا؟ لمنع مكتبتين خارجيتين من كتابة تطبيقين متعارضين لنفس النوع ونفس السمة.
- **متى لا تعمل `dyn Trait`؟** عندما لا تكون السمة *dyn-compatible* (مثل أن تحتوي دالة عامة `fn foo<U>()` أو تُرجع `Self` بدون مرجع).

## خطأ شائع

> **الخطأ:** وضع قيود كثيرة غير ضرورية على `struct` نفسها مثل `struct Wrapper<T: Display>(T);`.
> **التصحيح:** اترك تعريف `struct Wrapper<T>(T);` بلا قيود، وضع القيود فقط على كتل `impl<T: Display> Wrapper<T>` التي تحتاجها فعليًا.

## توقّع النتيجة

هل يترجم الكود التالي لو استبدلنا `notify(&a)` بتمرير نوعين مختلفين في مصفوفة واحدة `[&a, &t]` بدون `dyn`؟

```rust
trait Label { fn label(&self) -> &str; }
struct A;
struct B;
impl Label for A { fn label(&self) -> &str { "A" } }
impl Label for B { fn label(&self) -> &str { "B" } }

fn main() {
    let items: [&dyn Label; 2] = [&A, &B];
    for item in items {
        println!("{}", item.label());
    }
}
```

<details>
<summary>تحقق من توقعك</summary>

**بوجود `&dyn Label` يترجم ويطبع `A` ثم `B`.**
بدون `dyn`، لا يمكن لمصفوفة واحدة أن تحتوي `&A` و `&B` معًا لأن نوعيهما مختلفان؛ `&dyn Label` يوحّد النوع عبر Dynamic Dispatch.

</details>

## تحدي

عرّف سمة `Area` بدالة `fn area(&self) -> f64`، وطبّقها لهيكلين `Square { side: f64 }` و `Circle { radius: f64 }`، ثم اكتب دالة عامة `print_area(shape: &impl Area)` تطبع المساحة واستدعها على كليهما.

<details>
<summary>الحل المقترح</summary>

```rust
trait Area {
    fn area(&self) -> f64;
}

struct Square { side: f64 }
struct Circle { radius: f64 }

impl Area for Square {
    fn area(&self) -> f64 { self.side * self.side }
}

impl Area for Circle {
    fn area(&self) -> f64 { std::f64::consts::PI * self.radius * self.radius }
}

fn print_area(shape: &impl Area) {
    println!("المساحة: {:.2}", shape.area());
}

fn main() {
    print_area(&Square { side: 4.0 });
    print_area(&Circle { radius: 3.0 });
}
```

</details>

---

- `Generics` + `Traits` تمنحك إعادة استخدام الكود مع أمان كامل وقت الترجمة وصفر تكلفة زمنية.
- استخدم `<T: Trait>` افتراضيًا، وانتقل إلى `dyn Trait` فقط عند الحاجة لخلط أنواع مختلفة في نفس المجموعة.
- ضع قيود السمات على كتل `impl` والدوال لا على تعريف `struct` نفسها.

**المصادر:** The Rust Programming Language (Ch. 10.1–10.2)، Comprehensive Rust | **التالي:** [4.2 المجموعات والمكررات](02-collections-and-iterators.md)
