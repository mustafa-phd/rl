# 5.4 الماكرو، `unsafe`، وأنماط Rust الاصطلاحية (`macro_rules!`, `Newtype`, `Typestate`)

تكتمل قوة Rust المتقدمة بثلاث أدوات: **الماكرو (`macro_rules!`)** لتوليد كود متكرر وقت الترجمة، و**`unsafe`** كعزل محكوم لعمليات منخفضة المستوى، و**الأنماط الاصطلاحية (`Newtype` و `Typestate`)** لتحويل أخطاء المنطق إلى أخطاء ترجمة.

## مثال عملي

```rust
// 1) ماكرو تصريحي (Declarative Macro) يولّد HashMap بسهولة
macro_rules! quick_map {
    ( $( $k:expr => $v:expr ),* $(,)? ) => {{
        let mut m = std::collections::HashMap::new();
        $( m.insert($k, $v); )*
        m
    }};
}

// 2) نمط Newtype: يمنع خلط وحدتين متشابهتين في النوع (مثل متر وثانية)
struct Meters(f64);
struct Seconds(f64);

fn speed(dist: Meters, time: Seconds) -> f64 {
    dist.0 / time.0
}

fn main() {
    let scores = quick_map! { "أحمد" => 95, "منى" => 98 };
    let v = speed(Meters(100.0), Seconds(10.0));
    println!("السرعة: {v} م/ث | الدرجات: {scores:?}");

    // 3) unsafe: عزل قراءة مؤشر خام (Raw Pointer) داخل كتلة صغيرة ومبرّرة
    let x = 42;
    let raw_ptr: *const i32 = &x;
    // SAFETY: `raw_ptr` يشير إلى متغير محلي صالح `x` يعيش طوال هذا السطر
    let val = unsafe { *raw_ptr };
    println!("من مؤشر خام: {val}");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ فك مؤشر خام (*const i32) خارج كتلة unsafe
fn main() {
    let x = 10;
    let ptr: *const i32 = &x;
    println!("{}", *ptr); // ❌ خطأ: dereference of raw pointer is unsafe and requires unsafe block
}
```

**لماذا يفشل؟** يمكنك **إنشاء** مؤشر خام في كود آمن، لكن **فكّه (`*ptr`)** يتطلب `unsafe` لأن المترجم لا يستطيع ضمان أنه غير فارغ أو غير معلّق — فتتحمل أنت مسؤولية إثبات ذلك وتوثيقه بتعليق `// SAFETY:`.

## مقارنة: ماذا يفعل `unsafe` فعلًا؟ (وماذا لا يفعل!)

| يُفعّله `unsafe` (5 صلاحيات فقط) | **لا** يُعطّله `unsafe` |
| --- | --- |
| فك المؤشرات الخام (`*const T`, `*mut T`) | فحص الملكية والاستعارة (Borrow Checker) يعمل كاملًا! |
| استدعاء دالة `unsafe` أو كود C عبر FFI | فحص الأنواع وفحص حدود المصفوفات يعمل كاملًا! |
| الوصول لمتغير `static mut` أو حقل `union` أو تطبيق `unsafe trait` | لا يحوّل Rust إلى C بلا قيود |

## نمط `Typestate` (قوة نظام الأنواع)

باستخدام أنواع مختلفة لكل حالة (مثل `Draft` ثم `Published`)، تمنع استدعاء `.publish()` مرتين أو قراءة اتصال مغلق **وقت الترجمة** بدل فحص `if self.is_open` وقت التشغيل.

## خطأ شائع

> **الخطأ:** اللجوء إلى الماكرو عند أي تكرار بسيط، أو استخدام `unsafe` لتجاوز Borrow Checker.
> **التصحيح:** اكتب دالة عامة (`fn<T>`) أولًا ولا تلجأ للماكرو إلا عند الحاجة لعدد معاملات متغير أو توليد بنية لغوية؛ ولا تستخدم `unsafe` إلا عند الضرورة القصوى (مثل FFI) وغلّفه دائمًا بواجهة آمنة صغيرة.

## توقّع النتيجة

هل يترجم الكود التالي لو مرّرنا `speed(Seconds(10.0), Meters(100.0))` بترتيب معكوس؟

```rust
struct Meters(f64);
struct Seconds(f64);

fn speed(dist: Meters, time: Seconds) -> f64 {
    dist.0 / time.0
}

fn main() {
    println!("{}", speed(Meters(50.0), Seconds(5.0)));
}
```

<details>
<summary>تحقق من توقعك</summary>

**لو عكست الترتيب فسيرفضه المترجم فورًا!**
رغم أن كلا النوعين يغلّف `f64`، فإن نمط `Newtype` يعطيهما نوعين منفصلين تمامًا بصفر تكلفة زمنية (Zero-Cost) فيمنع أخطاء تبديل المعاملات.

</details>

## تحدي

اكتب ماكرو `macro_rules! vec_of_strings` يأخذ قائمة نصوص مثل `vec_of_strings!["rust", "safe", "fast"]` ويُرجع `Vec<String>`، ثم اطبع الناتج في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
macro_rules! vec_of_strings {
    ( $( $s:expr ),* $(,)? ) => {
        vec![ $( String::from($s) ),* ]
    };
}

fn main() {
    let words = vec_of_strings!["rust", "safe", "fast"];
    println!("{words:?}");
}
```

</details>

---

- `macro_rules!` يولّد كودًا وقت الترجمة — استخدمه فقط عندما لا تكفي الدوال والأنواع العامة.
- `unsafe` لا يعطّل Borrow Checker؛ بل يفتح 5 صلاحيات محددة يجب عزلها في أصغر نطاق مع تعليق `// SAFETY:`.
- أنماط مثل `Newtype` و `Typestate` تنقل أخطاء المنطق إلى وقت الترجمة دون أي تكلفة على الأداء.

**المصادر:** The Little Book of Rust Macros، The Rustonomicon، Rust Design Patterns، The Rust Performance Book | **العودة إلى:** [فهرس الدورة](../README.md)
