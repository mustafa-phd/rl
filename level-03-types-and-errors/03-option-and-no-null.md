# 3.3 بديل `null`: النوع `Option<T>`

لا توجد قيمة `null` في Rust؛ أي قيمة قد تكون غائبة تُغلَّف إجباريًا بالنوع `Option<T>` الذي له حالتان فقط: `Some(T)` (موجودة) أو `None` (غائبة)، ولا يمكنك استخدام القيمة قبل فك التغليف صراحةً.

## مثال عملي

```rust
fn find_first_even(nums: &[i32]) -> Option<i32> {
    for &n in nums {
        if n % 2 == 0 {
            return Some(n);        // وجدنا قيمة
        }
    }
    None                           // لا توجد قيمة
}

fn main() {
    let data = [1, 3, 8, 5];

    // 1) match: معالجة صريحة للحالتين
    match find_first_even(&data) {
        Some(n) => println!("أول زوجي: {n}"),
        None => println!("لا يوجد عدد زوجي"),
    }

    // 2) unwrap_or: قيمة افتراضية آمنة عند الغياب
    let empty_res = find_first_even(&[1, 3, 5]).unwrap_or(0);
    // 3) map: تحويل القيمة إن وُجدت دون فكها يدويًا
    let doubled = find_first_even(&data).map(|n| n * 2);

    println!("افتراضي: {empty_res}, مضاعف: {doubled:?}");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة جمع رقم عادي i32 مع Option<i32> مباشرة
fn main() {
    let x: i32 = 5;
    let y: Option<i32> = Some(10);
    let sum = x + y; // ❌ خطأ: cannot add `Option<i32>` to `i32`
    println!("{sum}");
}
```

**لماذا يفشل؟** `Option<i32>` نوع مختلف عن `i32`؛ المترجم يمنعك من التعامل مع قيمة قد تكون `None` كأنها مضمونة الوجود، مما يقضي على أخطاء `NullPointerException`.

## مقارنة طرق التعامل مع `Option<T>`

| الطريقة | ماذا تفعل عند `None`؟ | متى تستخدمها؟ |
| --- | --- | --- |
| `match` / `if let` | تنفذ فرعًا مخصصًا | عندما تختلف الخطوات بين الوجود والغياب |
| `.unwrap_or(default)` | تُرجع القيمة الافتراضية `default` | عندما توجد قيمة بديلة واضحة |
| `.map(\|v\| ...)` | تبقى `None` كما هي دون تنفيذ الدالة | لتحويل القيمة الداخلية بسلاسة |
| `.unwrap()` / `.expect("...")` | **توقف البرنامج (`panic!`)** | في الاختبارات أو النماذج السريعة فقط |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا هذا التصميم أفضل من `null`؟** لأنه ينقل اكتشاف القيم الغائبة من **وقت التشغيل (تحطم عند المستخدم)** إلى **وقت الترجمة**.
- **تكلفة الذاكرة:** بفضل تحسين (Null Pointer Optimization)، نوع مثل `Option<&T>` أو `Option<String>` يشغل **نفس حجم الذاكرة بالضبط** مثل `&T` أو `String` — صفر تكلفة إضافية!
- **متى لا يكفي `Option<T>`؟** عندما تريد معرفة **سبب** الفشل لا مجرد غياب القيمة؛ هنا نستخدم `Result<T, E>` (الدرس القادم).

## خطأ شائع

> **الخطأ:** استخدام `.unwrap()` في كود الإنتاج للتخلص من `Option`.
> **التصحيح:** `.unwrap()` قنبلة موقوتة توقف البرنامج عند أول `None`. استخدم `unwrap_or` أو `if let` أو `match` أو `?`.

## توقّع النتيجة

ما القيمة التي سيطبعها السطر الأخير؟

```rust
fn main() {
    let maybe: Option<i32> = None;
    let result = maybe.map(|x| x + 10).unwrap_or(-1);
    println!("{result}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`-1`**.
لأن `maybe` هي `None`، تتجاهل `.map(...)` العملية وتمرّر `None` إلى `.unwrap_or(-1)` التي تُرجع القيمة البديلة `-1`.

</details>

## تحدي

اكتب دالة `safe_divide(a: f64, b: f64) -> Option<f64>` تُرجع `None` إذا كان `b == 0.0`، وإلا `Some(a / b)`. ثم استدعها في `main` مع `(10.0, 2.0)` و `(10.0, 0.0)` واستخدم `match` أو `unwrap_or` للطباعة بأمان.

<details>
<summary>الحل المقترح</summary>

```rust
fn safe_divide(a: f64, b: f64) -> Option<f64> {
    if b == 0.0 {
        None
    } else {
        Some(a / b)
    }
}

fn main() {
    println!("10 / 2 = {:?}", safe_divide(10.0, 2.0));
    println!("10 / 0 = {}", safe_divide(10.0, 0.0).unwrap_or(0.0));
}
```

</details>

---

- لا وجود لـ `null` في Rust؛ `Option<T>` يجبرك على التعامل مع احتمال الغياب وقت الترجمة.
- فضّل `match` و `unwrap_or` و `map` بدل `.unwrap()` في الكود الحقيقي.
- إذا احتجت توصيل **سبب** الفشل، انتقل إلى `Result<T, E>`.

**المصادر:** The Rust Programming Language (Ch. 6.1)، Effective Rust | **التالي:** [3.4 معالجة الأخطاء بـ Result ومعامل ?](04-result-and-error-handling.md)
