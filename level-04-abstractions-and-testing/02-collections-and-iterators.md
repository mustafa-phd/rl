# 4.2 المجموعات والمكررات (`Vec`, `HashMap`, `Iterator`, `Closures`)

مجموعات Rust الأساسية (`Vec<T>` و `HashMap<K, V>`) تخزّن بياناتها على الـ **Heap** وتكبر ديناميكيًا، و**المكررات (Iterators)** في Rust **كسولة (Lazy)** — لا تنفّذ أي عمل حتى تستدعي مستهلكًا مثل `.collect()` أو `.sum()`، وتُحسَّن لتصبح بسرعة الحلقات اليدوية.

## مثال عملي

```rust
use std::collections::HashMap;

fn main() {
    // 1) Vec + Iterator + Closure: تصفية وتحويل وجمع في سلسلة واحدة
    let nums = vec![1, 2, 3, 4, 5, 6];
    let even_squares_sum: i32 = nums
        .iter()                      // يستعير العناصر (&i32) دون استهلاك nums
        .filter(|&&x| x % 2 == 0)    // Closure: يحتفظ بالأعداد الزوجية فقط
        .map(|&x| x * x)             // يربّع كل عدد (كسول حتى هنا)
        .sum();                      // المستهلك: يشغّل السلسلة فعليًا

    // 2) HashMap + entry API: نمط Rust القياسي للعدّ دون بحث مكرر
    let mut counts: HashMap<&str, u32> = HashMap::new();
    for word in ["rust", "fast", "rust", "safe"] {
        *counts.entry(word).or_insert(0) += 1;
    }

    println!("المجموع: {even_squares_sum}, التكرارات: {counts:?}");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استهلاك Vec عبر into_iter() ثم محاولة استخدامها لاحقًا
fn main() {
    let names = vec![String::from("أحمد"), String::from("سارة")];
    for name in names {              // for على Vec يستدعي into_iter() فينقل الملكية!
        println!("{name}");
    }
    println!("العدد: {}", names.len()); // ❌ خطأ: borrow of moved value: `names`
}
```

**لماذا يفشل؟** `for x in vec` يستهلك `vec` بـ `into_iter()`. لإبقاء `names` صالحة بعد الحلقة، اكتب `for name in &names` (أو `names.iter()`).

## مقارنة طرق التكرار الثلاث

| الدالة | نوع العنصر | ماذا يحدث للمجموعة الأصلية؟ |
| --- | --- | --- |
| `.iter()` أو `for x in &v` | `&T` | تبقى مملوكة وصالحة بعد الحلقة |
| `.iter_mut()` أو `for x in &mut v` | `&mut T` | تبقى صالحة مع تعديل عناصرها في مكانها |
| `.into_iter()` أو `for x in v` | `T` | **تُستهلك** وتنتقل ملكية عناصرها |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا المكررات الكسولة سريعة؟** سلسلة `.filter(...).map(...).sum()` لا تنشئ `Vec` مؤقتة بين كل خطوة؛ المترجم يدمجها في حلقة آلة واحدة (Zero-Cost Abstraction).
- **الوصول الآمن لـ `Vec`:** `v[99]` يسبّب `panic!` عند تجاوز الحدود، بينما `v.get(99)` يُرجع `Option<&T>` (`None`) بأمان.

## خطأ شائع

> **الخطأ:** كتابة `nums.iter().map(|x| x * 2);` دون مستهلك وتوقّع تعديل `nums`.
> **التصحيح:** `map` كسول لا يفعل شيئًا وحده (وسيحذّرك المترجم!). استدعِ `.collect::<Vec<_>>()` لجمع النتيجة، أو استخدم `.iter_mut()` للتعديل في المكان.

## توقّع النتيجة

ما قيمة `result`؟ (انتبه لتأثير `take(2)` على الكسل).

```rust
fn main() {
    let result: Vec<i32> = (1..=100)
        .filter(|x| x % 3 == 0)
        .take(2)
        .collect();
    println!("{result:?}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`[3, 6]`**.
وبفضل كسل المكررات، توقفت الحلقة فور إيجاد العنصر الثاني (`6`) ولم تفحص الأرقام من `7` حتى `100` أصلًا!

</details>

## تحدي

لديك `let prices = vec![10, 25, 40, 5, 60];`. استخدم سلسلة `Iterator` لتصفية الأسعار الأكبر من `20`، وتطبيق خصم `10%` (اضرب في `9 / 10` أو استخدم `f64`)، ثم اجمعها في `Vec<f64>` واطبعها.

<details>
<summary>الحل المقترح</summary>

```rust
fn main() {
    let prices = vec![10, 25, 40, 5, 60];
    let discounted: Vec<f64> = prices
        .iter()
        .filter(|&&p| p > 20)
        .map(|&p| p as f64 * 0.9)
        .collect();

    println!("بعد الخصم: {discounted:?}");
}
```

</details>

---

- اختر `.iter()` للاستعارة، `.iter_mut()` للتعديل، و `.into_iter()` لنقل الملكية.
- المكررات كسولة بلا تكلفة إضافية ولا تبدأ العمل إلا عند مستهلك مثل `.collect()` أو `.sum()`.
- استخدم `v.get(i)` بدل `v[i]` عند الشك في الفهرس، و `map.entry(k).or_insert(v)` للتحديث النظيف في `HashMap`.

**المصادر:** The Rust Programming Language (Ch. 8 & 13)، Exercism Rust Track | **التالي:** [4.3 تنظيم المشروع: الوحدات والحزم](03-modules-and-crates.md)
