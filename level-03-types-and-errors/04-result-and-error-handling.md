# 3.4 معالجة الأخطاء بـ `Result<T, E>` ومعامل `?`

في Rust لا توجد استثناءات (`try/catch`)؛ الأخطاء القابلة للتعافي تُعاد كقيم عادية عبر `Result<T, E>` (`Ok(T)` أو `Err(E)`), ومعامل **`?`** يمرّر الخطأ فورًا للمستدعي بدل كتابة `match` طويل.

## مثال عملي

```rust
use std::num::ParseIntError;

// ? تفك Ok وتكمل، أو تُرجع Err فورًا من الدالة
fn parse_and_double(input: &str) -> Result<i32, ParseIntError> {
    let n: i32 = input.trim().parse()?; // إذا فشل التحويل، ترجع الدالة Err مباشرة
    Ok(n * 2)
}

fn main() {
    for raw in ["21", "abc"] {
        match parse_and_double(raw) {
            Ok(val) => println!("'{raw}' => {val}"),
            Err(e) => println!("'{raw}' => خطأ: {e}"),
        }
    }
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استخدام معامل ? داخل دالة main تُرجع () بدل Result
fn main() {
    let n: i32 = "42".parse()?; // ❌ خطأ: the `?` operator can only be used in a function that returns `Result` or `Option`
    println!("{n}");
}
```

**لماذا يفشل؟** المعامل `?` يحتاج أن يُرجع `Err(...)` عند الفشل، لكن `fn main()` الافتراضية تُرجع `()` لا `Result`. (يمكن جعل توقيعها `fn main() -> Result<(), Box<dyn std::error::Error>>` ليعمل `?` فيها).

## مقارنة: `Result<T, E>` مقابل `panic!`

| الأداة | متى تستخدمها؟ | النتيجة عند الخطأ |
| --- | --- | --- |
| **`Result<T, E>`** | خطأ متوقع قابل للمعالجة (ملف مفقود، إدخال خاطئ، شبكة) | يرجع `Err(e)` ليقرر المستدعي كيف يتصرف |
| **`panic!`** | خطأ برمجي (Bug) أو خرق شرط مستحيل الاستمرار بعده | يُنهي الخيط/البرنامج فورًا مع رسالة خطأ |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `?` قوي جدًا؟** لأنه لا يقتصر على تمرير الخطأ فقط، بل يستدعي تلقائيًا `From::from` لتحويل نوع الخطأ إلى نوع الخطأ المُرجع من الدالة (مثل تحويل `ParseIntError` إلى `Box<dyn Error>`).
- **متى يتوقف `?` عن العمل؟** إذا كان نوع الخطأ في التعبير لا يقبل التحويل (`From`) إلى نوع الخطأ في توقيع الدالة؛ حينها استخدم `.map_err(...)` لتحويله صراحةً.

## خطأ شائع

> **الخطأ:** كتابة `.unwrap()` أو `.expect()` على عمليات الإدخال/الملفات، مما يجعل البرنامج ينهار عند أول إدخال غير صالح من المستخدم.
> **التصحيح:** أرجِع `Result` واستخدم `?` في الدوال الداخلية، وتعامل مع `Err` بلطف عند واجهة المستخدم أو `main`.

## توقّع النتيجة

ماذا سيطبع الكود التالي عند تشغيله؟

```rust
fn check_age(age: i32) -> Result<i32, &'static str> {
    if age < 0 {
        return Err("العمر لا يمكن أن يكون سالبًا");
    }
    Ok(age)
}

fn next_year(age: i32) -> Result<i32, &'static str> {
    let valid = check_age(age)?;
    Ok(valid + 1)
}

fn main() {
    println!("{:?}", next_year(-5));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع: **`Err("العمر لا يمكن أن يكون سالبًا")`**.
توقف التنفيذ عند `?` داخل `next_year` ولم يُنفّذ السطر `Ok(valid + 1)` أبدًا.

</details>

## تحدي

اكتب دالة `parse_positive(s: &str) -> Result<u32, String>` تحوّل النص إلى `i32` (استخدم `.map_err(|_| "ليس رقمًا".to_string())?`)، وإذا كان الرقم `<= 0` تُرجع `Err("الرقم يجب أن يكون موجبًا".to_string())`، وإلا تُرجع `Ok(n as u32)`. اختبرها مع `"15"` و `"-3"` و `"xyz"`.

<details>
<summary>الحل المقترح</summary>

```rust
fn parse_positive(s: &str) -> Result<u32, String> {
    let n: i32 = s.trim().parse().map_err(|_| "ليس رقمًا".to_string())?;
    if n <= 0 {
        return Err("الرقم يجب أن يكون موجبًا".to_string());
    }
    Ok(n as u32)
}

fn main() {
    for sample in ["15", "-3", "xyz"] {
        println!("{sample} => {:?}", parse_positive(sample));
    }
}
```

</details>

---

- الأخطاء المتوقعة تُعاد عبر `Result<T, E>`، بينما `panic!` للأخطاء البرمجية غير القابلة للتعافي فقط.
- المعامل `?` يختصر تمرير الأخطاء ويُجري التحويل التلقائي للخطأ عبر `From`.
- استخدم `.map_err(...)` عندما تحتاج لتوحيد نوع الخطأ قبل استخدام `?`.

**المصادر:** The Rust Programming Language (Ch. 9)، Effective Rust | **التالي:** [4.1 الأنواع العامة والسمات](../level-04-abstractions-and-testing/01-generics-and-traits.md)
