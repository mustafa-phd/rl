# 4.4 الاختبارات وتوثيق الكود (`#[test]`, `cargo test`, `rustdoc`)

الاختبارات والتوثيق جزء مدمج في Rust بدون أي مكتبات خارجية؛ تكتب اختبارات الوحدة مباشرة بجوار الكود تحت `#[cfg(test)]` وتشغّلها بـ `cargo test`، وحتى أمثلة التوثيق (`///`) تُترجَم وتُختبر تلقائيًا (Doc-tests) لضمان أنها لا تصبح قديمة أبدًا.

## مثال عملي

````rust
/// تحسب مربع عدد صحيح.
///
/// # أمثلة (يختبرها cargo test تلقائيًا في المكتبات)
/// ```
/// assert_eq!(square(4), 16);
/// ```
pub fn square(n: i32) -> i32 {
    n * n
}

pub fn divide(a: i32, b: i32) -> i32 {
    if b == 0 {
        panic!("القسمة على صفر غير مسموحة");
    }
    a / b
}

#[cfg(test)] // تُترجَم هذه الوحدة فقط عند تشغيل cargo test
mod tests {
    use super::*; // تجلب دوال الوحدة الأب (حتى الخاصة منها)

    #[test]
    fn square_works() {
        assert_eq!(square(5), 25);
        assert_ne!(square(3), 10);
    }

    #[test]
    #[should_panic(expected = "القسمة على صفر")] // يتحقق من حدوث panic بالرسالة المتوقعة
    fn divide_by_zero_panics() {
        divide(10, 0);
    }
}
````

### خطأ قريب (Near-Miss)

```rust
// ❌ نسيان استيراد دالة الوحدة الأب داخل mod tests
fn double(x: i32) -> i32 { x * 2 }

#[cfg(test)]
mod tests {
    // نسينا `use super::*;`
    #[test]
    fn test_double() {
        assert_eq!(double(3), 6); // ❌ خطأ: cannot find function `double` in this scope
    }
}
```

**لماذا يفشل؟** `mod tests` وحدة فرعية لها نطاقها المستقل؛ تستطيع رؤية الدوال الخاصة في الأب، لكنها تحتاج `use super::*;` أو `super::double` للوصول إليها.

## مقارنة أنواع الاختبارات في Rust

| النوع | مكانه | ماذا يختبر؟ |
| --- | --- | --- |
| **Unit Tests** | داخل نفس الملف تحت `#[cfg(test)] mod tests` | الدوال العامة والخاصة بدقة |
| **Integration Tests** | مجلد `tests/*.rs` في جذر المشروع | الواجهة العامة (`pub`) للمكتبة كمستخدم خارجي |
| **Doc-tests** | داخل تعليقات `///` فوق الدوال في المكتبة (`lib.rs`) | صحة أمثلة التوثيق وقت `cargo test` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `#[cfg(test)]`؟** حتى لا يتضخم الملف التنفيذي النهائي (`cargo build --release`) بكود الاختبارات.
- **ملاحظة حول Doc-tests:** تعمل تلقائيًا على الحزم المكتبية (`src/lib.rs`)، ولا تُشغَّل على الحزم التنفيذية فقط (`src/main.rs`).

## خطأ شائع

> **الخطأ:** كتابة `assert!(a == b)` بدل `assert_eq!(a, b)`.
> **التصحيح:** عند الفشل، `assert!` تطبع فقط "assertion failed"، بينما `assert_eq!` تطبع القيمتين الفعلية والمتوقعة جنبًا إلى جنب فتسرّع التشخيص.

## توقّع النتيجة

كيف يمكنك اختبار دالة تُرجع `Result` دون استدعاء `.unwrap()`؟

```rust
#[cfg(test)]
mod tests {
    #[test]
    fn parse_works() -> Result<(), std::num::ParseIntError> {
        let n: i32 = "42".parse()?;
        assert_eq!(n, 42);
        Ok(())
    }
}
```

<details>
<summary>تحقق من توقعك</summary>

**يعمل الاختبار بنجاح!**
تسمح Rust لدوال `#[test]` بإرجاع `Result<(), E>`؛ فإذا عاد `Ok(())` نجح الاختبار، وإذا فشل `?` وأرجع `Err(e)` فشل الاختبار مع طباعة الخطأ بوضوح.

</details>

## تحدي

اكتب دالة `is_palindrome(s: &str) -> bool` تتحقق إن كان النص يُقرأ بنفس الشكل من اليمين واليسار (تلميح: قارن `s.chars()` مع `s.chars().rev()` عبر `.eq(...)`)، ثم اكتب اختبارين بـ `#[test]`: واحد لحالة صحيحة مثل `"radar"` وآخر لحالة خاطئة مثل `"rust"`.

<details>
<summary>الحل المقترح</summary>

```rust
pub fn is_palindrome(s: &str) -> bool {
    s.chars().eq(s.chars().rev())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_palindrome() {
        assert!(is_palindrome("radar"));
        assert!(is_palindrome("رادار"));
    }

    #[test]
    fn rejects_non_palindrome() {
        assert!(!is_palindrome("rust"));
    }
}
```

</details>

---

- ضع اختبارات الوحدة في `#[cfg(test)] mod tests` مع `use super::*;` لاختبار الدوال العامة والخاصة دون تضخيم البناء النهائي.
- فضّل `assert_eq!` و `assert_ne!` لرسائل فشل أوضح، واستخدم `#[should_panic(expected = "...")]` للتحقق من حالات الانهيار.
- وثّق الدوال بـ `///` وولّد التوثيق بأمر `cargo doc --open`؛ واختبارات التوثيق تُشغَّل تلقائيًا مع `cargo test` في المكتبات.

**المصادر:** The Rust Programming Language (Ch. 11)، The rustdoc Book | **التالي:** [5.1 المؤشرات الذكية](../level-05-advanced-idiomatic/01-smart-pointers.md)
