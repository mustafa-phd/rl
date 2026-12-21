# 2.4 الوحدات، الخصوصية، والاختبارات (`mod`, `pub`, `#[test]`, `rustdoc`)

الخصوصية في Rust **مغلقة افتراضيًا على مستوى الوحدة (`mod`)** لحماية ثوابت الهياكل (Invariants)، وتأتي أدوات الاختبار (`#[test]`, `#[should_panic]`) واختبارات التوثيق (`rustdoc`) مدمجة في اللغة دون أي إطار عمل خارجي.

## مثال عملي

```rust
pub mod auth {
    pub struct Token {
        secret: String, // خاص بالوحدة: يستحيل تعديله مباشرة من الخارج
    }

    impl Token {
        pub fn new(raw: &str) -> Option<Self> {
            (raw.len() >= 8).then(|| Self { secret: raw.to_string() })
        }
        pub fn len(&self) -> usize { self.secret.len() }
    }
}

/// مثال توثيقي يتحقق منه `cargo test --doc` تلقائيًا
#[cfg(test)]
mod tests {
    use super::auth::Token;

    #[test]
    fn rejects_short_tokens() {
        assert!(Token::new("1234").is_none());
    }

    #[test]
    fn accepts_valid_token() {
        let t = Token::new("strong-key").expect("يجب قبول الرمز الصالح");
        assert_eq!(t.len(), 10);
    }

    #[test]
    #[should_panic(expected = "تجاوز الحد")]
    fn panics_on_invariant_breach() {
        let limit = 0usize;
        assert!(limit > 0, "تجاوز الحد");
    }
}
```

### خطأ قريب (Near-Miss)

```rust
mod vault {
    pub struct Key {
        bytes: [u8; 4], // حقل خاص رغم أن الهيكل نفسه pub!
    }
    impl Key {
        pub fn zero() -> Self { Self { bytes: [0; 4] } }
    }
}

// ❌ محاولة قراءة أو بناء حقل خاص من خارج وحدته
fn main() {
    let k = vault::Key::zero();
    println!("{:?}", k.bytes); // خطأ ترجمة E0616: field `bytes` of struct `Key` is private
}
```

**لماذا يفشل؟** جعل `struct` عامًا (`pub`) لا يجعل حقوله عامة تلقائيًا؛ هذا التصميم مقصود ليمنع كود الخارج من كسر ثوابت الهيكل (مثل بناء `Token` فارغ).

## مقارنة مستويات الظهور والاختبارات

| الأداة / المستوى | النطاق | متى تستخدمه؟ |
| --- | --- | --- |
| خاص (افتراضي) | داخل نفس `mod` وأبنائها فقط | إخفاء الحقول الداخلية للحفاظ على الثوابت |
| **`pub(crate)`** | متاح لكل الحزمة الحالية، مخفي عن المستهلكين | دوال داخلية مشتركة بين وحدات المشروع |
| **`pub`** | واجهة عامة مستقرة (Public API) | العقود الموثّقة فقط |
| **Unit Tests (`#[cfg(test)]`)** | داخل نفس الملف (ترى الخاص) | اختبار المنطق الداخلي والحالات الحدية |
| **Integration Tests (`tests/*.rs`)** | خارج الحزمة (ترى `pub` فقط) | اختبار سلوك الواجهة العامة كما يراها المستخدم |
| **Doc-tests (`/// ``` `)** | داخل تعليقات التوثيق | ضمان أن أمثلة التوثيق لا تفسد مع الوقت |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `#[cfg(test)]`؟** يُخبر المترجم ألا يُضمّن كود الاختبارات في الملف التنفيذي الإنتاجي إطلاقًا (صفر زيادة في حجم أو زمن البناء الإنتاجي).
- **هيكل الحزمة القياسي:** `src/lib.rs` للمكتبة القابلة لإعادة الاستخدام والاختبار، و `src/main.rs` نقطة تشغيل رقيقة تستدعي `lib.rs`، و `tests/` لاختبارات التكامل.

## خطأ شائع

> **الخطأ:** كتابة المنطق كله داخل `src/main.rs` ثم التساؤل لماذا لا تستطيع اختبارات التكامل في `tests/` استيراد دواله.
> **التصحيح:** مجلد `tests/` لا يستطيع استيراد إلا الحزم المكتبية (`src/lib.rs`)؛ انقل المنطق إلى `lib.rs` وأبقِ `main.rs` للتهيئة وتشغيل البرنامج فقط.

## توقّع النتيجة

هل يستطيع اختبار موجود داخل `mod tests` (ابن للوحدة الحالية) استدعاء دالة خاصة `fn helper()` في الوحدة الأب؟

```rust
fn helper(x: i32) -> i32 { x + 1 } // دالة خاصة (بدون pub)

#[cfg(test)]
mod tests {
    use super::helper;

    #[test]
    fn can_test_private_helper() {
        assert_eq!(helper(4), 5);
    }
}
```

<details>
<summary>تحقق من توقعك</summary>

**نعم، يترجم وينجح الاختبار!**
في Rust، الوحدات الابنة (مثل `mod tests`) ترى جميع العناصر الخاصة في الوحدة الأب عبر `super::`، ما يسمح باختبار الدوال الداخلية دون كشفها بـ `pub`.

</details>

## تحدي

أنشئ وحدة `mod rate_limit` تحتوي هيكلًا `pub struct Counter` بحقل خاص `count: u32` وحقل `max: u32`، ودالتين عامتين `new(max: u32)` و `try_inc(&mut self) -> bool` (تزيد العدّاد إن كان أقل من `max`)، ثم اكتب اختبارَي `#[test]` يتحققان من النجاح والرفض عند بلوغ الحد.

<details>
<summary>الحل المقترح</summary>

```rust
pub mod rate_limit {
    pub struct Counter {
        count: u32,
        max: u32,
    }

    impl Counter {
        pub fn new(max: u32) -> Self { Self { count: 0, max } }
        pub fn try_inc(&mut self) -> bool {
            if self.count < self.max {
                self.count += 1;
                true
            } else {
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rate_limit::Counter;

    #[test]
    fn enforces_max_limit() {
        let mut c = Counter::new(2);
        assert!(c.try_inc());
        assert!(c.try_inc());
        assert!(!c.try_inc());
    }
}
```

</details>

---

- الخصوصية الافتراضية على مستوى `mod` هي خط الدفاع الأول لحماية ثوابت الهياكل؛ استخدم `pub(crate)` للداخلي و `pub` للواجهة العامة فقط.
- افصل المنطق في `src/lib.rs` ليكون قابلًا لاختبارات التكامل واختبارات التوثيق (`cargo test`).
- الوحدات الابنة (`#[cfg(test)] mod tests`) تصل للعناصر الخاصة عبر `super::` دون تسريبها خارجيًا.

**المصادر:** The Rust Programming Language (Ch. 7، Ch. 11)، The rustdoc Book | **التالي:** [3.1 التعميم والسمات](../level-03-zero-cost-performance/01-generics-and-traits.md)
