# 3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق (`Unit`, `Integration`, `Doc-Tests`)

يدمج Rust أربع طبقات اختبار داخل Cargo بلا إعداد إضافي: **اختبارات الوحدة** (`#[cfg(test)]`)، **اختبارات التكامل** (`tests/`)، **اختبارات التوثيق** (`rustdoc`) التي تضمن أن أمثلة التوثيق لا تتقادم أبدًا، وتمهيد **الاختبار الخصائصي** (Property-Based Testing) للتحقق من الثوابت بدل أمثلة ثابتة.

## مثال عملي: اختبارات وحدة + عزل تبعية عبر Trait (Mocking / Fixture)

```rust
// عزل التبعية الخارجية خلف سمة (Trait) يتيح اختبار المنطق بلا شبكة أو قاعدة بيانات
trait Clock {
    fn now_secs(&self) -> u64;
}

fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool {
    clock.now_secs() >= expires_at
}

// Fixture / Mock خفيف في الاختبار فقط (لا يحتاج أي مكتبة خارجية!)
struct FakeClock(u64);
impl Clock for FakeClock {
    fn now_secs(&self) -> u64 { self.0 }
}

#[test]
fn token_expires_at_boundary() {
    assert!(!is_expired(100, &FakeClock(99)));
    assert!(is_expired(100, &FakeClock(100))); // حالة حدية (Boundary)
}

#[test]
fn property_monotonic_expiration() {
    // تمهيد للاختبار الخصائصي: أي وقت أكبر من expires_at يجب أن يكون منتهيًا
    for t in [100, 101, 500, u64::MAX] {
        assert!(is_expired(100, &FakeClock(t)));
    }
}
```

### مثال اختبار توثيق (`rustdoc` — يُترجم ويُنفَّذ تلقائيًا عند `cargo test`)

````rust
/// يحسب النسبة المئوية الصحيحة بين `0` و `100`.
///
/// # أمثلة (Doc-Test)
/// ```
/// use my_crate::percent; // يترجم rustdoc كل اختبار توثيق كحزمة خارجية مستقلة
/// assert_eq!(percent(25, 100), Some(25));
/// assert_eq!(percent(1, 0), None);
/// ```
pub fn percent(part: u64, total: u64) -> Option<u64> {
    if total == 0 { None } else { Some((part * 100) / total) }
}

fn main() {
    assert_eq!(percent(25, 100), Some(25));
    assert_eq!(percent(1, 0), None);
    println!("doc-test logic ok");
}
````

> **ملاحظة:** عند نسخ المثال إلى حزمة مكتبة (`src/lib.rs`)، استبدل `my_crate` باسم حزمتك في `Cargo.toml` (مع استبدال الشرطات `-` بشرطات سفلية `_` إن وُجدت).

### خطأ قريب (Near-Miss)

```rust
// ❌ نسيان استيراد عناصر الوحدة الأب داخل `mod tests`
fn double(x: i32) -> i32 { x * 2 }

#[cfg(test)]
mod tests {
    // ينقصنا: use super::*;
    #[test]
    fn checks_double() {
        assert_eq!(double(3), 6); // خطأ ترجمة E0425: cannot find function `double` in this scope
    }
}
```

**لماذا يفشل؟** `mod tests` وحدة فرعية مستقلة لها نطاقها الخاص؛ يجب استيراد ما تختبره عبر `use super::*;`.

## مقارنة أنواع الاختبارات في Rust

| نوع الاختبار | مكانه في المشروع | ما يختبره | الوصول للكود الخاص (`private`) |
| --- | --- | --- | --- |
| **Unit Tests** | داخل الملف نفسه (`#[cfg(test)] mod tests`) | الدوال والوحدات الداخلية والمنطق الدقيق | **نعم** (يصل للدوال الخاصة) |
| **Integration Tests** | مجلد `tests/*.rs` في جذر الحزمة | الواجهة العامة (`pub`) كمستخدم خارجي حقيقي | **لا** (`pub` فقط) |
| **Doc-Tests** | تعليقات `///` فوق العناصر العامة | أمثلة التوثيق داخل `cargo test --doc` | **لا** (`pub` فقط) |
| **Property Tests** | `#[test]` أو `proptest!` (المستوى 8) | ثوابت رياضية عبر مئات المدخلات العشوائية | حسب مكان الاختبار |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفضّل الـ Fake Trait البسيط على أطر Mocking الثقيلة؟** لأن عزل I/O خلف `trait` صغير يجعل الاختبار سريعًا وحتميًا ويجبرك على تصميم معماري نظيف (Dependency Inversion)؛ واستخدم `Drop` لإنشاء **RAII Fixtures** تنظّف الملفات المؤقتة تلقائيًا حتى لو فشل الاختبار بـ `panic!`.
- **متى لا تكفي اختبارات الأمثلة الثابتة؟** عندما يكون فضاء المدخلات ضخمًا (محلّلات، بروتوكولات، تشفير)؛ عندها تنتقل للـ Property Testing (`proptest`) والـ Fuzzing والتحقق الصوري في المستويين 7 و 8.

## خطأ شائع

> **الخطأ:** وضع اختبارات الوحدة دون `#[cfg(test)]` أو الاعتماد على ترتيب تنفيذ الاختبارات مع حالة عالمية مشتركة.
> **التصحيح:** `#[cfg(test)]` يمنع تضمين كود الاختبار في ملف الإنتاج النهائي، و `cargo test` يشغّل الاختبارات **متوازيًا على عدة خيوط**؛ فاجعل كل اختبار معزولًا بحالته الخاصة.

## توقّع النتيجة

هل ينجح هذا الاختبار الموسوم بـ `#[should_panic(expected = "صفر")]`؟

```rust
fn must_nonzero(n: u32) -> u32 {
    assert!(n > 0, "القيمة يجب ألا تساوي صفر");
    n
}

#[test]
#[should_panic(expected = "صفر")]
fn rejects_zero() {
    must_nonzero(0);
}
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح الاختبار**؛ لأن `must_nonzero(0)` ينهار بـ `panic!` تحتوي رسالته على الكلمة `"صفر"` تمامًا كما يشترط `expected = "صفر"`.

</details>

## تحدي

عرّف سمة `trait Store { fn get(&self, k: &str) -> Option<u32>; }`، واكتب دالة `get_or_zero(s: &dyn Store, k: &str) -> u32`، ثم اكتب اختبارَي وحدة (`#[test]`): أحدهما لوجود المفتاح والآخر لغيابه باستخدام `struct MemStore`.

<details>
<summary>الحل المقترح</summary>

```rust
trait Store {
    fn get(&self, k: &str) -> Option<u32>;
}

fn get_or_zero(s: &dyn Store, k: &str) -> u32 {
    s.get(k).unwrap_or(0)
}

struct MemStore;
impl Store for MemStore {
    fn get(&self, k: &str) -> Option<u32> {
        if k == "hits" { Some(42) } else { None }
    }
}

#[test]
fn returns_value_when_present() {
    assert_eq!(get_or_zero(&MemStore, "hits"), 42);
}

#[test]
fn returns_zero_when_missing() {
    assert_eq!(get_or_zero(&MemStore, "miss"), 0);
}
```

</details>

---

- اختبارات الوحدة (`#[cfg(test)]`) تفحص التفاصيل الخاصة، واختبارات التكامل (`tests/`) والتوثيق (`///`) تفحص الواجهة العامة.
- اعزل I/O والوقت خلف Traits صغيرة لكتابة اختبارات سريعة وحتمية، واستخدم `Drop` لتنظيف الـ Fixtures.
- الاختبار الخصائصي يكمّل اختبارات الأمثلة الثابتة بفحص القواعد العامة على مدى واسع من المدخلات.

**المصادر:** The Rust Programming Language (Ch. 11)، The rustdoc Book، Effective Rust (Item 30) | **التالي:** [3.4 الماكروز التصريحية والإجرائية](04-macros-declarative-and-procedural.md)
