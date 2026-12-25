# 3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق (`Unit`, `Integration`, `Doc-Tests`)

يدمج Rust طبقات الاختبار داخل Cargo مباشرةً بلا إطار خارجي: **اختبارات الوحدة** (`#[cfg(test)]`) بجانب الكود، **اختبارات التكامل** (`tests/`) التي تختبر الواجهة العامة كمستخدم خارجي، و **اختبارات التوثيق** (`rustdoc`) التي تضمن أن أمثلة التوثيق تعمل دائمًا ولا تتقادم.

> **حدود الملكية والترابط المنهجي:** هذا الدرس هو المرجع الأساسي لبنية اختبارات `Cargo` وعزل التبعيات عبر السمات. وللاختبار الخصائصي المتقدم راجع [12.1 (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md)، وللاختبار العشوائي راجع [9.4 (`cargo-fuzz`)](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).

**خريطة الدرس:** نبدأ بعزل التبعيات خلف `&dyn Clock` وتسجيل اختبارات الوحدة (`#[test]` و `#[cfg(test)]`) في **مثال عملي**، ثم اختبارات التوثيق (`rustdoc`، `compile_fail`، `no_run`، `# `) واختبارات التكامل (`tests/*.rs`)، ونختم بقسم متقدم اختياري حول `Miri` والاختبار الخصائصي واختبار الطفرات.

## 1. عزل التبعيات والاختبار المدمج (`#[test]`، `#[cfg(test)]`، و `&dyn Clock`)

**المشكلة في جملة:** كيف تختبر دالة تعتمد على ساعة النظام أو الشبكة بسرعة وحتمية دون انتظار الوقت الحقيقي أو تعطل الاختبار؟

**تشبيه حسي واضح:** عزل الساعة خلف سمة **`Clock`** مثل **اختبار منبّه بساعة يدوية تضبط عقاربها بنفسك** بدل الانتظار 24 ساعة حقيقية لتتأكد أنه يرنّ في الموعد.

**كود قصير:** نعرّف سمة `Clock` وبديلًا خفيفًا `FakeClock(u64)` للاختبار الحتمي:

```rust
trait Clock { fn now_secs(&self) -> u64; }
fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool { clock.now_secs() >= expires_at }

struct FakeClock(u64);
impl Clock for FakeClock { fn now_secs(&self) -> u64 { self.0 } }

assert!(!is_expired(100, &FakeClock(99)));
assert!(is_expired(100, &FakeClock(100)));
```

**ما يحدث خطوة خطوة:**
1. تقبل `is_expired` أي ساعة تحقق `Clock` عبر `&dyn Clock`.
2. في الاختبار نمرّر `FakeClock(99)` ثم `FakeClock(100)` لاختبار الحد الدقيق في ميكروثانية.
3. نضع اختبارات الوحدة داخل الملف نفسه تحت `#[cfg(test)]` لتختبر الدوال الخاصة ولا تدخل ثنائي الإنتاج.

## مثال عملي: تسجيل اختبارات الوحدة (`#[test]` و `#[cfg(test)]`)

السمة `#[test]` تُسجّل الدالة في `cargo test`، بينما تضمن `#[cfg(test)]` عدم ترجمة وحدات الاختبار داخل ثنائي `--release`:

```rust
trait Clock { fn now_secs(&self) -> u64; }
fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool { clock.now_secs() >= expires_at }
struct FakeClock(u64);
impl Clock for FakeClock { fn now_secs(&self) -> u64 { self.0 } }

#[test]
fn token_expires_at_boundary() {
    assert!(!is_expired(100, &FakeClock(99)));
    assert!(is_expired(100, &FakeClock(100)));
}
#[test]
fn property_monotonic_expiration() {
    for t in [100, 101, 500, u64::MAX] { assert!(is_expired(100, &FakeClock(t))); }
}
```

### خطأ قريب (Near-Miss): نسيان `use super::*;` داخل `mod tests`

رغم أن `mod tests` تُكتب داخل نفس الملف، فهي وحدة فرعية منفصلة لها نطاق أسماء خاص بها؛ لذا فنسيان `use super::*;` يمنعها من رؤية دوال الوحدة الأب:

```rust
fn double(x: i32) -> i32 { x * 2 }

#[cfg(test)]
mod tests {
    // ❌ ينقصنا: use super::*;
    #[test]
    fn checks_double() {
        assert_eq!(double(3), 6); // خطأ ترجمة E0425: cannot find function `double`
    }
}
```

**لماذا يفشل؟** `mod tests` وحدة فرعية مستقلة؛ أضف `use super::*;` في أولها.

---

## 2. اختبارات التوثيق (`rustdoc`، `compile_fail`، `no_run`، و `# `)

يترجم `cargo test --doc` كل مثال داخل تعليقات `///` وينفّذه (مع دمج الاختبارات المتوافقة في Edition 2024 لتسريع البناء). كما يتيح `compile_fail` إثبات رفض سوء الاستخدام وقت الترجمة، و `no_run` ترجمة أمثلة الشبكة دون تشغيلها، والبادئة `# ` إخفاء أسطر التجهيز من HTML مع ترجمتها:

````rust
/// يحسب النسبة المئوية الصحيحة بدقة دون فيضان.
/// ```
/// use my_crate::percent;
/// assert_eq!(percent(25, 100), Some(25));
/// assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
/// assert_eq!(percent(1, 0), None);
/// ```
pub fn percent(part: u64, total: u64) -> Option<u64> {
    let ratio = (u128::from(part) * 100).checked_div(u128::from(total))?;
    u64::try_from(ratio).ok()
}
assert_eq!(percent(25, 100), Some(25));
assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
assert_eq!(percent(1, 0), None);
````

وهكذا نستخدم `compile_fail` لإثبات منع البناء الحرفي لنوع بحقل خاص (مع ملاحظة أن `compile_fail` على `rustc` المستقرة يفحص فشل الترجمة فقط؛ وللتحقق من رمز الخطأ الدقيق في CI استخدم `trybuild` كما في [`ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs)):

````rust
/// # إثبات منع البناء المباشر
/// ```compile_fail
/// use my_crate::SessionToken;
/// let _bad = SessionToken(String::from("forged"));
/// ```
pub struct SessionToken(String);
impl SessionToken {
    pub fn new(raw: &str) -> Option<Self> { (raw.len() >= 8).then(|| Self(raw.to_owned())) }
    pub fn as_str(&self) -> &str { &self.0 }
}
assert_eq!(SessionToken::new("sec-token-1").unwrap().as_str(), "sec-token-1");
assert!(SessionToken::new("short").is_none());
````

---

## 3. اختبارات التكامل (`tests/*.rs` و `tests/common/mod.rs`)

يترجم Cargo كل ملف مباشر في `tests/*.rs` كحزمة خارجية مستقلة لا ترى إلا العناصر العامة (`pub`) في `src/lib.rs` (ولا ترى `#[cfg(test)]` إلا بتصدير مساعدات الاختبار خلف ميزة `test-util`). وللمساعدات المشتركة ضعها في **`tests/common/mod.rs`** لا `tests/common.rs` حتى لا تُعامَل كملف اختبار فارغ:

```rust,lib
// src/lib.rs داخل حزمة billing
pub fn apply_discount(price: u64, percent: u64) -> u64 {
    price - (price * percent.min(100)) / 100
}
```

ثم يستدعيها ملف اختبار التكامل `tests/billing_test.rs` كحزمة خارجية مستقلة:

```rust
// [أداة: اختبار تكامل في tests/billing_test.rs — شغّله عبر cargo test --test billing_test]
mod common;
use billing::apply_discount;

#[test]
fn applies_valid_discount() { assert_eq!(apply_discount(common::sample_price(), 25), 150); }
#[test]
fn caps_discount() { assert_eq!(apply_discount(common::sample_price(), 150), 0); }
```

> **تطبيق عملي:** راجع [`level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) و [`core_integration.rs`](../examples/level-03-core-lib/tests/core_integration.rs)، ومختبر [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) و [`mutation_lab.rs`](../exercises/ex-03-errors-and-macros/src/mutation_lab.rs).

## مقارنة أنواع الاختبارات في Rust

| نوع الاختبار | مكانه في المشروع | ما يختبره | الوصول للكود الخاص (`private`) |
| --- | --- | --- | --- |
| **Unit Tests** | داخل الملف نفسه (`#[cfg(test)] mod tests`) | الدوال والوحدات الداخلية والمنطق الدقيق | **نعم** |
| **Integration Tests** | مجلد `tests/*.rs` في جذر الحزمة | الواجهة العامة (`pub`) كمستخدم خارجي | **لا** (`pub` فقط) |
| **Doc-Tests** | تعليقات `///` فوق العناصر العامة | أمثلة التوثيق (`cargo test --doc`) | **لا** (`pub` فقط) |
| **Property Tests & Miri** | `#[test]` / `proptest!` + `cargo +nightly miri test` | ثوابت رياضية + كشف UB في الذاكرة | حسب مكان الاختبار |

---

## قسم متقدم يمكن تخطيه: كشف السلوك غير المعرّف (`Miri`)، الاختبار الخصائصي، واختبار الطفرات

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند كتابة كود `unsafe` أو قياس جودة مجموعة اختباراتك.

- **`Miri` (`cargo +nightly miri test`):** مفسّر يكشف السلوك غير المعرّف (`UB`) في اختباراتك مثل القراءة خارج الحدود وانتهاك قواعد تشارك الإشارة (`Aliasing` — `Stacked/Tree Borrows`) وسباقات البيانات وتسرّب الذاكرة (انظر [المستوى 7](../level-07-unsafe-ffi-and-miri/README.md)).
- **الاختبار الخصائصي (`Property-Based Testing`):** بدل مثالين ثابتين، تصوغ ثابتًا عامًا وتختبره على مئات المدخلات المولَّدة (بـ `proptest` أو بمولّد حتمي خفيف مثل `SplitMix64` يستخدم `wrapping_add`/`wrapping_mul` و `>>` و `^`):

```rust
fn normalize_percent(part: u64, total: u64) -> Option<u64> {
    u64::try_from((u128::from(part) * 100).checked_div(u128::from(total))?).ok()
}
struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}
let mut rng = SplitMix64(0xCAFE_BABE);
let total = (rng.next_u64() % 1000) + 1;
assert!(normalize_percent(rng.next_u64() % (total + 1), total).unwrap() <= 100);
```

- **اختبار الطفرات (`Mutation Testing`):** يحقن عطلًا صغيرًا متعمدًا (**طفرة `Mutant`** مثل قلب `>=` إلى `>`)؛ فإذا لم يفشل أي اختبار فقد نجت الطفرة (`Survived`) مما يكشف ضعف التأكيدات:

```rust
fn is_unprivileged_port(port: u16) -> bool { port >= 1024 }
fn mutant_port(port: u16) -> bool { port > 1024 } // طفرة off-by-one

// اختبار سطحي (8080) -> تنجو الطفرة!
assert!(is_unprivileged_port(8080) && mutant_port(8080));
// اختبار القيمة الحدّية (1024) -> يقتل الطفرة فورًا
assert!(is_unprivileged_port(1024) && !mutant_port(1024));
```

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفضّل الـ Fake Trait البسيط على أطر Mocking الثقيلة؟** لأن عزل I/O خلف `trait` صغير يجعل الاختبار سريعًا وحتميًا؛ ويمكن للاختبارات إرجاع `Result<(), E>` لاستخدام `?` مباشرةً، مع خيارات مثل `#[ignore]` و `--nocapture` و `--test-threads=1`.
- **قياس المهل الزمنية (`Instant` لا `SystemTime`):** استخدم دائمًا **`std::time::Instant`** (ساعة رتيبة لا تقفز للخلف عند مزامنة NTP).

## خطأ شائع

> **الخطأ:** وضع اختبارات الوحدة دون `#[cfg(test)]`، أو الاعتماد على حالة عالمية مشتركة رغم أن `cargo test` يشغّل الاختبارات متوازيًا، أو حشو تهيئة طويلة داخل `#[should_panic(expected = "...")]`.
> **التصحيح:** ضع اختبارات الوحدة داخل `#[cfg(test)]`، اعزل حالة كل اختبار، واجعل تهيئة `#[should_panic]` خالية من الأعطال وحدّد `expected` بدقة أو استبدل `panic!` بـ `Result`.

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
trait Store { fn get(&self, k: &str) -> Option<u32>; }
fn get_or_zero(s: &dyn Store, k: &str) -> u32 { s.get(k).unwrap_or(0) }

struct MemStore;
impl Store for MemStore {
    fn get(&self, k: &str) -> Option<u32> { if k == "hits" { Some(42) } else { None } }
}

#[test]
fn returns_value_when_present() { assert_eq!(get_or_zero(&MemStore, "hits"), 42); }
#[test]
fn returns_zero_when_missing() { assert_eq!(get_or_zero(&MemStore, "miss"), 0); }
```

</details>

---

- اختبارات الوحدة (`#[cfg(test)]`) تفحص التفاصيل الخاصة، واختبارات التكامل (`tests/`) والتوثيق (`///`) تفحص الواجهة العامة.
- استخدم `compile_fail` لإثبات رفض سوء الاستخدام وقت الترجمة، و `no_run` لأمثلة الشبكة/الملفات، والبادئة `# ` لإخفاء أسطر التجهيز في `rustdoc`.
- اعزل I/O والوقت خلف Traits صغيرة (`&dyn Clock`) لكتابة اختبارات سريعة وحتمية، واستخدم `Drop` لتنظيف الـ Fixtures.

**المصادر:** [The Rust Programming Language (Ch. 11)](https://doc.rust-lang.org/book/)، [The rustdoc Book](https://doc.rust-lang.org/rustdoc/)، [Effective Rust (Item 30)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 12)](https://rust-for-rustaceans.com/)، [Miri](https://github.com/rust-lang/miri)، [Proptest Book](https://proptest-rs.github.io/proptest/intro.html) | **السابق:** [3.2ب احتواء الذعر وأدوات التشخيص](02b-panic-containment-and-diagnostics.md) | **التالي:** [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](04-declarative-macros.md) | **الدليل:** [دليل المستوى](./README.md)
