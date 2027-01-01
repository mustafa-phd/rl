# 3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق (`Unit`, `Integration`, `Doc-Tests`)

يدمج Rust طبقات الاختبار داخل Cargo مباشرةً بلا إطار خارجي: **اختبارات الوحدة** (`#[cfg(test)]`) بجانب الكود، **اختبارات التكامل** (`tests/`) التي تختبر الواجهة العامة كمستخدم خارجي، و **اختبارات التوثيق** (`rustdoc`) التي تضمن أن أمثلة التوثيق تعمل دائمًا ولا تتقادم.

> **حدود الملكية والترابط المنهجي:** هذا الدرس هو المرجع الأساسي لبنية اختبارات `Cargo` وعزل التبعيات عبر السمات. وللاختبار الخصائصي المتقدم راجع [12.1 (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md)، وللاختبار العشوائي راجع [9.4 (`cargo-fuzz`)](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).

**خريطة الدرس:** نبدأ بعزل التبعيات خلف `&dyn Clock` وتسجيل اختبارات الوحدة (`#[test]` و `#[cfg(test)]`) في **مثال عملي**، ثم اختبارات التوثيق (`rustdoc`، `compile_fail`، `no_run`، `# `) واختبارات التكامل (`tests/*.rs`)، ونختم بقسم متقدم اختياري حول مُفسّر كشف السلوك غير المعرّف (`Miri`) والاختبار الخصائصي واختبار الطفرات.

## 1. عزل التبعيات والاختبار المدمج (`#[test]`، `#[cfg(test)]`، و `&dyn Clock`)

**المشكلة في جملة:** كيف تختبر دالة تعتمد على ساعة النظام أو الشبكة بسرعة وحتمية دون انتظار الوقت الحقيقي أو تعطل الاختبار؟

**تشبيه حسي واضح:** عزل الساعة خلف سمة **`Clock`** مثل **اختبار منبّه بساعة يدوية تضبط عقاربها بنفسك** بدل الانتظار 24 ساعة حقيقية لتتأكد أنه يرنّ في الموعد.

**كود قصير:** نعرّف سمة `Clock` وبديلًا خفيفًا `FakeClock(u64)` للاختبار الحتمي:

```rust
trait Clock {
    fn now_secs(&self) -> u64;
}
fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool {
    clock.now_secs() >= expires_at
}
struct FakeClock(u64);
impl Clock for FakeClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}
assert!(!is_expired(100, &FakeClock(99)) && is_expired(100, &FakeClock(100)));
```

تمرير الساعة خلف `&dyn Clock` يفصل منطق الانتهاء عن وقت النظام الحقيقي، فتتمكن الاختبارات من فحص الحد الدقيق (`99` قبل الانتهاء و`100` لحظة الانتهاء) عبر `FakeClock` في ميكروثانية وبحتمية كاملة، وعند وضع اختبارات الوحدة تحت `#[cfg(test)]` فإنها ترى الدوال الخاصة دون أن تدخل ثنائي الإنتاج.

## مثال عملي: تسجيل اختبارات الوحدة (`#[test]` و `#[cfg(test)]`)

**المشكلة في جملة:** كيف نُشغّل اختبارات الوحدة تلقائيًا عبر `cargo test` دون أن يتضخم حجم الثنائي النهائي بكود الاختبارات؟

**تشبيه حسي واضح:** السمة **`#[cfg(test)]`** تشبه **جهاز فحص جودة يُركَّب في المصنع فقط** ويُفك قبل شحن المنتج للعميل، بينما **`#[test]`** تضع علامة على كل فحص ليشغّله Cargo تلقائيًا.

**كود قصير:** نُسجّل اختبارين يتحققان من الحد الدقيق لانتهاء الصلاحية واستمراريته عبر `FakeClock`:

```rust
struct FakeClock(u64);
impl FakeClock {
    fn is_expired(&self, expires_at: u64) -> bool {
        self.0 >= expires_at
    }
}
#[test]
fn token_valid_before_boundary() {
    assert!(!FakeClock(99).is_expired(100));
}
#[test]
fn token_expires_at_boundary() {
    assert!(FakeClock(100).is_expired(100));
}
```

تثبت حالتا الاختبار `token_valid_before_boundary` و`token_expires_at_boundary` صحة شرط الحد (`>=`) عند النقطتين الحرجتين `99` و`100` معًا، وبوضعهما داخل `#[cfg(test)] mod tests` يبنيهما Cargo أثناء الاختبار فقط ويُقصيهما تمامًا عن بناء `--release`.

### خطأ قريب (Near-Miss): نسيان `use super::*;` داخل `mod tests`

رغم أن `mod tests` تُكتب داخل نفس الملف، فهي وحدة فرعية منفصلة لها نطاق أسماء خاص بها؛ لذا فنسيان `use super::*;` يمنعها من رؤية دوال الوحدة الأب:

```rust
// ❌ خطأ ترجمة E0425: نسيان `use super::*;` داخل وحدة الاختبارات `mod tests`
fn double(val: i32) -> i32 {
    val * 2
}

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

**المشكلة في جملة:** مع تطوّر المكتبة، تتقادم الأمثلة المكتوبة داخل تعليقات التوثيق سريعًا فتُضلّل المستخدمين بأكواد لا تترجم؛ كيف نضمن أن كل مثال في التوثيق يبقى صحيحًا ومختبرًا تلقائيًا؟

**تشبيه حسي واضح:** اختبارات التوثيق (`rustdoc`) تشبه **كتيّب تشغيل يُختبر عمليًا في المصنع قبل كل شحنة**: يترجم `cargo test --doc` كل مثال داخل تعليقات `///` وينفّذه تلقائيًا (مع دمج الاختبارات المتوافقة في Edition 2024 لتسريع البناء). كما يتيح `compile_fail` إثبات رفض سوء الاستخدام وقت الترجمة، و `no_run` ترجمة أمثلة الشبكة دون تشغيلها، والبادئة `# ` إخفاء أسطر التجهيز من صفحات `HTML`.

ويتوقف التشبيه عند رموز أخطاء `compile_fail` الدقيقة على `rustc` المستقرة لأنها تفحص فشل الترجمة فقط؛ وللتحقق من رمز الخطأ الدقيق في التكامل المستمر نستخدم `trybuild` كما في [`ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs).

**كود قصير:** نكتب أولًا مثال توثيق قياسي داخل تعليقات `///` لدالة `percent`:

```rust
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
```

يستخرج `cargo test --doc` الكتلة داخل تعليقات `///` ويشغّلها كاختبار فعلي يضمن بقاء التوثيق متزامنًا مع الكود، ويؤكّد ثبات الحساب عبر التوسيع إلى `u128` ومنع القسمة على صفر بـ `checked_div`.

ننتقل الآن إلى مثال `compile_fail` لإثبات منع البناء الحرفي لنوع بحقل خاص (`SessionToken`):

```rust
/// # إثبات منع البناء المباشر
/// ```compile_fail
/// use my_crate::SessionToken;
/// let _bad = SessionToken(String::from("forged"));
/// ```
pub struct SessionToken(String);
impl SessionToken {
    pub fn new(raw: &str) -> Option<Self> {
        (raw.len() >= 8).then(|| Self(raw.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
assert_eq!(SessionToken::new("sec-token-1").unwrap().as_str(), "sec-token-1");
```

إبقاء الحقل الداخلي لـ `SessionToken` خاصًا يغلق باب البناء المباشر فيفشل مثال `compile_fail` كما هو مقصود وينجح اختبار التوثيق، فلا يُبنى الرمز إلا عبر بوابة `SessionToken::new(...)` التي ترفض أي قيمة أقصر من 8 أحرف بـ `None`.

---

## 3. اختبارات التكامل (`tests/*.rs` و `tests/common/mod.rs`)

**المشكلة في جملة:** اختبارات الوحدة ترى الدوال الخاصة؛ كيف نضمن أن الواجهة العامة (`pub`) لـ `src/lib.rs` مكتملة وسهلة الاستخدام من منظور مستخدم خارجي؟

**تشبيه حسي واضح:** اختبارات التكامل في مجلد **`tests/`** تشبه **مشتريًا يختبر الجهاز من واجهته الخارجية فقط** دون فتح الغطاء الداخلي، بينما يضع مجلد `tests/common/mod.rs` أدوات الفحص المشتركة في درج جانبي لا يُعامل كاختبار مستقل.

**كود قصير:** يترجم Cargo كل ملف مباشر في `tests/*.rs` كحزمة خارجية مستقلة لا ترى إلا العناصر العامة (`pub`) في `src/lib.rs` (ولا ترى `#[cfg(test)]` إلا بتصدير مساعدات الاختبار خلف ميزة `test-util`):

```rust,lib
// src/lib.rs داخل حزمة billing
pub fn apply_discount(price: u64, percent: u64) -> u64 {
    let clamped_percent = u128::from(percent.min(100));
    let discount = ((u128::from(price) * clamped_percent) / 100) as u64;
    price - discount
}
```

تصدير `pub fn apply_discount` يجعلها جزءًا من الواجهة العامة المرئية لملفات `tests/*.rs`. وتحمي الدالة نفسها من نوعين من الفيضان معًا: يثبّت `percent.min(100)` سقف الخصم عند `100%` فلا يتجاوز `discount` السعر الأصلي (منع فيضان الطرح)، ويوسّع `u128::from(...)` الضرب الوسيط إلى 128 بتًا فلا يفيض حاصل الضرب حتى عند `price = u64::MAX`.

ثم يستدعيها ملف اختبار التكامل `tests/billing_test.rs` كحزمة خارجية مستقلة:

```rust
// [أداة: اختبار تكامل في tests/billing_test.rs — شغّله عبر cargo test --test billing_test]
mod common;
use billing::apply_discount;

#[test]
fn applies_valid_discount() {
    assert_eq!(apply_discount(common::sample_price(), 25), 150);
}
#[test]
fn caps_discount() {
    assert_eq!(apply_discount(common::sample_price(), 150), 0);
}
#[test]
fn handles_max_price_without_overflow() {
    assert_eq!(apply_discount(u64::MAX, 100), 0);
}
```

يستورد `tests/billing_test.rs` الدالة `billing::apply_discount` كمستخدم خارجي حقيقي لا يرى سوى `pub`، ويستدعي `common::sample_price()` من `tests/common/mod.rs` بدل `tests/common.rs` حتى لا يعامله Cargo كملف اختبار مستقل؛ كما تغطي الاختبارات الثلاثة الخصم العادي، وتثبيت السقف عند `100%`، وحالة الحد الأقصى `u64::MAX` بلا فيضان.

> **تطبيق عملي:** راجع [`examples/level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) و [`examples/level-03-core-lib/tests/core_integration.rs`](../examples/level-03-core-lib/tests/core_integration.rs)، ومختبر [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) و [`mutation_lab.rs`](../exercises/ex-03-errors-and-macros/src/mutation_lab.rs).

## مقارنة أنواع الاختبارات في Rust

يوضّح الجدول التالي الفروق العملية بين طبقات الاختبار الأربع في Cargo وحدود وصول كل منها:

| نوع الاختبار | مكانه في المشروع | ما يختبره | الوصول للكود الخاص (`private`) |
| --- | --- | --- | --- |
| **Unit Tests** | داخل الملف نفسه (`#[cfg(test)] mod tests`) | الدوال والوحدات الداخلية والمنطق الدقيق | **نعم** |
| **Integration Tests** | مجلد `tests/*.rs` في جذر الحزمة | الواجهة العامة (`pub`) كمستخدم خارجي | **لا** (`pub` فقط) |
| **اختبارات التوثيق (Doc-Tests)** | تعليقات `///` فوق العناصر العامة | أمثلة التوثيق (`cargo test --doc`) | **لا** (`pub` فقط) |
| **Property Tests & Miri** | `#[test]` / `proptest!` + `cargo +nightly miri test` | ثوابت رياضية + كشف السلوك غير المعرّف (`UB`) في الذاكرة | حسب مكان الاختبار |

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
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }
}
let mut rng = SplitMix64(0xCAFE_BABE);
let total = (rng.next_u64() % 1000) + 1;
assert!(normalize_percent(rng.next_u64() % (total + 1), total).unwrap() <= 100);
```

تعتمد `normalize_percent` على التوسيع إلى `u128` لتجنّب فيضان الضرب وعلى `checked_div` لإرجاع `None` عند القسمة على صفر، بينما يولّد `SplitMix64(0xCAFE_BABE)` مدخلات حتمية قابلة لإعادة الإنتاج تتحقّق من الثابت `result <= 100` لكل `part <= total` بدل الاكتفاء بقيمة يدوية واحدة.

- **اختبار الطفرات (`Mutation Testing`):** يحقن عطلًا صغيرًا متعمدًا (**طفرة `Mutant`** مثل قلب `>=` إلى `>`)؛ فإذا لم يفشل أي اختبار فقد نجت الطفرة (`Survived`) مما يكشف ضعف التأكيدات:

```rust
fn is_unprivileged_port(port: u16) -> bool {
    port >= 1024
}
fn mutant_port(port: u16) -> bool {
    port > 1024
} // طفرة off-by-one

// اختبار سطحي (8080) -> تنجو الطفرة!
assert!(is_unprivileged_port(8080) && mutant_port(8080));
// اختبار القيمة الحدّية (1024) -> يقتل الطفرة فورًا
assert!(is_unprivileged_port(1024) && !mutant_port(1024));
```

عند المنفذ `8080` تتفق الدالة الأصلية `is_unprivileged_port` مع الطفرة `mutant_port` على `true` فتنجو الطفرة ويكشف ذلك سطحية الاختبار؛ أما فحص القيمة الحدّية `1024` فيفرّق بينهما فورًا (`true` مقابل `false`) ويقتل الطفرة ليثبت دقة التأكيدات عند الحدود.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفضّل الـ Fake Trait البسيط على أطر Mocking الثقيلة؟** لأن عزل عمليات الإدخال والإخراج (`I/O`) خلف `trait` صغير يجعل الاختبار سريعًا وحتميًا؛ ويمكن للاختبارات إرجاع `Result<(), E>` لاستخدام `?` مباشرةً، مع خيارات مثل `#[ignore]` و `--nocapture` و `--test-threads=1`.
- **قياس المهل الزمنية (`Instant` لا `SystemTime`):** استخدم دائمًا **`std::time::Instant`** (ساعة رتيبة لا تقفز للخلف عند مزامنة الوقت الشبكي عبر `NTP`).
- **توحيد سمة `Clock` عبر مساحة العمل (`ttl-store`):** تعتمد [`level-03-core-lib`](../examples/level-03-core-lib/src/lib.rs) على حزمة الساعة المشتركة في [`examples/ttl-store/src/clock.rs`](../examples/ttl-store/src/clock.rs) (تضم `Clock` و`ClockError` و`SystemClock` و`FixedClock` و`FailingClock`)، بحيث تُعيد `is_expired` الفشل المغلق (`true`) عند تعذّر قراءة الساعة بدل التوقّف الطارئ أو السقوط الصامت إلى الصفر.
- **اختبار ميزانية التخصيص على الكومة (`rl-alloc-counter`):** تعتمد حزم المستوى 3 (`level-03-cli` و`level-03-core-lib` و`level-03-derive`) في `[dev-dependencies]` على [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`measure_allocs` و`assert_max_allocs`) لقياس التخصيصات على الخيط المستدعي فقط دون تداخل مع خيوط `cargo test` المتوازية.

## خطأ شائع

> **الخطأ:** وضع اختبارات الوحدة دون `#[cfg(test)]`، أو الاعتماد على حالة عالمية مشتركة رغم أن `cargo test` يشغّل الاختبارات متوازيًا، أو حشو تهيئة طويلة داخل `#[should_panic(expected = "...")]`.
> **التصحيح:** ضع اختبارات الوحدة داخل `#[cfg(test)]`، اعزل حالة كل اختبار، واجعل تهيئة `#[should_panic]` خالية من الأعطال وحدّد `expected` بدقة أو استبدل `panic!` بـ `Result`.

## توقّع النتيجة

هل ينجح هذا الاختبار الموسوم بـ `#[should_panic(expected = "صفر")]`؟

```rust
fn must_nonzero(val: u32) -> u32 {
    assert!(val > 0, "القيمة يجب ألا تساوي صفر");
    val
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

عرّف سمة `trait Store { fn get(&self, key: &str) -> Option<u32>; }`، واكتب دالة `get_or_zero(store: &dyn Store, key: &str) -> u32`، ثم اكتب اختبار وحدة (`#[test]`) يتحقق من وجود المفتاح وغيابه باستخدام `struct MemStore`.

<details>
<summary>الحل المقترح</summary>

```rust
trait Store {
    fn get(&self, key: &str) -> Option<u32>;
}
fn get_or_zero(store: &dyn Store, key: &str) -> u32 {
    store.get(key).unwrap_or(0)
}
struct MemStore;
impl Store for MemStore {
    fn get(&self, key: &str) -> Option<u32> {
        (key == "hits").then_some(42)
    }
}
#[test]
fn get_or_zero_handles_hit_and_miss() {
    assert_eq!(get_or_zero(&MemStore, "hits"), 42);
    assert_eq!(get_or_zero(&MemStore, "miss"), 0);
}
```

فصل الاستعلام خلف `&dyn Store` يتيح حقن البديل الخفيف `MemStore` بدل قاعدة بيانات حقيقية، فيختبر `get_or_zero_handles_hit_and_miss` حالتي وجود المفتاح `"hits"` (`42`) وغيابه `"miss"` (`0`) بحتمية كاملة.

</details>

---

- اختبارات الوحدة (`#[cfg(test)]`) تفحص التفاصيل الخاصة، واختبارات التكامل (`tests/`) والتوثيق (`///`) تفحص الواجهة العامة.
- استخدم `compile_fail` لإثبات رفض سوء الاستخدام وقت الترجمة، و `no_run` لأمثلة الشبكة/الملفات، والبادئة `# ` لإخفاء أسطر التجهيز في `rustdoc`.
- اعزل I/O والوقت خلف سمات (`Traits`) صغيرة (`&dyn Clock`) لكتابة اختبارات سريعة وحتمية، واستخدم `Drop` لتنظيف الـ Fixtures.

**المصادر:** [The Rust Programming Language (Ch. 11)](https://doc.rust-lang.org/book/)، [The rustdoc Book](https://doc.rust-lang.org/rustdoc/)، [Effective Rust (Item 30)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 12)](https://rust-for-rustaceans.com/)، [Miri](https://github.com/rust-lang/miri)، [Proptest Book](https://proptest-rs.github.io/proptest/intro.html) | **السابق:** [3.2ب احتواء الذعر وأدوات التشخيص](02b-panic-containment-and-diagnostics.md) | **التالي:** [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](04-declarative-macros.md) | **الدليل:** [دليل المستوى](./README.md)
