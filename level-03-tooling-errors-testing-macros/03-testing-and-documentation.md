# 3.3 الاختبارات، المحاكاة (Mocking)، والتوثيق (`Unit`, `Integration`, `Doc-Tests`)

يدمج Rust أربع طبقات اختبار داخل Cargo بلا إعداد إضافي: **اختبارات الوحدة** (`#[cfg(test)]`)، **اختبارات التكامل** (`tests/`)، **اختبارات التوثيق** (`rustdoc`) التي تضمن أن أمثلة التوثيق لا تتقادم أبدًا، وتمهيد **الاختبار الخصائصي** (Property-Based Testing) للتحقق من الثوابت بدل أمثلة ثابتة.

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**3.3**) هو المرجع الأساسي لبنية اختبارات `Cargo` (`#[cfg(test)]`، `tests/`، `rustdoc`) وعزل التبعيات عبر السمات (`Mocking`/`Fixtures`).

- **الاختبار الخصائصي وتقليص المدخلات (`Shrinking`):** راجع [12.1 الاختبار الخصائصي (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md).
- **الاختبار العشوائي الموجَّه بالتغطية (`cargo-fuzz`/`AFL++`):** راجع [9.4 الاختبار العشوائي وتحصين سلسلة التوريد](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).

**خريطة الدرس:** نبدأ من الصفر بلبنات الاختبار المدمج وعزل التبعيات عبر `&dyn Clock`، ثم نطبّقها في **مثال عملي** متكامل واختبار توثيق (`rustdoc`)، ثم نقارن طبقات الاختبار الأربع (`Unit`، `Integration`، `Doc-Tests`، والاختبارات الخصائصية)، ونختم بالأخطاء الشائعة والتحدي العملي.

## عزل التبعيات والاختبار المدمج (`#[test]`، `#[cfg(test)]`، و `&dyn Clock`)

لماذا يضع Rust اختبارات الوحدة داخل الملف نفسه بجوار الكود بدل مجلد منفصل، ولماذا نعزل الوقت والشبكة خلف سمة (`Trait`)؟ لأن قرب الاختبار يتيح فحص الدوال الخاصة دون كشفها للواجهة العامة، بينما يمنحنا عزل I/O خلف سمة صغيرة مثل `Clock` اختبارات **حتمية وسريعة** لا تتعطل بتغيّر ساعة النظام.

### 1. عزل التبعية خلف `&dyn Clock` وبديل محاكاة خفيف (`FakeClock`)

نعرّف سمة صغيرة `Clock` ودالة تستقبل `&dyn Clock`، ثم نمرّر هيكلًا صفّيًا خفيفًا `FakeClock(u64)` للاختبار الحتمي دون أي مكتبة خارجية:

```rust
trait Clock { fn now_secs(&self) -> u64; }
fn is_expired(expires_at: u64, clock: &dyn Clock) -> bool { clock.now_secs() >= expires_at }

struct FakeClock(u64);
impl Clock for FakeClock { fn now_secs(&self) -> u64 { self.0 } }

assert!(!is_expired(100, &FakeClock(99)));
assert!(is_expired(100, &FakeClock(100)));
```

## مثال عملي: تسجيل اختبارات الوحدة (`#[test]` و `#[cfg(test)]`)

السمة `#[test]` تُسجّل الدالة في مُشغّل `cargo test`، بينما تضمن `#[cfg(test)]` عدم ترجمة وحدات الاختبار وبدائل المحاكاة داخل ثنائي الإنتاج (`--release`). لاحظ اختبار الحالة الحدية واختبار الرتابة معًا:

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

- **متى تفضّل `<C: Clock>` (التوزيع الساكن)؟** فقط في الحلقات الساخنة جدًا حيث تُستدعى الدالة ملايين المرات في الثانية وتريد التضمين المباشر (`inline`) بلا قفزة `vtable`.

### مثال اختبار توثيق (`rustdoc` — يُترجم ويُنفَّذ تلقائيًا عند `cargo test`)

يكتب المطورون أمثلة الاستخدام داخل تعليقات `///` حتى يترجمها `rustdoc` وينفّذ تأكيداتها عند كل `cargo test`، فيستحيل انفصال التوثيق عن سلوك الدالة الفعلي:

````rust
/// يحسب النسبة المئوية الصحيحة بدقة دون فيضان أو تشويه حسابي.
///
/// # أمثلة (Doc-Test)
/// ```
/// use my_crate::percent; // يترجم rustdoc كل اختبار توثيق كحزمة خارجية مستقلة
/// assert_eq!(percent(25, 100), Some(25));
/// assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
/// assert_eq!(percent(1, 0), None);
/// ```
pub fn percent(part: u64, total: u64) -> Option<u64> {
    // توسيع إلى u128 يمنع فيضان `part * 100` دون التشويه الناتج عن `saturating_mul`
    let scaled = u128::from(part) * 100;
    let ratio = scaled.checked_div(u128::from(total))?;
    u64::try_from(ratio).ok()
}

assert_eq!(percent(25, 100), Some(25));
assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
assert_eq!(percent(1, 0), None);
println!("doc-test logic ok"); // doc-test logic ok
````

> **ملاحظة:** توسيع البسط والمقام إلى `u128` يمنع فيضان `(part * 100)` عند القيم الكبيرة مثل `u64::MAX`، ويتفادى أيضًا التشويه الحسابي في `saturating_mul(100)` الذي كان سيُرجع `0` أو `1` بدل `100` لـ `percent(u64::MAX, u64::MAX)`. وعند نسخ المثال إلى حزمة مكتبة (`src/lib.rs`)، استبدل `my_crate` باسم حزمتك في `Cargo.toml` (مع استبدال الشرطات `-` بشرطات سفلية `_` إن وُجدت).

### سمات اختبارات التوثيق المتقدمة (`compile_fail` و `no_run`) والأسطر المخفية (`#`)

أداة `cargo test --doc` ليست مجرد فحص لأمثلة القراءة؛ بل هي **الطريقة الرسمية الوحيدة في Cargo لاختبار ثوابت وقت الترجمة (Compile-Time Invariants)** مثل منع سوء استخدام الواجهة عبر `compile_fail`:

| سمة كتلة التوثيق | هل يُترجم الكود؟ | هل يُنفَّذ الكود؟ | متى تستخدمها؟ |
| --- | --- | --- | --- |
| **افتراضي (` ``` ` أو ` ```rust `)** | **نعم** | **نعم** | القاعدة الافتراضية لكل مثال نقي وسريع بلا شبكة أو قرص |
| **`no_run`** | **نعم** | **لا** | أمثلة تفتح مقبس TCP أو تحذف ملفًا أو تدخل حلقة خادم لا تنتهي؛ تضمن أن المثال **يُترجم دائمًا** دون إتلاف بيئة الاختبار |
| **`compile_fail`** | **يجب أن يفشل** | **لا** | إثبات رفض سوء استخدام الواجهة (مثل كسر `Typestate` أو بناء حقل خاص) وقت الترجمة |
| **`ignore`** | **لا** | **لا** | الملاذ الأخير فقط (أكواد شبه برمجية أو منصات غير متاحة) لأن الأمثلة المُتجاهلة تتقادم صامتًا |

- **حدّ `compile_fail` على `rustc 1.100.1` المستقرة:** يتحقق `cargo test --doc` من فشل الترجمة فقط ويتجاهل لاحقة رمز الخطأ E0xxx ما لم يُفعَّل خيار nightly (`-Z unstable-options`)؛ لفرض رمز خطأ أو نص تشخيص دقيق في CI استخدم `trybuild` (انظر [`ui_diagnostics.rs`](../examples/level-03-derive/tests/ui_diagnostics.rs)) أو مسخّر `scripts/verify_course.py`.
- **الأسطر المخفية بـ `# `:** أي سطر داخل كتلة توثيق يبدأ بـ `# ` (علامة `#` متبوعة بمسافة) **يُخفيه `rustdoc` من صفحة HTML** لكنه **يُضمّنه كاملًا عند الترجمة والتشغيل** في `cargo test --doc`؛ مثالي لإخفاء `# fn main() -> std::io::Result<()> {` و `# Ok(()) }` مع إبقاء عامل `?` واضحًا للقارئ.
- **دمج اختبارات التوثيق في Edition 2024 (`Doctest Merging`):** بدل ترجمة كل كتلة توثيق كملف تنفيذي مستقل كما في الإصدارات السابقة، يدمج `rustdoc` في **Edition 2024** الاختبارات المتوافقة تلقائيًا في ثنائي واحد لتقليص زمن الترجمة بشكل ملموس.

````rust
/// رمز جلسة لا يُنشأ إلا عبر الدالة المُتحقَّقة `SessionToken::new`.
///
/// # إثبات منع البناء المباشر (`compile_fail`)
/// ```compile_fail
/// use my_crate::SessionToken;
/// // على rustc 1.100.1 المستقرة يثبت compile_fail فشل الترجمة فقط (هنا E0423 لحقل صف خاص،
/// // أو E0451 لهيكل مسمّى)؛ ولضمان الرمز الدقيق في CI استخدم trybuild أو verify_course.py.
/// let _bad = SessionToken(String::from("forged"));
/// ```
///
/// # مثال يتفاعل مع الشبكة (`no_run` + أسطر مخفية بـ `# `)
/// ```no_run
/// # fn main() -> std::io::Result<()> {
/// let _listener = std::net::TcpListener::bind("127.0.0.1:8080")?;
/// # Ok(())
/// # }
/// ```
pub struct SessionToken(String);

impl SessionToken {
    pub fn new(raw: &str) -> Option<Self> {
        if raw.len() >= 8 { Some(Self(raw.to_owned())) } else { None }
    }

    pub fn as_str(&self) -> &str { &self.0 }
}

let tok = SessionToken::new("sec-token-1").unwrap();
assert_eq!(tok.as_str(), "sec-token-1");
assert!(SessionToken::new("short").is_none());
````

لتشغيل اختبارات التوثيق والتحقق من إخفاء الأسطر المبدوءة بـ `# ` عند بناء HTML، نفّذ:

```bash
cargo test --doc                # يشغّل اختبارات التوثيق فقط (بما فيها compile_fail و no_run)
cargo doc --no-deps --open      # يبني توثيق HTML ويخفي الأسطر المبدوءة بـ `# ` تلقائيًا
```

### مثال اختبار تكامل (`tests/*.rs` — اختبار الواجهة العامة كحزمة خارجية)

يترجم Cargo كل ملف مباشر داخل مجلد `tests/` كحزمة مستقلة خارجية تستورد مكتبتك بالاسم، فلا ترى إلا العناصر العامة (`pub`) المعرَّفة في `src/lib.rs`.

**`src/lib.rs`** (واجهة حزمة مكتبة باسم `billing` في `Cargo.toml`):

```rust,lib
// ملف src/lib.rs داخل حزمة مكتبة باسم billing — يُختبر عبر cargo test
pub fn apply_discount(price: u64, percent: u64) -> u64 {
    let pct = clamp_percent(percent); // دالة خاصة لا تُرى من tests/
    price - (price * pct) / 100
}

fn clamp_percent(p: u64) -> u64 {
    p.min(100)
}
```

**`tests/common/mod.rs`** (دالة مساعدة مشتركة بين ملفات التكامل):

```rust,lib
// ملف مساعد مشترك tests/common/mod.rs — لا يُترجم كاختبار مستقل
pub fn sample_price() -> u64 {
    200
}
```

**`tests/billing_test.rs`** (اختبار التكامل الذي يستدعي الواجهة العامة فقط):

```rust
// [أداة: اختبار تكامل في tests/billing_test.rs — شغّله عبر cargo test --test billing_test]
mod common;
use billing::apply_discount; // يستورد العناصر pub فقط

#[test]
fn applies_valid_discount() {
    assert_eq!(apply_discount(common::sample_price(), 25), 150);
}

#[test]
fn caps_discount_at_hundred_percent() {
    assert_eq!(apply_discount(common::sample_price(), 150), 0);
}
```

شغّل جميع الاختبارات أو استهدف ملف التكامل وحده عبر الأوامر التالية:

```bash
cargo test                      # يشغّل اختبارات الوحدة والتكامل والتوثيق معًا
cargo test --test billing_test  # يشغّل ملف التكامل tests/billing_test.rs فقط (cargo test --test <name>)
```

- **لماذا `tests/common/mod.rs` وليس `tests/common.rs`؟** يعامل Cargo كل ملف مباشر في `tests/*.rs` كملف اختبار مستقل، بينما **يتجاهل المجلدات الفرعية** داخل `tests/` فلا يدرجها في قائمة اختبارات التكامل؛ وضع المساعدات في `tests/common.rs` (❌) يجعل Cargo يترجمه كاختبار فارغ (`running 0 tests`)، أما `tests/common/mod.rs` فيُستورد عبر `mod common;` فقط عند الحاجة.
- **قيود النطاق و`#[cfg(test)]` مع `tests/*.rs` (أخطاء قريبة ❌):**
  - **لا وصول للعناصر الخاصة ولا لـ `#[cfg(test)]`:** استدعاء `billing::clamp_percent(50)` أو أي بديل اختبار موسوم بـ `#[cfg(test)]` داخل `src/lib.rs` يفشل عند استيراده من `tests/*.rs`؛ لأن Cargo يترجم مكتبتك **دون تفعيل `cfg(test)`** عندما يربطها مع اختبارات التكامل!
  - **نمط الميزة `test-util`:** لمشاركة أدوات المحاكاة (`FakeClock`، منشئات Fixtures) مع `tests/*.rs` أو مع مستهلكي المكتبة في اختباراتهم، صدّرها خلف ميزة إضافية صريحة `#[cfg(any(test, feature = "test-util"))]` وفعّلها في `[dev-dependencies]` (`my-crate = { path = ".", features = ["test-util"] }`).
  - **لا يختبر حزمة تنفيذية فقط (`src/main.rs`):** لا يمكن لـ `tests/*.rs` استيراد `src/main.rs` مباشرة؛ لاختبار تطبيق تنفيذي بالتكامل، انقل المنطق إلى `src/lib.rs` واجعل `src/main.rs` غلافًا رقيقًا يستدعيه.

> **تطبيق عملي قابل للتشغيل:** شغّل اختبارات الوحدة والتوثيق (`rustdoc`) في [`level-03-core-lib/src/lib.rs`](../examples/level-03-core-lib/src/lib.rs) واختبارات التكامل في [`core_integration.rs`](../examples/level-03-core-lib/tests/core_integration.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `can_admit_request` فوق سمة `QuotaMeter` واختبرها حتميًا عبر `StubMeter` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs)، ثم اختبر قوة مجموعة اختباراتك ضد الطفرات المعيبة في [`mutation_lab.rs`](../exercises/ex-03-errors-and-macros/src/mutation_lab.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss)

رغم أن وحدة `mod tests` تُكتب داخل نفس الملف مع الكود الذي تختبره، إلا أنها تظل وحدة فرعية منفصلة لها نطاق أسماء خاص بها؛ لذا فإن نسيان `use super::*;` يمنعها من رؤية الدوال المعرّفة في الوحدة الأب كما في المثال التالي:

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
| **Property Tests & Miri** | `#[test]` / `proptest!` + `cargo +nightly miri test` | ثوابت رياضية عبر مئات المدخلات + كشف UB في الذاكرة | حسب مكان الاختبار |

## كشف السلوك غير المعرَّف (`Miri`) والاختبار الخصائصي (`Property-Based Testing`)

اختبارات الأمثلة الثابتة تتحقق من نقاط محددة فقط؛ لكن عند كتابة كود `unsafe` أو محلّلات وبروتوكولات ذات فضاء مدخلات واسع، يكتمل هرم الاختبارات بطبقتين متكاملتين (وفق *Rust for Rustaceans* و *Trail of Bits Testing Handbook*):

- **كشف السلوك غير المعرَّف عبر `Miri` (`cargo +nightly miri test`):** مفسّر ينفّذ اختباراتك على تمثيل `MIR` لاكتشاف **السلوك غير المعرَّف (`UB`)** فورًا: القراءة خارج الحدود، الذاكرة غير المُهيَّأة، انتهاك قواعد الترادف (`Stacked/Tree Borrows`)، سباقات البيانات، وتسرّب الذاكرة. **حدّه العملي:** يعمل في بيئة معزولة افتراضيًا فلا ينفّذ استدعاءات `FFI` لـ C أو نداءات نظام تشغيل عشوائية (توسّع كامل في [المستوى 7](../level-07-unsafe-ffi-and-miri/README.md)).
- **الاختبار الخصائصي (`Property-Based Testing`):** بدل فحص مثالين ثابتين، تصوغ **ثابتًا عامًا (`Invariant`)** مثل «التشفير ثم الفك يعيد الأصل» أو «النسبة تبقى ضمن `0..=100` وتتزايد برتابة» وتختبره على مئات المدخلات المولَّدة. توفّر **`proptest`** توليدًا عشوائيًا مع **تقليص تلقائي (`Shrinking`)** يصغّر أي حالة فاشلة إلى أصغر مثال مضاد؛ ويمكنك أيضًا بناء مسخّر خصائصي حتمي بلا تبعيات خارجية عبر مولّد `SplitMix64`.

يعتمد `SplitMix64` على ثلاث عمليات سريعة لخلط بتّات الرقم `u64` حتميًا: **الجمع والضرب الالتفافيان (`wrapping_add` و `wrapping_mul`)** يلتفّان بمقياس $2^{64}$ دون `panic!` في وضع `debug`، و **الإزاحة لليمين (`>>`)** تدفع البتّات العليا نحو المواضع الدنيا، بينما تخلط **عملية XOR البتّية (`^`)** البتّات الأصلية مع المُزاحة (تعطي `1` عند اختلاف البتّين و `0` عند تطابقهما):

```rust
fn normalize_percent(part: u64, total: u64) -> Option<u64> {
    let scaled = u128::from(part) * 100;
    let ratio = scaled.checked_div(u128::from(total))?;
    u64::try_from(ratio).ok()
}

// مولّد حتمي خفيف بلا تبعيات (SplitMix64) لاختبار الثوابت عبر مئات المدخلات القابلة لإعادة الإنتاج
struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[test]
fn property_percent_within_bounds_and_monotonic() {
    let mut rng = SplitMix64(0xCAFE_BABE_1234_5678);
    for _ in 0..500 {
        let total = (rng.next_u64() % 10_000).saturating_add(1);
        let a = rng.next_u64() % (total + 1);
        let b = a + (rng.next_u64() % (total - a + 1));
        let pa = normalize_percent(a, total).expect("ضمن النطاق");
        let pb = normalize_percent(b, total).expect("ضمن النطاق");
        assert!(pa <= 100 && pb <= 100); // ثابت الحد الأعلى
        assert!(pa <= pb);               // ثابت الرتابة (Monotonicity)
    }
}
```

عندما تحتاج تغطية أعمق، انتقل إلى الاختبار العشوائي الموجَّه بالتغطية (`cargo-fuzz`/`AFL++`) في [الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، وإلى `proptest` المتقدم والتحقق الصوري (`Kani`/`Verus`/`Creusot`) في [الدرس 12.1](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) و[المستوى 12](../level-12-formal-verification-and-capstone/README.md).

## اختبار الطفرات وحقن الأعطال (`Mutation Testing & Fault Injection`)

نجاح جميع اختباراتك وتغطية 100% من الأسطر لا يعني بالضرورة أن اختباراتك **تكشف الأخطاء الفعلية**! قد يمرّ الاختبار بالمسار السعيد فقط، فيغفل عن خطأ حدّي بمقدار واحد (`>=` بدل `>`) أو عن دالة تبتلع خطأ تنسيق بصمت بدل إرجاع `Err`.

**الفكرة الأساسية لاختبار الطفرات (`Mutation Testing`):** بدل الاكتفاء بفحص الكود السليم، تحقن عمدًا تعديلًا معيبًا صغيرًا في الكود يُسمّى **طفرة (`Mutant`)** — مثل قلب `>=` إلى `>` أو استبدال `Err` بقيمة افتراضية — ثم تعيد تشغيل مجموعة اختباراتك:
- إذا فشل اختبار واحد على الأقل أمام الطفرة فقد **قُتلت الطفرة (`Killed`)** وأثبت الاختبار فعاليته.
- أما إذا نجحت جميع الاختبارات رغم وجود العطل فقد **نجت الطفرة (`Survived`)**، وهو إنذار مباشر بوجود ثغرة في تأكيداتك (`assert!`/`assert_eq!`).

تأمّل كيف ينجو خطأ حدّي (`>` بدل `>=`) أمام اختبار سطحي، بينما يقتله اختبار القيمة الحدّية فورًا:

```rust
fn is_unprivileged_port(port: u16) -> bool {
    port >= 1024
}

// طفرة معيبة (off-by-one): استبدال `>=` بـ `>` يرفض المنفذ 1024 نفسه خطأً
fn mutant_port(port: u16) -> bool {
    port > 1024
}

// اختبار سطحي يفحص 8080 فقط -> تنجو الطفرة!
assert!(is_unprivileged_port(8080));
assert!(mutant_port(8080));

// اختبار القيمة الحدّية الدقيقة (1024) -> ينجح على السليم ويكشف الطفرة فورًا
assert!(is_unprivileged_port(1024));
assert!(!mutant_port(1024));
```

> **مختبر اختبار الطفرات (`Starter Lab`):** افتح [`mutation_lab.rs`](../exercises/ex-03-errors-and-macros/src/mutation_lab.rs) ونفّذ **`verify_record_parser`** لتنجح على التنفيذ المرجعي وتقتل الطفرات الأربع في **`MUTANT_PARSERS`** عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفضّل الـ Fake Trait البسيط على أطر Mocking الثقيلة؟** لأن عزل I/O خلف `trait` صغير يجعل الاختبار سريعًا وحتميًا ويجبرك على تصميم معماري نظيف (Dependency Inversion)؛ واستخدم `Drop` لإنشاء **RAII Fixtures** تنظّف الملفات المؤقتة تلقائيًا حتى لو فشل الاختبار بـ `panic!`.
- **أدوات تشغيل الاختبارات اليومية وإرجاع `Result`:**
  - يمكنك كتابة **`#[test] fn parses_cfg() -> Result<(), ConfigError>`** لاستخدام عامل `?` مباشرةً داخل الاختبار بدل `.unwrap()` (مع ملاحظة أنه لا يُجمع مع `#[should_panic]`).
  - استخدم **`#[ignore]`** للاختبارات البطيئة أو المعتمدة على بيئة خارجية (وتُشغَّل بـ `cargo test -- --ignored` أو `--include-ignored`)، و **`--nocapture`** لعرض `println!` حتى للاختبارات الناجحة (`cargo test -- --nocapture`)، و **`--test-threads=1`** عند اختبار مورد نظام مشترك لا يقبل التوازي (مثل متغيرات البيئة).
- **قياس المهل الزمنية (`Instant` لا `SystemTime`):** لقياس المدة المنقضية أو فرض مهلة زمنية (`timeout`) في الإنتاج والاختبارات، استخدم دائمًا **`std::time::Instant`** (ساعة رتيبة لا تقفز للخلف) ولا تستخدم **`SystemTime`** (ساعة الحائط التي قد تقفز للخلف عند مزامنة NTP فتُفشل `duration_since`).
- **سُلّم التصعيد في الاختبار:** ابدأ باختبارات الوحدة والتكامل و`rustdoc` للثوابت الأساسية، وأضِف `Miri` لأي كود `unsafe`، ثم صعّد إلى الاختبار الخصائصي والـ Fuzzing والتحقق الصوري كلما اتسع فضاء المدخلات أو ارتفعت حساسية الأمان.

## خطأ شائع

- **الخطأ:** وضع اختبارات الوحدة دون `#[cfg(test)]`، أو الاعتماد على ترتيب التنفيذ مع حالة عالمية مشتركة، أو حشو تهيئة طويلة داخل اختبار `#[should_panic(expected = "...")]`.
- **التصحيح:** `#[cfg(test)]` يمنع تضمين الاختبارات في الإنتاج، و`cargo test` يشغّل الاختبارات **متوازيًا على عدة خيوط**؛ فاعزل حالة كل اختبار. وفي `#[should_panic]`، أي `panic!` عرضي في التهيئة يطابق نصًا عامًا في `expected` يجعل الاختبار **ينجح زيفًا**؛ فاجعل التهيئة خالية من الأعطال وحدّد `expected` بدقة أو استبدل `panic!` بـ `Result`.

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
- استخدم `compile_fail` لإثبات رفض سوء الاستخدام وقت الترجمة، و`no_run` لأمثلة الشبكة/الملفات، والبادئة `# ` لإخفاء أسطر التجهيز في `rustdoc`.
- اعزل I/O والوقت خلف Traits صغيرة (`&dyn Clock`) لكتابة اختبارات سريعة وحتمية، واستخدم `Drop` لتنظيف الـ Fixtures.

**المصادر:** [The Rust Programming Language (Ch. 11)](https://doc.rust-lang.org/book/)، [The rustdoc Book](https://doc.rust-lang.org/rustdoc/)، [Effective Rust (Item 30)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 12)](https://rust-for-rustaceans.com/)، [Miri](https://github.com/rust-lang/miri)، [Proptest Book](https://proptest-rs.github.io/proptest/intro.html) | **السابق:** [3.2ب احتواء الذعر وأدوات التشخيص](02b-panic-containment-and-diagnostics.md) | **التالي:** [3.4 الماكروز التصريحية (`macro_rules!` وبناء لغات `DSLs`)](04-declarative-macros.md) | **الدليل:** [دليل المستوى](./README.md)
