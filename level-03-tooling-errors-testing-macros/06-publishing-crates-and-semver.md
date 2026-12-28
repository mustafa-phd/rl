# 3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)

نشر مكتبة Rust على **`crates.io`** التزام طويل الأمد؛ فالتعليق عبر `cargo yank` هو المعيار للنسخ المستخدَمة بينما يقتصر حذف الحزمة على شروط ضيقة موثَّقة. لذلك يتطلب النشر تجهيز **`Cargo.toml`** (`license`, `description`, `readme`, `docs.rs`)، والتحقق بـ **`cargo publish --dry-run`**، والالتزام بقواعد **`SemVer`** لحماية مستخدميك من الكسر المفاجئ.

> **حدود الملكية:** هذا الدرس مرجع النشر على `crates.io` والتوافق الدلالي (`SemVer`، `#[non_exhaustive]`، و `Sealed Traits`). لتحصين البناء راجع [9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، ولقائمة مكونات البرمجيات (`SBOM`) وإثباتات أمان سلسلة التوريد (`SLSA`) راجع [11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

**خريطة الدرس:** نبدأ بحماية الواجهة العامة عبر `#[non_exhaustive]` ونموذج توافق `SemVer`، ثم تهيئة `Cargo.toml` للنشر، ثم السمة المختومة (`Sealed Trait`) وحراس عقود السمات (`assert_copy_clone::<T>()`), ونختم بقسم متقدم اختياري لقاعدة اليتيم (`Orphan Rule`) ووثيقة طلب التعليقات التصميمية **`RFC 2145`** (*Request for Comments*).

---

## مثال عملي: `#[non_exhaustive]` وفحص توافق `SemVer`

**المشكلة في جملة:** إضافة حالة جديدة لتعداد `pub enum` أو حقل لهيكل عام تكسر مستخدمي مكتبتك في إصدار ثانوي (**`MINOR`** ضمن `MAJOR.MINOR.PATCH`)؛ فكيف نطوّر الواجهة بأمان وفق `SemVer`؟

**تشبيه حسي واضح:** السمة **`#[non_exhaustive]`** تشبه **بند «وبنود أخرى مستقبلية» في عقد تجاري**: تُجبر المستهلك خارج الحزمة على كتابة ذراع `_ => ...` في `match` وتمنع بناء الهيكل حرفيًا، فيصبح التوسع لاحقًا إضافة `MINOR` آمنة؛ ويتوقف التشبيه داخل حزمتك نفسها لأن المترجم لا يفرض `_` داخل الحزمة المُعرِّفة.

**كود قصير:**

```rust
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq)]
pub enum ApiError {
    Timeout,
    Unauthorized,
}

assert_ne!(ApiError::Timeout, ApiError::Unauthorized);
```

**ما يحدث خطوة خطوة:**
1. تضيف السمة **`#[non_exhaustive]`** على `ApiError` حمايةً تتيح إضافة حالات خطأ جديدة في إصدار `1.3.0` دون كسر مطابقة `match` لدى مستهلكي المكتبة.
2. يتحقق `assert_ne!` من أن حالتَي `Timeout` و`Unauthorized` متمايزتان بفضل اشتقاق `PartialEq` و`Eq`.

### فحص قواعد التوافق في `SemVer` برمجيًا

**المشكلة في جملة:** كيف نتحقق آليًا مما إذا كانت الترقية من إصدار حالي إلى إصدار جديد تحافظ على التوافق الدلالي وفق قواعد `Cargo` لكلٍ من `>=1.0.0` و`0.x.y` و`0.0.x`؟

**تشبيه حسي واضح:** يعمل فحص `SemVer` مثل **بوابة تفتيش متدرّجة**: بعد الاستقرار (`1.0.0` فأعلى) يُسمح بالتوسّع داخل الرقم الرئيسي نفسه، أما في مرحلة البناء المبكر (`0.x.y`) فيتشدد الحارس عند الرقم الأوسط، وفي `0.0.x` يتطلب التطابق التام؛ ويتوقف التشبيه عند التغييرات السلوكية التي لا يعكسها رقم الإصدار وحده.

**كود قصير:**

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
struct SemVer {
    major: u32,
    minor: u32,
    patch: u32,
}
fn compatible(cur: SemVer, n: SemVer) -> bool {
    match (cur.major, cur.minor) {
        (1.., _) => n.major == cur.major && (n.minor, n.patch) >= (cur.minor, cur.patch),
        (0, 1..) => n.major == 0 && n.minor == cur.minor && n.patch >= cur.patch,
        (0, 0) => n == cur,
    }
}
let a = SemVer { major: 1, minor: 2, patch: 0 };
assert!(compatible(a, SemVer { major: 1, minor: 3, patch: 0 }));
```

**ما يحدث خطوة خطوة:**
1. يمثّل `SemVer` أجزاء الإصدار الثلاثة (`major`, `minor`, `patch`) بحقول مسمّاة واضحة بدل صفٍّ موضعي.
2. في `compatible`: لإصدارات `>=1.0.0` يكسر تغيير `major` التوافق؛ وفي `0.x.y` يكسره تغيير `minor`؛ وفي `0.0.x` يكسره أي تغيير.
3. تقارن `(n.minor, n.patch) >= (cur.minor, cur.patch)` الصفَّين معجميًا (`minor` أولًا ثم `patch`) فتقبل الترقية من `1.2.0` إلى `1.3.0`.

### تهيئة `Cargo.toml` للنشر وأوامر التحقق (`docs.rs` + `--dry-run`)

قبل رفع حزمة إلى `crates.io`، أضف البيانات الوصفية الكاملة وتهيئة `docs.rs` ثم تحقّق بالأوامر السابقة للنشر:

```toml
[package]
name = "net-frame-codec"
version = "1.0.0"
edition = "2024"
rust-version = "1.100.1"
description = "محلّل إطارات ثنائية صفري النسخ"
license = "MIT OR Apache-2.0"
repository = "https://github.com/org/net-frame-codec"
readme = "README.md"
[package.metadata.docs.rs]
all-features = true # يبني التوثيق على docs.rs بجميع الـ Features
# قبل النشر: cargo package --list | cargo publish --dry-run | cargo semver-checks
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق تقييم ترقيات `SemVer` ومطابقة `#[non_exhaustive]` وميزة `audit-tags` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features`.

### خطأ قريب: إضافة حقل `pub` لهيكل عام منشور

كشف حقول الهيكل بـ `pub` يسمح للمستخدمين ببنائه حرفيًا، فيكسر أي حقل `pub` جديد التوافق الخلفي بالخطأ `E0063`:

```rust
mod lib_v1 {
    // إضافة حقل pub جديد تكسر البناء الحرفي لدى المستخدمين!
    pub struct Config {
        pub port: u16,
        pub tls: bool,
    }
}
// ❌ مستخدم المكتبة يبني Config { port: 8080 } بعد إضافة حقل pub في v1.1 (كسر SemVer!)
let _c = lib_v1::Config { port: 8080 }; // E0063: missing field `tls`
```

**لماذا يفشل؟** أضف `#[non_exhaustive]` أو اجعل الحقول خاصة ووفّر دالة بناء `Config::new(port)`.

---

## مصفوفة التوافق الدلالي (`SemVer`) في Rust

يلخّص الجدول التالي أثر أبرز تغييرات واجهة البرمجة العامة (`API`) وأدنى إصدار مدعوم للمترجم (`MSRV`) على رقم الإصدار المطلوب:

| التغيير في الواجهة العامة (`Public API`) | هل يكسر `SemVer`؟ | الإصدار المطلوب |
| --- | --- | --- |
| إصلاح خطأ داخلي دون تغيير التوقيعات | **لا** | `PATCH` (`1.2.0` → `1.2.1`) |
| إضافة دالة `pub` أو حالة لـ `#[non_exhaustive] enum` أو دالة متوافقة مع `dyn` لـ **Sealed Trait** | **لا** (مع هامش تعارض أسماء `E0034`) | `MINOR` (`1.2.0` → `1.3.0`) |
| حذف/إعادة تسمية دالة `pub` أو إضافة حقل `pub` لهيكل عادي | **نعم (كسر!)** | `MAJOR` (`1.2.0` → `2.0.0`) |
| إسقاط سمة في عقد الواجهة العامة (مثل `Copy`) بإضافة حقل خاص مثل `String` | **نعم (كسر صامت!)** | `MAJOR` (`1.2.0` → `2.0.0`) |
| تغيير كاسر في `0.x.y` (`0.2` → `0.3`) أو رفع `MSRV` (`rust-version`) | **نعم** في `0.x`؛ ورفع `MSRV` عادةً **`MINOR`** | `MINOR` في `0.x`؛ ومع `resolver = "3"` يُعامل رفع `MSRV` غالبًا كـ `MINOR` |

---

## 1. السمة المختومة (`Sealed Trait`) وأثرها على `SemVer`

**المشكلة في جملة:** نريد نشر سمة عامة (`pub trait HashAlg`) يستدعيها المستخدمون كقيد عام، لكن دون السماح لهم بتطبيقها خارجيًا حتى نتمكن من توسيعها في إصدار `MINOR` دون كسر تطبيقات خارجية.

**تشبيه حسي واضح:** السمة المختومة تشبه **بطاقة عضوية يقرؤها الجميع لكن طباعتها محصورة بآلة في مكتب خاص** (`mod private { pub trait Sealed {} }`)؛ ويتوقف التشبيه عند تغيير توقيع دالة قائمة (`MAJOR`)، أو إضافة دالة تكسر التوافق مع `dyn HashAlg` بلا `where Self: Sized` (`MAJOR`)، أو تصادم اسم الدالة الجديدة مع سمة أخرى مستوردة (`E0034`).

**كود قصير:**

```rust
mod crypto_api {
    mod private { pub trait Sealed {} }
    pub trait HashAlg: private::Sealed {
        fn alg_name(&self) -> &'static str;
    }
    pub struct Sha256;
    impl private::Sealed for Sha256 {}
    impl HashAlg for Sha256 {
        fn alg_name(&self) -> &'static str {
            "SHA-256"
        }
    }
}
println!("alg={}", crypto_api::HashAlg::alg_name(&crypto_api::Sha256));
// alg=SHA-256
```

**ما يحدث خطوة خطوة:**
1. **`pub trait HashAlg: private::Sealed`** يشترط تطبيق `Sealed` كسمة عليا (Supertrait) قبل تطبيق `HashAlg`.
2. لأن `mod private` خاص، يستحيل على أي حزمة خارجية تطبيق `HashAlg` (راجع [2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و [2.6ب](../level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md))؛ وإذا كانت السمة تُستخدم عبر `dyn HashAlg`، حافظ على توافق أي دالة جديدة مع `dyn` (أو قيّدها بـ `where Self: Sized`) وانتبه لاحتمال تعارض الأسماء (`E0034`) عند الاستدعاء.

في المقابل، يرفض المترجم محاولة تطبيق `HashAlg` من خارج الوحدة بالخطأ `E0277`:

```rust
mod crypto_api {
    mod private { pub trait Sealed {} }
    pub trait HashAlg: private::Sealed {
        fn alg_name(&self) -> &'static str;
    }
}
struct CustomAlg;
impl crypto_api::HashAlg for CustomAlg {
    // ❌ E0277: the trait bound `CustomAlg: crypto_api::private::Sealed` is not satisfied
    fn alg_name(&self) -> &'static str {
        "custom"
    }
}
```

**لماذا يفشل؟** لأن `CustomAlg` لا يستطيع تطبيق السمة العليا `private::Sealed` المحجوبة داخل `mod private`، فتظل قائمة الأنواع المطبّقة لـ `HashAlg` تحت سيطرة مكتبتك وحدها.

---

## 2. حراس عقود السمات ضد تراجع `SemVer` الصامت (`Trait-Contract Guards`)

**المشكلة في جملة:** إضافة حقل **خاص** غير قابل للنسخ السطحي (مثل `String`) إلى هيكل عام كان يحقق `Copy` يُسقط `Copy` بصمت ويكسر مستخدمي مكتبتك في إصدار `MINOR`.

**تشبيه حسي واضح:** دالة الحارس **`assert_copy_clone::<RequestId>()`** تشبه **جهاز إنذار على باب المستودع** يرنّ فورًا أثناء اختبارات التكامل المستمر (`CI`) إذا تغيّر عقد السمات لنوع عام عن طريق الخطأ؛ ويتوقف التشبيه عند الأخطاء السلوكية، فالحارس يتحقق من السمات وقت الترجمة فقط.

**كود قصير:**

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId {
    _raw: u64, // حقل خاص يحقق Copy + Clone
}
// حارس وقت ترجمة يثبّت عقد Copy + Clone في CI ضد التراجع الصامت
fn assert_copy_clone<T: Copy + Clone>() {
    let _ = std::mem::size_of::<T>();
}

assert_copy_clone::<RequestId>();
println!("trait SemVer contract verified");
// trait SemVer contract verified
```

**ما يحدث خطوة خطوة:**
1. الحارس `assert_copy_clone::<RequestId>()` صفري التكلفة ويُفحص بالكامل وقت الترجمة.
2. إذا أضاف مطوّر حقل `String` لاحقًا فأسقط `Copy`، يوقف الحارس البناء فورًا بالخطأ `E0277`:

```rust
// ❌ خطأ قريب (كسر SemVer صامت عبر حقل خاص): استبدال u64 بـ String يُسقط Copy!
#[derive(Debug, Clone)]
pub struct BrokenRequestId {
    _tag: String, // حقل خاص لا يحقق Copy، فينكسر عقد الواجهة العامة
}
fn assert_copy_clone<T: Copy + Clone>() {
    let _ = std::mem::size_of::<T>();
}
// خطأ ترجمة E0277: the trait bound `BrokenRequestId: Copy` is not satisfied
assert_copy_clone::<BrokenRequestId>();
```

**لماذا يفشل؟** إضافة حقل خاص من نوع `String` أسقطت سمة `Copy` عن `BrokenRequestId`، فأوقف الحارس البناء فورًا قبل نشر إصدار `MINOR` كاسر للتوافق.

---

## قسم متقدم يمكن تخطيه: قاعدة اليتيم (`Orphan Rule`) و `RFC 2145`

**المشكلة في جملة:** عندما تحاول تطبيق سمة من المكتبة القياسية (مثل `fmt::Display`) مباشرةً على نوع قياسي آخر (مثل `Vec<u16>`) يرفض المترجم الكود لحماية منظومة `crates.io` من التطبيقات المتضاربة؛ فكيف تضيف التنسيق المطلوب دون خرق التماسك؟

**تشبيه حسي واضح:** تشبه قاعدة اليتيم **قانون منع تعديل مبانٍ لا تملكها في شارع مشترك**: إذا أرادت حزمتان تعديل `Vec<u16>` بالسمة نفسها سيتصادمان، أما إذا أحيط المبنى بغلافك الخاص (`Newtype` محلي) فأنت تملك النوع وتتحكم بتطبيقه بلا تعارض؛ ويتوقف التشبيه عند دوال السمة التي تحتاج تفويضًا صريحًا نحو القيمة الداخلية.

- **شرعية السمة المختومة تحت `RFC 2145` (منذ Rust 1.74.0):** استبدلت `private_in_public` بثلاث قواعد أدق (`private_interfaces`، `private_bounds`، `unnameable_types`)؛ وبما أن `Sealed` مُعلَنة بـ `pub trait` داخل `mod private`، فهي تستوفي `private_bounds` مع استحالة تسميتها خارجيًا.
- **قاعدة اليتيم والتماسك (`Orphan Rule`, `E0117`):** نغلّف `Vec<u16>` داخل `Newtype` محلي (`PortList`) بتكلفة صفرية في الذاكرة لتطبيق `fmt::Display` بأمان:

**كود قصير:**

```rust
use std::fmt;
struct PortList(Vec<u16>);
impl fmt::Display for PortList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, port) in self.0.iter().enumerate() {
            if i > 0 {
                write!(f, ",")?;
            }
            write!(f, "{port}")?;
        }
        Ok(())
    }
}
assert_eq!(PortList(vec![8080, 8443]).to_string(), "8080,8443");
```

**ما يحدث خطوة خطوة:**
1. يغلّف `PortList(Vec<u16>)` المتجه الأجنبي داخل نوع محلي فيسمح بتطبيق السمة الأجنبية `fmt::Display` دون انتهاك قاعدة اليتيم (`E0117`).
2. تكتب الحلقة المنافذ مفصولةً بفاصلة وتُتيح استدعاء `.to_string()` مباشرةً لإنتاج `"8080,8443"`.

بالمقابل، يرفض المترجم تطبيق سمة أجنبية مباشرةً على نوع أجنبي بالخطأ `E0117`:

```rust
// ❌ خطأ قريب (قاعدة اليتيم E0117): سمة أجنبية على نوع أجنبي مرفوضة لحفظ تماسك crates.io
use std::fmt;

impl fmt::Display for Vec<u16> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
```

**لماذا يفشل؟** لأن كلًا من السمة `fmt::Display` والنوع `Vec<u16>` معرَّفان في المكتبة القياسية (خارج حزمتك)، فتوقف قاعدة اليتيم الترجمة بالخطأ **`E0117`** منعًا لتضارب التطبيقات بين حزم `crates.io`؛ والحل هو تغليف `Vec<u16>` داخل نوع محلي مثل `PortList` أعلاه.

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة `^` وإصدارات ما قبل الإطلاق:** يسمح `^` بالتحديث لأول رقم غير صفري من اليسار (`^1.2.3` تقبل `<2.0.0`، و `^0.2.3` تقبل `<0.3.0`)؛ بينما تسبق إصدارات `1.0.0-alpha.1` النسخة المستقرة ولا يختارها Cargo تلقائيًا.
- **حدود `cargo-semver-checks`:** تفحص شريحة واسعة من تغييرات الواجهة عبر `rustdoc` JSON، لكنها لا تكتشف حاليًا كل تغييرات أنواع المعاملات أو الحقول ولا الكسر السلوكي؛ فاعتمدها شبكة أمان لا برهانًا شاملًا.
- **أمن النشر و `cargo yank`:** استخدم **رموز `API` محدودة النطاق (`Scoped Tokens`)** أو **النشر الموثوق (`Trusted Publishing`)** عبر بروتوكول الهوية المفتوحة (`OIDC`) ودقّق `cargo owner --list` دوريًا. وعند اكتشاف خلل في إصدار منشور ومستخدَم، شغّل `cargo yank --version 1.0.1` لمنع المشاريع الجديدة من اختياره دون كسر `Cargo.lock` القائمة.

## خطأ شائع

> **الخطأ:** تشغيل `cargo publish` مباشرة دون `--dry-run` أو `cargo package --list` مما يرفع ملفات مؤقتة أو يفشل لنقص `license`/`description`.
> **التصحيح:** شغّل دائمًا `cargo package --list` و `cargo publish --dry-run` و `cargo semver-checks` قبل النشر.

## توقّع النتيجة

ما نتيجة فحص التوافق لترقية حزمة من `0.2.1` إلى `0.3.0` حسب قواعد Cargo؟

```rust
fn cargo_compat(old: (u32, u32, u32), new: (u32, u32, u32)) -> bool {
    if old.0 > 0 { new.0 == old.0 && (new.1, new.2) >= (old.1, old.2) }
    else if old.1 > 0 { new.0 == 0 && new.1 == old.1 && new.2 >= old.2 }
    else { new == old }
}
println!(
    "0.2.1->0.2.5: {} | 0.2.1->0.3.0: {}",
    cargo_compat((0, 2, 1), (0, 2, 5)),
    cargo_compat((0, 2, 1), (0, 3, 0)),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`0.2.1->0.2.5: true | 0.2.1->0.3.0: false`**؛ لأن قبل `1.0.0` يُعدّ تغيير الرقم الأوسط (`0.2` → `0.3`) كاسرًا للتوافق في Cargo.
</details>

## تحدي

عرّف `#[non_exhaustive] pub enum Status { Ok, RateLimited, Maintenance }` داخل حزمة مكتبة `api_lib`، واكتب دالة مستهلكة `describe(status: Status) -> &'static str` تتعامل مع `Ok` و`RateLimited` وتغطي أي حالة مستقبلية بذراع `_ => "other"` دون تحذيرات مترجم — مع التمييز الصريح بين سلوك `match` **داخل الحزمة المُعرِّفة** مقابل **عبر حدود الحزم (`Crate Boundary`)**.

<details><summary>الحل المقترح</summary>

تعمل السمة `#[non_exhaustive]` عند **حدود الحزمة (`Crate Boundary`)** لا عند حدود الوحدات (`mod`) داخل الحزمة نفسها:

```text
  حزمة المكتبة (api_lib)                      حزمة المستهلك (app)
  ──────────────────────────────────────      ───────────────────────────────────────
  #[non_exhaustive]                           match status {
  pub enum Status {                               api_lib::Status::Ok => "ok",
      Ok, RateLimited, Maintenance,               api_lib::Status::RateLimited => "retry",
  }                                               _ => "other", // إلزامي خارج api_lib!
  // داخل api_lib: يظل match شاملًا           }
  // دون إلزام بذراع `_`
```

في الشيفرة التالية، يعرّف القسم الأول تعداد المكتبة الموسوم بـ `#[non_exhaustive]`، وتوضح دالة `describe` نمط المطابقة الدفاعية الذي يلتزم به أي مستهلك خارجي في حزمة منفصلة لضمان التوافق مع أي حالة جديدة تُضاف في إصدار `MINOR` لاحق:

```rust,lib
#[non_exhaustive]
pub enum Status {
    Ok,
    RateLimited,
    Maintenance,
}

/// مثال لنمط المطابقة الإلزامي لدى أي مستهلك في حزمة خارجية (مثل `app` التي تعتمد على هذه الحزمة).
pub fn describe(status: Status) -> &'static str {
    match status {
        Status::Ok => "ok",
        Status::RateLimited => "retry",
        _ => "other",
    }
}
```

**شرح خطوةً بخطوة:**
1. تجبر السمة `#[non_exhaustive]` على `Status` كل **حزمة مستهلكة خارجية** (وليس مجرد وحدة `mod` أخرى داخل الحزمة نفسها) على تضمين ذراع `_` في `match`، بينما يبقى `match` داخل الحزمة المُعرِّفة شاملًا لينبّهك المترجم عند إضافة حالة جديدة.
2. تطابق `describe` الحالتين المعروفَتين وتغطّي `Maintenance` وأي حالة مستقبلية عبر `_ => "other"`؛ وبذلك تبقى إضافة حالة جديدة في إصدار `1.x.0` تغييرًا متوافقًا دلاليًا (`SemVer MINOR`) — ويمكنك رؤية التحقق الفعلي عبر حدود الحزمة في اختبار التكامل [`exercises/ex-03-errors-and-macros/tests/semver_boundary.rs`](../exercises/ex-03-errors-and-macros/tests/semver_boundary.rs).

</details>

---

- جهّز `Cargo.toml` بـ `description`, `license`, `repository`, `readme`, و `[package.metadata.docs.rs]`، وشغّل `cargo package --list` و `cargo publish --dry-run` و `cargo semver-checks` قبل كل نشر.
- احمِ قابلية تطور واجهتك بـ `#[non_exhaustive]` وبنمط **Sealed Trait** (`mod private { pub trait Sealed {} }`) لمنع التطبيقات الخارجية غير المقصودة.
- احذر الكسر الصامت لعقود السمات (`Copy`/`Clone`) عند إضافة حقول خاصة، وثبّتها بحارس وقت ترجمة **`assert_copy_clone::<T>()`** في اختبارات CI.

**المصادر:** [The Cargo Book (Publishing on crates.io, SemVer Compatibility)](https://doc.rust-lang.org/cargo/)، [Rust API Guidelines (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/about.html)، [Rust for Rustaceans (Ch. 3)](https://rust-for-rustaceans.com/)، [Effective Rust (Item 21, 24)](https://effective-rust.com/)، [`docs.rs` Metadata Docs](https://docs.rs/about/metadata) | **السابق:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md) | **التالي:** [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) | **الدليل:** [دليل المستوى](./README.md)
