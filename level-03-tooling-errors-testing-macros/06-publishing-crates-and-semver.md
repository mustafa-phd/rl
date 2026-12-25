# 3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)

نشر مكتبة Rust على **`crates.io`** التزام طويل الأمد؛ فالتعليق عبر `cargo yank` هو المعيار للنسخ المستخدَمة بينما يقتصر حذف الحزمة على شروط ضيقة موثَّقة. لذلك يتطلب النشر تجهيز **`Cargo.toml`** (`license`, `description`, `readme`, `docs.rs`)، والتحقق بـ **`cargo publish --dry-run`**، والالتزام بقواعد **`SemVer`** لحماية مستخدميك من الكسر المفاجئ.

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**3.6**) هو المرجع الأساسي لنشر الحزم على `crates.io` وقواعد التوافق الدلالي (`SemVer`، `#[non_exhaustive]`، و `Sealed Traits`).

- **تحصين سلسلة التوريد وقت البناء (`Cargo.lock --locked`، `build.rs`، `cargo-audit`/`cargo-deny`/`cargo-vet`):** راجع [9.4 الاختبار العشوائي وتحصين سلسلة التوريد](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).
- **توثيق الإصدارات بعد البناء (`SBOM`، `SLSA Level 3`، `Sigstore`):** راجع [11.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

**خريطة الدرس:** نبدأ من الصفر بلبنات التوافق الدلالي (`#[non_exhaustive]` وقواعد `SemVer`) ثم نطبّقها في **مثال عملي**، ثم نعرض مصفوفة توافق `SemVer`، ونشرح السمة المختومة (`Sealed Trait`) وحراس عقود السمات (`Trait-Contract Guards`) مع `assert_copy_clone::<T>()`.

## حماية الواجهة العامة (`#[non_exhaustive]`، `Self`، و `private::Sealed`)

عندما تنشر مكتبة على `crates.io`، يصبح كل عنصر عام (`pub`) **عقدًا دائمًا** مع مستخدمي مكتبتك؛ أي إضافة غير مدروسة لحقل عام أو حالة تعداد قد تكسر بناء مئات المشاريع في إصدار `MINOR`. لتحصين واجهتك ضد الكسر المفاجئ منذ اليوم الأول، ثبّت هذه الآليات الأربع:

- **`#[non_exhaustive]` على `pub enum` أو `pub struct`:** تُجبر المستهلكين **خارج الحزمة** على إضافة ذراع `_ => ...` في `match` (للتعدادات) وتمنع البناء الحرفي `Config { ... }` (للهياكل)، ما يجعل إضافة حالات أو حقول جديدة تغيير `MINOR` غير كاسر لـ `SemVer`.
- **`fn compatible(self, next: Self) -> bool` مع `#[derive(Clone, Copy)]`:** لأن `SemVer` يطبّق `Copy`، تمرير `self` بالقيمة ينسخ الـ 12 بايت على المكدّس دون نقل ملكية؛ والاسم **`Self`** يشير دائمًا إلى النوع الحالي (`SemVer`).
- **مقارنة الصفوف `(next.minor, next.patch) >= (self.minor, self.patch)`:** تُقارن العناصر معجميًا (Lexicographical Order): تُقارَن `minor` أولًا، وعند التساوي تُقارَن `patch` تلقائيًا دون كتابة شروط `||` متداخلة.
- **`pub trait HashAlg: private::Sealed` (السمة العليا المختومة — Supertrait):** النقطتان `:` تعنيان «لا يمكن لأي نوع تطبيق `HashAlg` ما لم يطبّق `private::Sealed` أولًا»؛ ولأن `mod private` خاص، يستحيل تطبيقها خارج الحزمة مع بقاء `HashAlg` عامة للاستدعاء والقيود.

## مثال عملي: `#[non_exhaustive]` وفحص توافق `SemVer`

### 1. حماية التعدادات والهياكل بـ `#[non_exhaustive]`

تُجبر السمة `#[non_exhaustive]` المستهلكين **خارج الحزمة** على إضافة ذراع `_ => ...` في `match`، ما يجعل إضافة حالات جديدة تغييرًا غير كاسر (`MINOR`):

```rust
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq)]
pub enum ApiError { Timeout, Unauthorized }

assert_ne!(ApiError::Timeout, ApiError::Unauthorized);
println!("err={:?}", ApiError::Timeout);
// err=Timeout
```

### 2. نموذج قواعد التوافق الدلالي (`SemVer`) في Cargo

لإصدارات `>=1.0.0` يكسر تغيير `major` التوافق؛ وفي `0.x.y` يكسره تغيير `minor`؛ وفي `0.0.x` يكسره أي تغيير:

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
struct SemVer { major: u32, minor: u32, patch: u32 }

impl SemVer {
    fn compatible(self, next: Self) -> bool {
        if self.major > 0 {
            next.major == self.major && (next.minor, next.patch) >= (self.minor, self.patch)
        } else if self.minor > 0 {
            next.major == 0 && next.minor == self.minor && next.patch >= self.patch
        } else {
            next == self
        }
    }
}

let v1 = SemVer { major: 1, minor: 2, patch: 0 };
assert!(v1.compatible(SemVer { major: 1, minor: 3, patch: 0 }));
assert!(!v1.compatible(SemVer { major: 2, minor: 0, patch: 0 }));
let v02 = SemVer { major: 0, minor: 2, patch: 1 };
assert!(v02.compatible(SemVer { major: 0, minor: 2, patch: 5 }));
let v00 = SemVer { major: 0, minor: 0, patch: 1 };
assert!(!v00.compatible(SemVer { major: 0, minor: 0, patch: 2 }));
```

### تهيئة `Cargo.toml` للنشر وأوامر التحقق (`docs.rs` + `--dry-run`)

قبل رفع حزمة إلى `crates.io`، يحتاج ملف `Cargo.toml` إلى بيانات وصفية كاملة (الوصف، الرخصة، المستودع، وإصدار المترجم الأدنى `rust-version`) إلى جانب تهيئة `docs.rs` لبناء التوثيق بجميع الميزات الاختيارية. يجمع المثال التالي الإعدادات الأساسية مع أوامر الفحص السابقة للنشر:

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

> **مختبر بداية عملي (`Starter Lab`):** طبّق تقييم ترقيات `SemVer` (`ReleaseVer::evaluate_upgrade` و`UpgradeImpact` لـ `>=1.0.0` و`0.x.y` و`0.0.x`) ومطابقة `#[non_exhaustive]` (`HealthProbe` و`probe_severity`) وميزة `audit-tags` (`tests/semver_boundary.rs`) في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros --all-features`.

### خطأ قريب (Near-Miss)

كشف حقول الهيكل بـ `pub` في واجهة مكتبة منشورة يمنح المستخدمين حق بنائه حرفيًا، مما يحوّل إضافة أي حقل `pub` جديد لاحقًا إلى تغيير كاسر لـ `SemVer`. لاحظ كيف ينكسر كود المستخدم فور إضافة الحقل `tls`:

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

**لماذا يفشل؟** إضافة حقل عام (`pub`) لهيكل عام يكسر التوافق الخلفي؛ الحل: أضف `#[non_exhaustive]` أو اجعل الحقول خاصة ووفّر دالة `Config::new(port)`.

## مصفوفة التوافق الدلالي (`SemVer`) في Rust

| التغيير في الواجهة العامة (`Public API`) | هل يكسر `SemVer`؟ | الإصدار المطلوب |
| --- | --- | --- |
| إصلاح خطأ داخلي دون تغيير التوقيعات | **لا** | `PATCH` (`1.2.0` → `1.2.1`) |
| إضافة دالة `pub` أو حالة لـ `#[non_exhaustive] enum` أو دالة لـ **Sealed Trait** | **لا** | `MINOR` (`1.2.0` → `1.3.0`) |
| حذف/إعادة تسمية دالة `pub` أو إضافة حقل `pub` لهيكل عادي | **نعم (كسر!)** | `MAJOR` (`1.2.0` → `2.0.0`) |
| إسقاط سمة في عقد الواجهة العامة (مثل `Copy`) بإضافة حقل خاص غير قابل للنسخ مثل `String` | **نعم (كسر صامت!)** | `MAJOR` (`1.2.0` → `2.0.0`) |
| تغيير كاسر في `0.x.y` (`0.2` → `0.3`) أو رفع `MSRV` (`rust-version`) | **نعم** في `0.x`؛ ورفع `MSRV` عادةً **`MINOR`** | `MINOR` في `0.x`؛ ومع `rust-version` ومحلّل Cargo الواعي بـ MSRV (`resolver = "3"`) يُعامل رفع `MSRV` غالبًا كـ `MINOR` لا `MAJOR` حتمًا |

## 1. نمط السمة المختومة (`Sealed Trait Pattern`) وأثره على `SemVer`

لتطبيق آلية السمات المختومة وحدود الرؤية (`mod sealed` و `Typestate`) من المبادئ الأولى راجع [الدرس 2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و [الدرس 2.6ب](../level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md).

نركز هنا على بُعد **النشر والتوافق الدلالي (`SemVer`)** عندما تنشر سمة عامة (`pub trait HashAlg: private::Sealed`) يستدعيها المستخدمون أو يضعونها قيدًا عامًا دون أن يتمكنوا من تطبيقها خارجيًا:

- **شرعية النمط تحت RFC 2145 (منذ Rust 1.74.0):** استبدلت **RFC 2145** القاعدة القديمة `private_in_public` بثلاث قواعد أدق: **`private_interfaces`** (تسريب نوع خاص في توقيع عنصر عام)، و **`private_bounds`** (قيد سمة خاصة على عنصر عام)، و **`unnameable_types`** (تحذير اختياري `allow` لأنواع قابلة للوصول لكن غير قابلة للتسمية خارجيًا). وبما أن `private::Sealed` مُعلَنة بـ `pub trait Sealed` داخل `mod private` الخاص، فهي تستوفي `private_bounds` مع استحالة تسميتها أو تطبيقها من أي حزمة خارجية.
- **ما يحميه الختم وما لا يحميه في `SemVer`:** ختم السمة يمنع **المطبِّقين الخارجيين (`Implementors`)** فقط؛ لذلك يمكنك **إضافة دوال جديدة** للسمة (حتى بلا تنفيذ افتراضي!) في إصدار **`MINOR`** دون كسر أي `impl` خارجي. أمّا **المستدعون الخارجيون (`Callers`)** فلا يحميهم الختم من تغيير توقيع دالة عامة قائمة؛ فأي تعديل في المعاملات أو نوع الإرجاع يكسر المستدعين بخطأ **`E0308`** ويظل تغييرًا كاسرًا **`MAJOR`**.

```rust
mod crypto_api {
    mod private {
        pub trait Sealed {}
    }

    // سمة عامة يمكن استخدامها كقيد، لكن لا يمكن تطبيقها خارج هذه الوحدة/الحزمة!
    pub trait HashAlg: private::Sealed {
        fn alg_name(&self) -> &'static str;
    }

    pub struct Sha256;
    impl private::Sealed for Sha256 {}
    impl HashAlg for Sha256 {
        fn alg_name(&self) -> &'static str { "SHA-256" }
    }
}

fn describe_alg<A: crypto_api::HashAlg>(alg: &A) -> &'static str {
    alg.alg_name()
}

assert_eq!(describe_alg(&crypto_api::Sha256), "SHA-256");
```

في المقابل، يثبت الخطأ القريب التالي كيف يمنع المترجم أي حزمة أو وحدة خارجية من تطبيق `HashAlg` بسبب غياب الوصول إلى `private::Sealed`:

```rust
// ❌ خطأ قريب (السمة المختومة): محاولة تنفيذ `HashAlg` من خارج الوحدة تفشل وقت الترجمة
mod crypto_api {
    mod private {
        pub trait Sealed {}
    }
    pub trait HashAlg: private::Sealed {
        fn alg_name(&self) -> &'static str;
    }
}

struct CustomAlg;
impl crypto_api::HashAlg for CustomAlg {
    // خطأ ترجمة E0277: the trait bound `CustomAlg: crypto_api::private::Sealed` is not satisfied
    fn alg_name(&self) -> &'static str { "custom" }
}
```

## 2. حراس السمات وقت الترجمة ضد تراجع `SemVer` الصامت (`Trait-Contract Guards`)

يعتمد مستخدمو حزمتك على السمات التي يحققها كل نوع عام (مثل **`Copy`** و **`Clone`** و **`Eq`**؛ ولاحقًا سمات التزامن التلقائية في [المستوى 4](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md)).

وهنا يقع أحد أخطر فخاخ `SemVer` الصامتة في Rust: إذا كان `pub struct RequestId` يحقق `Copy + Clone` في الإصدار `1.0.0` ثم أضفت له في `1.1.0` حقلًا **خاصًا** غير قابل للنسخ السطحي مثل `String`، فسيسقط `Copy` عن النوع كله وينكسر كود كل مستخدم يعتمد على نسخ القيمة تلقائيًا!

- **الحارس الوقائي وقت الترجمة:** أضف دوال فحص صفرية التكلفة مثل **`assert_copy_clone::<T>()`** لجميع أنواع الواجهة العامة داخل اختباراتك؛ فإذا أسقط أي تعديل مستقبلي عقد `Copy` أو `Clone` عن طريق الخطأ، سيفشل البناء في CI قبل النشر.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId {
    _raw: u64, // حقل خاص يحقق Copy + Clone
}

// حارس وقت ترجمة يثبّت عقد Copy + Clone في CI ضد التراجع الصامت
fn assert_copy_clone<T: Copy + Clone>() {}

assert_copy_clone::<RequestId>();
println!("trait SemVer contract verified");
// trait SemVer contract verified
```

بالمقابل، يلتقط الحارس نفسه التراجع الصامت فورًا إذا تسلّل حقل خاص مملوك على الكومة مثل `String` وأجبرك على إزالة `Copy` من الهيكل:

```rust
// ❌ خطأ قريب (كسر SemVer صامت عبر حقل خاص): استبدال u64 بـ String يُسقط Copy!
#[derive(Debug, Clone)]
pub struct BrokenRequestId {
    _tag: String, // حقل خاص لا يحقق Copy، فينكسر عقد الواجهة العامة
}

fn assert_copy_clone<T: Copy + Clone>() {}

// خطأ ترجمة E0277: the trait bound `BrokenRequestId: Copy` is not satisfied
assert_copy_clone::<BrokenRequestId>();
```

## 3. قاعدة اليتيم والتماسك عبر حدود الحزم (`Orphan Rule & Coherence`, `E0117`)

لماذا يمنعك Rust من كتابة `impl fmt::Display for Vec<u16>` في حزمتك؟ لحماية **التماسك (`Coherence`)** وتوافق `SemVer` عبر منظومة `crates.io`: لا يجوز تطبيق سمة (`Trait`) على نوع (`Type`) إلا إذا كان **أحدهما على الأقل مُعرَّفًا داخل حزمتك الحالية**؛ وإلا فقد تضيف حزمتان في شجرة تبعياتك تنفيذين متعارضين لنفس السمة والنوع فتكسران البناء بلا حل.

- **الحل الهندسي الصفري التكلفة (`Newtype Pattern`):** غلّف النوع الأجنبي داخل هيكل محلي صفّي (`struct PortList(Vec<u16>);`) فيصبح نوعًا محليًا يملك حق تطبيق أي سمة قياسية مثل `Display` دون أي عبء وقت تشغيل.

```rust
use std::fmt;

// ✅ تغليف النوع الأجنبي Vec<u16> داخل Newtype محلي يفي بقاعدة التماسك
struct PortList(Vec<u16>);

impl fmt::Display for PortList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, port) in self.0.iter().enumerate() {
            if i > 0 { write!(f, ",")?; }
            write!(f, "{port}")?;
        }
        Ok(())
    }
}

let ports = PortList(vec![8080, 8443]);
assert_eq!(ports.to_string(), "8080,8443");
```

بالمقابل، يرفض المترجم تطبيق سمة أجنبية (`fmt::Display`) مباشرةً على نوع أجنبي (`Vec<u16>`):

```rust
// ❌ خطأ قريب (قاعدة اليتيم E0117): سمة أجنبية على نوع أجنبي مرفوضة لحفظ تماسك crates.io
use std::fmt;

impl fmt::Display for Vec<u16> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة `^` وحالات `SemVer` الحدية:** يسمح `^` بالتحديث لأول رقم غير صفري من اليسار (`^1.2.3` تقبل `<2.0.0`، و`^0.2.3` تقبل `<0.3.0`). لاحظ أن هيكل `SemVer` أعلاه نموذج مبسّط لثلاثية `(major, minor, patch)` فقط؛ في مواصفة `SemVer 2.0.0` و Cargo توجد أيضًا **إصدارات ما قبل الإطلاق (`1.0.0-alpha.1`)** التي تسبق `1.0.0` ولا يختارها Cargo تلقائيًا ما لم تُطلب صراحةً، و**بيانات البناء الوصفية (`1.0.0+build.42`)** التي تُتجاهَل كليًا في مقارنة الأسبقية.
- **نطاق `cargo-semver-checks` وحدوده:** تفحص الأداة شريحة واسعة من تغييرات الواجهة عبر مخرجات `rustdoc` JSON، لكن لها حدّين عمليين: لا تكتشف حاليًا تغيير **أنواع المعاملات (`parameter types`)** أو **أنواع الحقول (`field types`)** (وفق توثيقها الرسمي)، ولا تكتشف **الكسر السلوكي** (تغيير منطق دالة، إضافة شرط `panic!` جديد، أو كسر توسعة ماكرو)؛ فاعتمدها شبكة أمان لا برهانًا شاملًا.
- **أمن النشر على `crates.io` (`Scoped Tokens`، `Trusted Publishing`، وتدقيق `cargo owner`):**
  - لا تستخدم مفاتيح API عامة بصلاحية الحساب كله؛ أنشئ **رموزًا محدودة النطاق (`Scoped API Tokens`)** مقيدة بحزمة محددة وصلاحية `publish-update` وتاريخ انتهاء، أو فعّل **النشر الموثوق (`Trusted Publishing` عبر OIDC)** من CI دون تخزين أسرار طويلة العمر.
  - راجع ملّاك الحزمة دوريًا عبر **`cargo owner --list`** وأزِل الحسابات أو الفرق غير النشطة لتقليص سطح هجوم الاستيلاء على الحزمة.
- **حدود `#[non_exhaustive]`:** تُلزم هذه السمة بإضافة ذراع `_ => ...` عند المطابقة **عبر حدود الحزم (Across Crate Boundaries)** فقط، بينما تبقى المطابقة الشاملة بدون `_` مسموحة داخل الحزمة المُعرِّفة نفسها.
- **حذف الحزمة على `crates.io` مقابل `cargo yank`:** يسمح `crates.io` بحذف حزمة فقط ضمن شروط ضيقة موثَّقة (حزمة حديثة الإنشاء، مالك واحد، عدد تنزيلات منخفض، وبلا تبعيات عكسية)؛ أمّا لأي إصدار أقدم أو مُعتمَد عليه فيبقى **`cargo yank --version 1.0.1`** هو المعيار لمنع المشاريع الجديدة من اختياره دون كسر ملفات `Cargo.lock` القائمة.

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

عرّف `#[non_exhaustive] pub enum Status { Ok, RateLimited, Maintenance }` داخل وحدة `api`، واكتب دالة `describe` تتعامل مع `Ok` و `RateLimited` وتغطي أي حالة مستقبلية بذراع `_ => "other"` دون تحذيرات مترجم.

<details><summary>الحل المقترح</summary>

```rust
mod api { #[non_exhaustive] pub enum Status { Ok, RateLimited, Maintenance } }
fn describe(s: api::Status) -> &'static str {
    match s { api::Status::Ok => "ok", api::Status::RateLimited => "retry", _ => "other" }
}
assert_eq!(describe(api::Status::RateLimited), "retry");
assert_eq!(describe(api::Status::Maintenance), "other");
println!("{}", describe(api::Status::Ok));
// ok
```

</details>

---

- جهّز `Cargo.toml` بـ `description`, `license`, `repository`, `readme`, و `[package.metadata.docs.rs]`، وشغّل `cargo package --list` و `cargo publish --dry-run` و `cargo semver-checks` قبل كل نشر.
- احمِ قابلية تطور واجهتك بـ `#[non_exhaustive]` وبنمط **Sealed Trait** (`mod private { pub trait Sealed {} }`) لمنع التطبيقات الخارجية غير المقصودة.
- احذر الكسر الصامت لعقود السمات (`Copy`/`Clone`) عند إضافة حقول خاصة، وثبّتها بحارس وقت ترجمة **`assert_copy_clone::<T>()`** في اختبارات CI.

**المصادر:** [The Cargo Book (Publishing on crates.io, SemVer Compatibility)](https://doc.rust-lang.org/cargo/)، [Rust API Guidelines (`C-SEALED`)](https://rust-lang.github.io/api-guidelines/about.html)، [Rust for Rustaceans (Ch. 3)](https://rust-for-rustaceans.com/)، [Effective Rust (Item 21, 24)](https://effective-rust.com/)، [`docs.rs` Metadata Docs](https://docs.rs/about/metadata) | **السابق:** [3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`](05-cli-streams-files-and-processes.md) | **التالي:** [4.1 الخيوط، القنوات، وسمتا `Send`/`Sync`](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) | **الدليل:** [دليل المستوى](./README.md)
