# 3.1 Cargo ومساحات العمل (`Cargo & Workspaces`)

**Cargo Workspace** يجمع عدة حزم (Crates) مترابطة تحت ملف **`Cargo.lock` واحد** ومجلد `target/` مشترك، مما يوحّد إصدارات التبعيات، ويُسرّع البناء، ويفرض حدودًا واضحة بين المكتبات والتطبيقات عبر Feature Flags و Profiles ووراثة الإعدادات.

**خريطة الدرس:** نبدأ من المبادئ الأولى بحدود الرؤية (`mod` و `pub(crate)` و `pub(super)`) ثم نطبّقها في **مثال عملي**، ثم ننتقل إلى تهيئة مساحة عمل حديثة بـ `Cargo.toml` وميزات `dep:` و Profiles، وبعدها نفصّل سكربتات البناء `build.rs` ووراثة `[workspace.lints]`، ونختم بمحلّل التبعيات `resolver = "3"`.

## هرمية الرؤية (`mod`، `pub(crate)`، `pub(super)`) وميزات `Cargo`

عندما يكبر مشروع Rust، لا يكفي وضع كل الكود في ملف واحد؛ تحتاج إلى فصل النواة المنطقية (`core-lib`) عن واجهة المستخدم (`cli-app`) مع إخفاء تفاصيل التنفيذ الداخلية عن المستهلكين الخارجيين.

## مثال عملي

### 1. إخفاء التفاصيل بـ `pub(crate)` وكشف الواجهة بـ `pub`

كل عنصر في Rust **خاص بوحدته (`mod`) افتراضيًا**. نستخدم **`pub(crate)`** لمشاركة دالة مساعدة بين وحدات الحزمة الحالية دون تسريبها للخارج، ونحصر **`pub`** في الواجهة الرسمية المستقرة:

```rust
mod core_auth {
    pub(crate) fn normalize_user(name: &str) -> String { name.trim().to_ascii_lowercase() }
    pub fn build_token(user: &str) -> String { format!("tok:{}", normalize_user(user)) }
}

let tok = core_auth::build_token("  Admin ");
assert_eq!(tok, "tok:admin");
println!("{tok}");
// tok:admin
```

### 2. حصر الرؤية في الوحدة الأب بـ `pub(super)` والميزات الإضافية (`dep:`)

لحصر دالة مساعدة في الوحدة الأب المباشرة فقط نستخدم **`pub(super)`**؛ أما على مستوى `Cargo.toml` فنربط الميزات الاختيارية بالبادئة **`dep:`** (مثل `json = ["dep:serde"]`) لمنع إنشاء ميزة ضمنية إضافية، مع وراثة الإصدار عبر `workspace = true` وإزالة الكود غير المفعَّل قبل فحص الأنواع بـ `#[cfg(feature = "...")]`. وتذكّر أن كل ميزة يجب أن تكون **إضافية فقط (`Additive`)** حتى لا يكسر توحيد الميزات (`Feature Unification`) حزمًا أخرى في مساحة العمل.

### تهيئة مساحة عمل حديثة (`Cargo.toml` الجذر + وراثة التبعيات + Profiles)

تجمع مساحة العمل الافتراضية (**Virtual Workspace**) إعدادات الإصدار والتبعيات المشتركة وملفات البناء في ملف جذري واحد، فتضمن أن جميع الحزم الأعضاء تستخدم نفس الإصدار من المترجم والتبعيات دون تكرار أو تضارب. يوضّح ملف `Cargo.toml` الجذري التالي هذا التنظيم مع إعدادات `profile.release` الإنتاجية:

```toml
# الجذر: Cargo.toml (Virtual Workspace)
[workspace]
resolver = "3"        # الافتراضي في Edition 2024 (حلّ واعٍ بـ MSRV)
members = ["crates/core-lib", "crates/cli-app"]

[workspace.package]
edition = "2024"
rust-version = "1.100.1"
license = "MIT"

[workspace.dependencies]
serde = { version = "1.0", features = ["derive"] }

[profile.release]
lto = "thin"               # تحسين عبر الحزم (Link-Time Optimization)
codegen-units = 1          # تحسين أعلى مقابل زمن بناء أطول قليلًا
strip = "symbols"          # يزيل رموز التصحيح كليًا لتصغير حجم الثنائي النهائي
# بديل للإنتاج القابل للتشخيص (ملف release يضبط debug = false افتراضيًا، لذا نفعّله صراحةً):
# debug = true                     # أو debug = "line-tables-only" لتصغير حجم الرموز
# split-debuginfo = "packed"       # يفصل الرموز في ملف جانبي (.dwp/.dSYM/.pdb) بدل تضخيم الثنائي
```

في ملف الحزمة العضو داخل الـ Workspace، نرث الإصدار والتبعية من الجذر ونعرّف ميزة اختيارية إضافية:

```toml
# داخل crates/core-lib/Cargo.toml (وراثة من الجذر + Feature إضافية)
[package]
name = "core-lib"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true

[features]
default = []
json = ["dep:serde"]  # ميزة إضافية (Additive) تفعّل تبعية اختيارية فقط

[dependencies]
serde = { workspace = true, optional = true }
```

> **تطبيق عملي قابل للتشغيل:** استعرض وراثة `[workspace.dependencies]` في [`examples/Cargo.toml`](../examples/Cargo.toml) والميزة الإضافية `serde` في [`level-03-core-lib`](../examples/level-03-core-lib/Cargo.toml):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق تغليف الرؤية (`tenant_registry`: `register_tenant` و`TenantId`) وحلّ الميزات الإضافية (`resolve_additive_features`) والميزة الاختيارية `audit-tags` (`format_audit_tag`) في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` ثم `--all-features`.

### خطأ قريب (Near-Miss)

إتاحة دالة عامة `pub fn` تُرجع نوعًا خاصًا غير موسوم بـ `pub` تترك المستدعي الخارجي أمام قيمة لا يستطيع تسمية نوعها أو التعامل معها، ولذلك يرصدها تحذير `private_interfaces` (الذي يُحوَّل إلى خطأ صلب عند تفعيل `#![deny(private_interfaces)]`). تأمّل هذا التسريب:

<!-- verify: uncoded-compile-fail -->
```rust
#![deny(private_interfaces)] // منذ Rust 1.74.0 (RFC 2145)، تحذير private_interfaces يكون warn افتراضيًا!

mod internal {
    struct SecretKey(u64); // خاص بالوحدة internal فقط (بدون pub)

    pub fn create_key() -> SecretKey {
        // ❌ خطأ ترجمة عند تفعيل deny(private_interfaces): دالة عامة تُرجع نوعًا خاصًا غير مرئي للمستدعي!
        SecretKey(42)
    }
}

let _k = internal::create_key();
```

**لماذا يفشل؟** منذ **Rust 1.74.0 (RFC 2145)**، قاعدة `private_interfaces` هي **تحذير افتراضي (`warn-by-default`)**؛ أي أن `let _k = internal::create_key();` **ينجح في الترجمة مع تحذير** ما لم تفعّل `#![deny(private_interfaces)]` (أو تسمِّ النوع الخاص صراحةً مثل `let _k: internal::SecretKey = ...` فيفشل بـ `E0603`). الحل الهندسي: اجعل الدالة `pub(crate)` أو غلّف النتيجة في نوع عام ذي حقول خاصة.

## مقارنة عناصر إدارة البناء في Cargo

| العنصر | الغرض الهندسي | القاعدة الذهبية |
| --- | --- | --- |
| **`Cargo.lock`** | تثبيت شجرة التبعيات الدقيقة لإعادة بناء متطابقة | يُحفظ في Git **افتراضيًا** للتطبيقات والمكتبات ومساحات العمل لضمان حتمية CI وMSRV، بينما يتجاهله Cargo تلقائيًا عند استيراد مكتبتك كتبعية |
| **Feature Flags** | تفعيل قدرات اختيارية وقت الترجمة (`#[cfg(feature = "...")]`) | يجب أن تكون **إضافية (Additive)** فقط — لا تجعل ميزة تُعطّل ميزة أخرى |
| **Feature Unification** | دمج Cargo لكل الـ Features المفعّلة لنفس التبعية عبر الـ Workspace | إذا فعّلت حزمة A ميزة `x` في `serde`، تُفعَّل أيضًا لحزمة B تلقائيًا؛ افحصها عبر **`cargo tree -e features`** |
| **Profiles (`dev`/`release`)** | موازنة سرعة الترجمة مقابل سرعة التنفيذ وحجم الثنائي | `strip = "symbols"` يحذف الرموز كليًا، أما التشخيص في الإنتاج فيتطلب **`debug = true`** (أو `"line-tables-only"`) مع **`split-debuginfo = "packed"`** لفصلها في `.dwp`/`.dSYM`/`.pdb` لأن `release` يضبط `debug = false` افتراضيًا |
| **`rust-toolchain.toml`** | تثبيت إصدار `rustc` والمكوّنات (`rustfmt`, `clippy`) لكل الفريق و CI | يمنع انحراف سلوك المترجم والتحذيرات بين أجهزة المطوّرين وخوادم البناء |

### سياسة `Cargo.lock` في Git وخطوط التكامل المستمر (`--locked`)

في مساحات العمل والتطبيقات **والمكتبات الحديثة أيضًا**، التوصية الرسمية لـ Cargo هي **حفظ `Cargo.lock` داخل Git**:

- **إعادة بناء حتمية وحماية MSRV:** يضمن `Cargo.lock` أن اختبارات الفريق وCI تُبنى بالإصدارات نفسها دون تعطل مفاجئ عند صدور تبعية جديدة.
- **لا يقيّد مستهلكي المكتبة:** عندما يضيف مشروع آخر مكتبتك كتبعية، **يتجاهل Cargo ملف `Cargo.lock` داخل المكتبة** ويستخدم `Cargo.lock` الخاص بالمشروع الجذر وحده.
- **فرض التطابق في CI والإصدارات:** شغّل **`cargo test --locked`** و **`cargo build --release --locked`** في خطوط CI؛ إذ يفشل الخيار `--locked` فورًا إذا احتاج `Cargo.lock` إلى تحديث غير مُسجَّل في Git.

## 1. سكربتات البناء (`build.rs`): نموذج التنفيذ ومخاطر سلسلة التوريد

ملف **`build.rs`** في جذر الحزمة هو برنامج Rust عادي يُترجم ويُنفَّذ على **جهاز المضيف (Host)** *قبل* ترجمة الحزمة نفسها، لتوليد كود داخل `OUT_DIR` أو ربط مكتبات C أو تمرير أعلام `#[cfg(...)]` عبر طباعة توجيهات `cargo::` على `stdout`.

- **نموذج التنفيذ والتبعيات:** تُعلن تبعيات `build.rs` تحت **`[build-dependencies]`** فقط، فتُبنى لجهاز المضيف ولا تدخل في الثنائي النهائي.
- **بروتوكول توجيهات `cargo::` ومُحفّزات إعادة البناء:** استقرّت صيغة النقطتين المزدوجتين **`cargo::`** في **Rust 1.77.0** (بدل `cargo:` القديمة) لتوجيهات مثل `cargo::rerun-if-changed` و`cargo::rerun-if-env-changed` و`cargo::warning`. افتراضيًا يعيد Cargo تشغيل `build.rs` عند تغيّر **أي ملف**؛ وفور طباعة `cargo::rerun-if-changed=...` يتوقف عن المراقبة الشاملة، لذا أدرِج `build.rs` نفسه بجانب كل ملف تعتمد عليه.
- **أعلام `cfg` المخصصة وأخطاء البناء المنظّمة:** سجّل أعلامك المخصصة عبر **`cargo::rustc-check-cfg=cfg(custom_flag)`** (منذ **Rust 1.80.0**) لإسكات تحذير `unexpected_cfgs` دون تعطيل الفحص، وأصدر أخطاء البناء النظيفة عبر **`cargo::error=...`** (منذ **Rust 1.84.0**) بدل `panic!` الصاخب.
- **خطر سلسلة التوريد (Supply-Chain Risk):** يعمل `build.rs` (ومثله `proc-macro`) **بصلاحيات المطور كاملة دون عزل (Unsandboxed)** أثناء `cargo build` أو `cargo check` أو فهرسة `rust-analyzer`؛ فتستطيع أي تبعية خبيثة قراءة مفاتيح SSH أو متغيرات البيئة أو الاتصال بالشبكة **وقت الترجمة**. قلّل الاعتماد عليه متى توفّر بديل Rust نقي، وراجعه عبر `cargo-vet` و`cargo-deny`، واعزل بيئة CI بلا أسرار غير لازمة.

```rust
// [أداة: جسم دالة build.rs في جذر الحزمة — يُترجم ويُشغَّل على المضيف قبل src/lib.rs]
use std::{env, fs, path::PathBuf};

// 1) إعادة البناء فقط عند تغيّر السكربت أو ملف المخطط أو متغير البيئة (صيغة `cargo::` منذ Rust 1.77.0)
println!("cargo::rerun-if-changed=build.rs");
// cargo::rerun-if-changed=build.rs
println!("cargo::rerun-if-changed=schema/protocol.txt");
// cargo::rerun-if-changed=schema/protocol.txt
println!("cargo::rerun-if-env-changed=BUILD_PROFILE_TAG");
// cargo::rerun-if-env-changed=BUILD_PROFILE_TAG
// 2) تسجيل علم cfg مخصّص حتى لا يُطلق rustc تحذير unexpected_cfgs (منذ Rust 1.80.0)
println!("cargo::rustc-check-cfg=cfg(strict_audit)");
// cargo::rustc-check-cfg=cfg(strict_audit)

let tag = env::var("BUILD_PROFILE_TAG").unwrap_or_else(|_| "dev".into());
if tag.trim().is_empty() {
    // 3) خطأ بناء منظّم إلى Cargo بدل panic! (استقرّ في Rust 1.84.0)
    println!("cargo::error=BUILD_PROFILE_TAG لا يجوز أن يكون فارغًا");
    // cargo::error=BUILD_PROFILE_TAG لا يجوز أن يكون فارغًا
    std::process::exit(1);
}

// 4) توليد كود Rust وقت الترجمة داخل مجلد OUT_DIR المعزول (لا تكتب أبدًا داخل src/)
let out_dir = PathBuf::from(env::var("OUT_DIR").expect("Cargo يضبط OUT_DIR دائمًا"));
fs::write(out_dir.join("build_info.rs"), format!("pub const BUILD_TAG: &str = {tag:?};\n"))
    .expect("فشل كتابة الملف المولَّد");
```

> **قاعدة أمان:** لا يكتب `build.rs` أبدًا داخل مجلد `src/`؛ اكتب كل المخرجات المولّدة داخل `OUT_DIR` وضمّنها عبر **`include!(concat!(env!("OUT_DIR"), "/build_info.rs"));`** — حيث يقرأ `env!` المسار وقت الترجمة، ويدمجه `concat!` نصيًا، ويحقن `include!` الكود في شجرة AST لتنجح حزم النشر والبناءات المتوازية.

## 2. وراثة قواعد التدقيق المركزية (`[workspace.lints]`)

بدل تكرار سمات `#![deny(...)]` و `#![warn(...)]` في رأس كل حزمة، يجمع **`[workspace.lints]`** سياسة التدقيق لـ `rustc` و `clippy` في `Cargo.toml` الجذر لترثها كل حزمة عضو بسطر واحد:

```toml
# الجذر: Cargo.toml — سياسة تدقيق موحّدة لكل حزم الـ Workspace
[workspace.lints.rust]
unsafe_code = "forbid"          # منع unsafe إلا في الحزم التي تتجاوز القاعدة صراحةً
elided_lifetimes_in_paths = "warn"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 } # أولوية منخفضة لتسمح بتخصيص قواعد pedantic الفردية
missing_errors_doc = "allow"                 # قاعدة داخل clippy::pedantic نُخفّفها دون تعارض أولويات
unwrap_used = "deny"                         # قاعدة انتقائية من clippy::restriction (تُفعَّل بالاسم فقط)
```

ثم ترث كل حزمة عضو السياسة كاملةً داخل `Cargo.toml` الخاص بها:

```toml
# داخل crates/core-lib/Cargo.toml — وراثة تلقائية من الجذر
[lints]
workspace = true
```

- **دور `priority = -1` مع المجموعات:** عند تفعيل مجموعة مثل `clippy::pedantic` وتعديل قاعدة تنتمي إليها فعلًا (مثل `missing_errors_doc = "allow"` أو `must_use_candidate = "allow"`)، يخفض `priority = -1` أولوية المجموعة حتى تطغى القاعدة الفردية دون خطأ تعارض أولويات في Cargo.
- **الفرق بين `pedantic` و `restriction`:** قواعد مثل **`unwrap_used`** و **`module_name_repetitions`** تنتمي إلى مجموعة **`clippy::restriction`** الانتقائية لا إلى `clippy::pedantic`؛ فهي تُفعَّل فرديًا بالاسم حسب حاجة المشروع ولا تُفعَّل كمجموعة كاملة أبدًا.

## 3. محلّل التبعيات `resolver = "3"` في Edition 2024 (ومقارنته بالإصدارات السابقة)

اختيار إصدار المحلّل في `[workspace]` يحدد كيف يوحّد Cargo الـ Features وكيف يختار إصدارات التبعيات المتوافقة مع إصدار المترجم لديك (**MSRV** — Minimum Supported Rust Version). يُعدّ **`resolver = "3"`** الافتراضي والمعتمد في **Edition 2024** (`rustc 1.100.1+`).

| المحلّل | الإصدار الافتراضي | توحيد Features (`build`/`dev`/target) | الوعي بـ MSRV (`package.rust-version`) | متى تستخدمه؟ |
| --- | --- | --- | --- | --- |
| **`resolver = "1"`** | تاريخي (2015 / 2018) | يدمجها معًا (قد يُفعّل `std` خطأً في `no_std`) | **لا** | قديم فقط — تجنّبه في أي مشروع جديد |
| **`resolver = "2"`** | تاريخي (2021) | **يفصلها بدقة** (يمنع تسرب `dev`/`build` Features) | **لا** (يختار أحدث إصدار SemVer حتى لو كسر `rust-version`) | مرجعي تاريخيًا فقط قبل Edition 2024 |
| **`resolver = "3"`** | **Edition 2024 (المعتمد)** | **يفصلها بدقة** (يرث كل سلوك `"2"`) | **نعم** — يتجنب اختيار إصدارات تبعيات تتطلب `rustc` أحدث من `rust-version` | **الخيار القياسي الموصى به** في جميع مشاريع ومساحات عمل Edition 2024 |

- **ملاحظة Virtual Workspace:** ملف `Cargo.toml` الجذر لمساحة عمل افتراضية لا يملك حقل `edition`؛ لذا يظل الافتراضي فيه `"1"` ما لم تكتب صراحةً **`resolver = "3"`** داخل `[workspace]`.
- **تتبّع توحيد الميزات وتثبيت السلسلة:** شغّل `cargo tree -e features` لمعرفة أي حزمة فعّلت ميزة غير متوقعة في شجرة التبعيات، وضع ملف `rust-toolchain.toml` في الجذر لتثبيت إصدار `rustc` والمكوّنات (`clippy`, `rustfmt`) عبر CI وبيئات التطوير.

```text
  Cargo.toml (Root Workspace: resolver = "3", Cargo.lock مشترك، target/ مشترك)
  ├── [workspace.dependencies] + [workspace.lints]  ──► وراثة تلقائية للأعضاء
  ├── crates/core-lib  (features: json -> dep:serde)
  ├── crates/derive    (proc-macro = true)
  └── crates/cli-app   (يستهلك core-lib + derive)
         │
         ▼  Feature Unification (إضافي فقط) + عزل dev/build + فحص MSRV (v3)
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يُعدّ `resolver = "3"` الأساس المعتمد في Edition 2024؟** الموحّد القديم (`resolver = "1"`) كان يدمج Features تبعيات البناء (`build-dependencies`) والاختبار (`dev-dependencies`) مع التبعيات العادية، مما قد يُفعّل `std` داخل حزمة `no_std`! أما **`resolver = "3"`** فيجمع بين عزل الـ Features بدقة وحلّ التبعيات الواعي بـ MSRV عبر `package.rust-version` بدل تعطيل البناء عند نشر تبعية ترفع MSRV.
- **متى تُقسّم مشروعًا إلى Workspace؟** عندما يتضخم زمن إعادة الترجمة، أو عندما تحتاج فصل نواة نقية (`core-lib`) عن واجهة CLI/HTTP أو حزمة `proc-macro`.

## خطأ شائع

> **الخطأ:** تصميم Feature Flags متعارضة مثل `features = ["sync-mode"]` و `features = ["async-mode"]` بحيث يفشل البناء إذا فُعِّلتا معًا.
> **التصحيح:** بسبب **Feature Unification** في Cargo، قد يفعّل مستخدمان الميزتين معًا في نفس المشروع؛ اجعل كل Feature **إضافية بحتة** (تضيف وحدات أو دوال دون حذف أو تغيير سلوك ما قبلها).

## توقّع النتيجة

هل ينجح هذا الكود الذي يستخدم `pub(super)` داخل وحدة متداخلة؟

```rust
mod parent {
    mod child {
        pub(super) fn secret() -> u32 { 7 }
    }
    pub fn read() -> u32 { child::secret() }
}

println!("{}", parent::read());
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `7`**؛ لأن `pub(super)` يكشف الدالة للوحدة الأب المباشرة (`parent`) فقط، بينما لا يمكن لـ `main` استدعاء `parent::child::secret()` مباشرةً.

</details>

## تحدي

أنشئ وحدة `storage` تحتوي على وحدة فرعية خاصة `codec` فيها دالة `pub(super) fn encode(id: u32) -> String` تُرجع `"ID-{id}"`، ودالة عامة `pub fn save(id: u32) -> String` في `storage` تستدعيها، وتحقّق من استدعاء `storage::save(9)` بـ `assert_eq!`.

<details>
<summary>الحل المقترح</summary>

```rust
mod storage {
    mod codec {
        pub(super) fn encode(id: u32) -> String {
            format!("ID-{id}")
        }
    }

    pub fn save(id: u32) -> String {
        codec::encode(id)
    }
}

assert_eq!(storage::save(9), "ID-9");
println!("{}", storage::save(9));
// ID-9
```

</details>

---

- Cargo Workspace يوحّد `Cargo.lock` والتبعيات عبر `[workspace.dependencies]` وسياسة التدقيق عبر `[workspace.lints]`، ويسرّع البناء بمشاركة `target/`.
- Feature Flags يجب أن تكون **إضافية دائمًا**؛ ويوفر **`resolver = "3"`** في **Edition 2024** عزلًا دقيقًا للميزات مع حلّ تبعيات واعٍ بـ MSRV (`package.rust-version`).
- تعامل مع `build.rs` ككود غير معزول وقت الترجمة (خاطر سلسلة توريد)، واضبط `cargo::rerun-if-changed` بدقة ولا تكتب أبدًا خارج `OUT_DIR`.

**المصادر:** [The Cargo Book (Workspaces, Build Scripts, Lints, Dependency Resolution / Resolver v3, Profiles)](https://doc.rust-lang.org/cargo/)، [Effective Rust (Item 25–27)](https://effective-rust.com/) | **السابق:** [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](../level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md) | **التالي:** [3.2 هندسة الأخطاء ومعماريتها](02-error-engineering.md) | **الدليل:** [دليل المستوى](./README.md)
