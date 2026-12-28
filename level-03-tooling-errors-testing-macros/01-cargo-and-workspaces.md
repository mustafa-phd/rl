# 3.1 Cargo ومساحات العمل (`Cargo & Workspaces`)

عندما يكبر مشروع Rust ويتفرّع إلى مكتبة نواة وتطبيق سطر أوامر وحزم مساعدة، يصبح فصلها داخل مشروع منظم ضرورة لا رفاهية. تجمع **مساحة عمل Cargo (`Cargo Workspace`)** عدة حزم مترابطة تحت ملف **`Cargo.lock` واحد** ومجلد `target/` مشترك، فتوحّد إصدارات التبعيات وتسرّع البناء وتفرض حدود رؤية واضحة بين الكود الداخلي والواجهة العامة.

**خريطة الدرس:** نبدأ بحدود الرؤية (`mod` و `pub(crate)` و `pub(super)`) في **مثال عملي**، ثم تهيئة مساحة عمل حديثة بـ `Cargo.toml` والميزات الإضافية (`dep:`) والملفات الجانبية (`Profiles`) وسياسة `Cargo.lock`، ثم وراثة `[workspace.lints]` ومحلّل التبعيات `resolver = "3"`، ونختم بقسم متقدم اختياري حول سكربتات البناء `build.rs`.

## 1. هرمية الرؤية (`mod`، `pub(crate)`، `pub(super)`) وميزات `Cargo`

**المشكلة في جملة:** كيف تشارك دالة مساعدة بين وحدات حزمتك الداخلية دون كشفها للمستهلكين الخارجيين؟

**تشبيه حسي واضح:** فكّر في حزمة Rust مثل **شركة منظّمة**: الغرف الخاصة (`private`) لأصحابها فقط، والبطاقة الداخلية (`pub(crate)`) تسمح لموظفي الشركة كلها بالتنقل بين الأقسام، ومكتب الاستقبال (`pub`) هو الواجهة الوحيدة المفتوحة للعملاء من الخارج.

**كود قصير:** كل عنصر في Rust خاص بوحدته افتراضيًا؛ نستخدم `pub(crate)` للداخل و `pub` للواجهة الرسمية:

```rust
mod core_auth {
    pub(crate) fn normalize_user(name: &str) -> String {
        name.trim().to_ascii_lowercase()
    }
    pub fn build_token(user: &str) -> String {
        format!("tok:{}", normalize_user(user))
    }
}

let tok = core_auth::build_token("  Admin ");
println!("{tok}");
// tok:admin
```

**ما يحدث خطوة خطوة:**
1. الدالة `normalize_user` مرئية داخل الحزمة الحالية فقط (`pub(crate)`) ولا تُسرَّب للخارج.
2. الدالة `build_token` هي الواجهة العامة المستقرة (`pub`).
3. لحصر دالة في الوحدة الأب المباشرة فقط نستخدم **`pub(super)`**.

### تحصين آلات الحالة بحدود الوحدة (`mod sealed` والحقول الخاصة)

**التشبيه:** إغلاق السمة داخل `mod sealed` مع حقول خاصة يشبه **ختمًا رسميًا محفوظًا داخل خزنة الإدارة فقط**؛ يرى الجمهور نوع الشهادة المعتمدة (`Gate<Approved>`) لكن لا يملك أحد ختمًا يزوّر به شهادة خارج بوابة `approve` — وحدود التشبيه أن الحماية تسري عبر حدود الوحدة (`mod`)، أما الشيفرة داخل الوحدة نفسها فتظل تملك صلاحية البناء المباشر.

في [الدرس 2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و[الدرس 2.6ب](../level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md) بنينا آلات الحالة `Typestate`؛ والآن بعد تعلّم `mod` و `pub` يمكننا إغلاق سمة الحالة داخل وحدة خاصة **`mod sealed`** وإبقاء حقول الهيكل خاصة، فيستحيل على أي مستهلك خارجي تنفيذ السمة لنوع مزوّر (**`E0277`**) أو بناء حالة معتمدة حرفيًا (**`E0451`**):

```rust
mod release_gate {
    mod sealed { pub trait Sealed {} }
    pub trait State: sealed::Sealed {}
    impl<T: sealed::Sealed> State for T {}
    pub struct Pending(());
    pub struct Approved(());
    impl sealed::Sealed for Pending {}
    impl sealed::Sealed for Approved {}
    pub struct Gate<S: State>(String, std::marker::PhantomData<fn() -> S>);
    pub fn approve(g: Gate<Pending>) -> Gate<Approved> {
        Gate(g.0, Default::default())
    }
}
let _ = release_gate::approve;
```

**ما يحدث خطوة خطوة:**
1. لأن `mod sealed` خاصة داخل `release_gate`، يعجز أي كود خارجي عن تنفيذ `State` لنوع مزوّر (`E0277`).
2. لأن حقول `Gate` وعلامتَي `Pending(())`/`Approved(())` خاصة، يُرفض البناء الحرفي من الخارج بـ `E0451` ويبقى `approve` المسار الشرعي الوحيد.

## مثال عملي: تهيئة مساحة عمل حديثة (`Cargo.toml` الجذر + وراثة التبعيات + الميزات الإضافية)

**المشكلة في جملة:** تكرار إصدارات التبعيات وإعدادات البناء في كل حزمة داخل مشروع متعدد الحزم يسبّب تضارب الإصدارات وبطء إعادة الترجمة.

**تشبيه حسي واضح:** مساحة العمل الافتراضية (**Virtual Workspace**) تشبه **مستودعًا مركزيًا واحدًا لشركة فروعها متعددة**؛ يشتري المركز كل قطعة مرة واحدة بمواصفة موحّدة ثم يرثها كل فرع بدل أن يطلب نسخته الخاصة — أما خيارات التشغيل الإضافية (`features`) فتُضاف دون حذف ما سبق.

**كود قصير:** نجمع إعدادات الإصدار والتبعيات المشتركة وملف الإصدار في `Cargo.toml` الجذر:

```toml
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
lto = "thin"
strip = "symbols"
```

ولإصدارات الإنتاج التي تحتاج تشخيصًا بعد النشر، أضف `codegen-units = 1` و `debug = "line-tables-only"` مع `split-debuginfo = "packed"` لفصل بيانات التصحيح في ملف مستقل عن الثنائي.

وفي ملف الحزمة العضو نرث الإصدار والتبعية من الجذر ونربط الميزة الاختيارية بالبادئة **`dep:`** لمنع إنشاء ميزة ضمنية إضافية:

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

**ما يحدث خطوة خطوة:**
1. يضبط `resolver = "3"` محلّل التبعيات ليراعي أدنى إصدار مدعوم من المترجم (**MSRV**، المحدَّد في `rust-version`).
2. ترث الحزمة العضو `edition` و `rust-version` و `serde` من الجذر عبر `workspace = true` دون تكرار الأرقام.
3. تربط صيغة `json = ["dep:serde"]` الميزة بالتبعية الاختيارية وحدها دون توليد ميزة إضافية باسم `serde`.

> **تطبيق عملي قابل للتشغيل:** استعرض وراثة `[workspace.dependencies]` في [`examples/Cargo.toml`](../examples/Cargo.toml) والميزة الإضافية `serde` في [`level-03-core-lib`](../examples/level-03-core-lib/Cargo.toml)، وطبّق مختبر البداية في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs).

### خطأ قريب (Near-Miss): تسريب نوع خاص عبر دالة عامة

إتاحة دالة عامة `pub fn` تُرجع نوعًا خاصًا غير موسوم بـ `pub` تترك المستدعي الخارجي أمام قيمة لا يستطيع تسمية نوعها، ويرصدها فحص `private_interfaces`:

<!-- verify: uncoded-compile-fail -->
```rust
#![deny(private_interfaces)]

mod internal {
    struct SecretKey(u64); // خاص بالوحدة internal فقط (بدون pub)
    pub fn create_key() -> SecretKey {
        // ❌ خطأ ترجمة مع deny(private_interfaces): دالة عامة تُرجع نوعًا خاصًا!
        SecretKey(42)
    }
}

let _k = internal::create_key();
```

**ما يحدث خطوة خطوة:**
1. تعرّف وحدة `internal` الهيكل الخاص `SecretKey` ثم تعيده من الدالة العامة `create_key()`، فيكشف المستدعي الخارجي قيمةً لا يمكنه تسمية نوعها.
2. مع `#![deny(private_interfaces)]` يرفض المترجم هذه الواجهة فورًا؛ والحل جعل الدالة `pub(crate)` أو تغليف النتيجة في نوع عام ذي حقول خاصة.

---

## 2. سياسة `Cargo.lock`، `[workspace.lints]`، ومحلّل التبعيات `resolver = "3"`

**المشكلة في جملة واحدة:** في مشاريع متعددة الحزم، يؤدي غياب قفل التبعيات أو تشتّت قواعد التدقيق عبر عشرات ملفات `Cargo.toml` إلى بناءات غير قابلة للتكرار وتفاوت صامت في معايير الأمان بين الحزم.

**التشبيه:** تشبه إدارة مساحة العمل دستورًا مركزيًا وقائمة جرد مختومة للمصنع: يثبّت `Cargo.lock` أرقام القطع بالضبط لكل عملية تجميع، وتُعمّم `[workspace.lints]` قواعد السلامة على كل خط إنتاج من مصدر واحد؛ **حدّ التشبيه** أن القواعد المركزية تُورَّث فقط للحزم التي تُعلن `[lints] workspace = true` صراحةً، ولا تحجب اختيار تبعيات خارجية متوافقة مع إصدار مترجمك إلا بوجود `resolver = "3"`.

- **`Cargo.lock` في Git:** يُحفظ في Git للتطبيقات ومساحات العمل والمكتبات الحديثة لضمان حتمية التكامل المستمر (`CI`) وحماية أدنى إصدار مدعوم للمترجم (`MSRV`)، ويتجاهله Cargo تلقائيًا عند استيراد مكتبتك كتبعية. شغّل `cargo test --locked` في `CI`.
- **وراثة قواعد التدقيق المركزية (`[workspace.lints]`):** تجمع سياسة `rustc` و `clippy` في `Cargo.toml` الجذر ثم ترثها كل حزمة عبر `[lints] workspace = true` (مع `priority = -1` لمجموعة `pedantic` لتعديل قواعد فردية داخلها دون تعارض):

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
missing_errors_doc = "allow"
unwrap_used = "deny"
```

- **محلّل التبعيات `resolver = "3"` (Edition 2024):** يفصل ميزات `build`/`dev` عن التبعيات العادية (كما في `"2"`) ويضيف حلّ تبعيات واعٍ بـ **MSRV (`package.rust-version`)**؛ ولا تنسَ كتابته صراحةً داخل `[workspace]` في مساحات العمل الافتراضية. افحص توحيد الميزات عبر **`cargo tree -e features`**.

## مقارنة عناصر إدارة البناء في Cargo

يلخّص الجدول التالي أبرز عناصر التحكم في البناء داخل Cargo والقاعدة الذهبية لكل عنصر:

| العنصر | الغرض الهندسي | القاعدة الذهبية |
| --- | --- | --- |
| **`Cargo.lock`** | تثبيت شجرة التبعيات لإعادة بناء حتمية | احفظه في Git وشغّل `cargo test --locked` في CI |
| **Feature Flags** | تفعيل قدرات اختيارية (`#[cfg(feature = "...")]`) | يجب أن تكون **إضافية (`Additive`)** فقط |
| **Feature Unification** | دمج Cargo لكل الميزات المفعّلة لنفس التبعية | افحصها عبر **`cargo tree -e features`** |
| **Profiles (`dev`/`release`)** | موازنة سرعة الترجمة مقابل الأداء وحجم الثنائي | `strip = "symbols"` يصغّر الثنائي، و `split-debuginfo = "packed"` يفصل بيانات التصحيح (`DWARF`) في ملف مستقل للتشخيص بشرط تفعيل `debug = true` أو `debug = "line-tables-only"` داخل `[profile.release]` |
| **`rust-toolchain.toml`** | تثبيت إصدار `rustc` و `clippy` و `rustfmt` | يمنع انحراف سلوك المترجم بين الأجهزة و CI |

---

## قسم متقدم يمكن تخطيه: سكربتات البناء (`build.rs`) ومخاطر سلسلة التوريد

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند الحاجة لتوليد كود وقت الترجمة أو ربط مكتبات خارجية.

ملف **`build.rs`** في جذر الحزمة يُترجم ويُنفَّذ على جهاز المضيف *قبل* الحزمة نفسها وتُعلن تبعياته تحت **`[build-dependencies]`**. استخدم توجيهات **`cargo::`** (المستقرة منذ 1.77، و `cargo::rustc-check-cfg` منذ 1.80، و `cargo::error=` منذ 1.84)، ولا تكتب أبدًا خارج **`OUT_DIR`**.

وتذكّر أن `build.rs` يعمل **بصلاحيات المطور كاملة دون عزل** وقت الترجمة، لذا قلّل الاعتماد عليه وراجعه بأدوات مثل `cargo-deny`، وضمّن الملفات المولَّدة عبر `include!(concat!(env!("OUT_DIR"), "/build_info.rs"))`:

```rust
fn emit_build_directives(tag: &str) -> Result<String, &'static str> {
    println!("cargo::rerun-if-changed=build.rs");
    // cargo::rerun-if-changed=build.rs
    println!("cargo::rerun-if-env-changed=BUILD_PROFILE_TAG");
    // cargo::rerun-if-env-changed=BUILD_PROFILE_TAG
    println!("cargo::rustc-check-cfg=cfg(strict_audit)");
    // cargo::rustc-check-cfg=cfg(strict_audit)
    if tag.trim().is_empty() {
        println!("cargo::error=BUILD_PROFILE_TAG is empty");
        return Err("empty_tag");
    }
    Ok(format!("pub const BUILD_TAG: &str = {tag:?};\n"))
}
let tag = std::env::var("BUILD_PROFILE_TAG").unwrap_or_else(|_| "dev".into());
println!("len={}", emit_build_directives(&tag).unwrap().len()); // len=35
```

**ما يحدث خطوة خطوة:**
1. تُبلّغ توجيهات `cargo::rerun-if-changed` و `cargo::rerun-if-env-changed` أداة Cargo بألا تعيد تشغيل `build.rs` إلا عند تعديل الملف أو المتغيّر `BUILD_PROFILE_TAG`، بينما يسجّل `cargo::rustc-check-cfg` العلم الشرطي `cfg(strict_audit)` لمنع تحذيرات `unexpected_cfgs`.
2. إذا كان `BUILD_PROFILE_TAG` فارغًا يطبع `cargo::error=BUILD_PROFILE_TAG is empty` ويعيد `Err("empty_tag")` لإيقاف البناء، وإلا يُنتج محتوى `build_info.rs` الجاهز للكتابة داخل `OUT_DIR` دون لمس شجرة المصدر.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يُعدّ `resolver = "3"` الأساس المعتمد في Edition 2024؟** لأنه يعزل ميزات `build`/`dev` بدقة ويراعي `package.rust-version` فلا ينكسر بناؤك فجأة عند صدور تبعية ترفع MSRV.
- **متى تُقسّم مشروعًا إلى Workspace؟** عندما يتضخم زمن إعادة الترجمة، أو عندما تحتاج فصل نواة نقية (`core-lib`) عن واجهة سطر أوامر (`CLI`) أو خادم ويب (`HTTP`) أو حزمة `proc-macro`.

## خطأ شائع

> **الخطأ:** تصميم Feature Flags متعارضة مثل `features = ["sync-mode"]` و `features = ["async-mode"]` بحيث يفشل البناء إذا فُعِّلتا معًا.
> **التصحيح:** بسبب **توحيد الميزات (`Feature Unification`)** في Cargo، قد يفعّل مستخدمان الميزتين معًا في نفس المشروع؛ اجعل كل ميزة (`Feature`) **إضافية بحتة** (تضيف وحدات أو دوال دون حذف أو تغيير سلوك ما قبلها).

## توقّع النتيجة

هل ينجح هذا الكود الذي يستخدم `pub(super)` داخل وحدة متداخلة؟

```rust
mod parent {
    mod child {
        pub(super) fn secret() -> u32 {
            7
        }
    }
    pub fn read() -> u32 {
        child::secret()
    }
}
println!("{}", parent::read());
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `7`**؛ لأن `pub(super)` يكشف الدالة للوحدة الأب المباشرة (`parent`) فقط، بينما لا يمكن لـ `main` استدعاء `parent::child::secret()` مباشرةً.

</details>

## تحدي

أنشئ وحدة `storage` تحتوي على وحدة فرعية خاصة `codec` فيها دالة `pub(super) fn encode(id: u32) -> String` تُرجع `"ID-{id}"`، ودالة عامة `pub fn save(id: u32) -> String` في `storage` تستدعيها، واطبع ناتج `storage::save(9)` للتحقّق منه.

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
println!("{}", storage::save(9));
// ID-9
```

**شرح خطوةً بخطوة:**
1. تقصر `pub(super) fn encode` رؤية الدالة على الوحدة الأب `storage` فقط فلا يمكن استدعاؤها من الخارج مباشرةً.
2. تستدعي الواجهة العامة `storage::save(9)` الدالة الداخلية `codec::encode(9)` وتطبع `ID-9`.

</details>

---

- Cargo Workspace يوحّد `Cargo.lock` والتبعيات عبر `[workspace.dependencies]` وسياسة التدقيق عبر `[workspace.lints]`، ويسرّع البناء بمشاركة `target/`.
- Feature Flags يجب أن تكون **إضافية دائمًا**؛ ويوفر **`resolver = "3"`** في **Edition 2024** عزلًا دقيقًا للميزات مع حلّ تبعيات واعٍ بـ MSRV (`package.rust-version`).
- تعامل مع `build.rs` ككود غير معزول وقت الترجمة، واضبط `cargo::rerun-if-changed` بدقة ولا تكتب أبدًا خارج `OUT_DIR`.

**المصادر:** [The Cargo Book (Workspaces, Build Scripts, Lints, Dependency Resolution / Resolver v3, Profiles)](https://doc.rust-lang.org/cargo/)، [Effective Rust (Item 25–27)](https://effective-rust.com/) | **السابق:** [2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)](../level-02-domain-and-abstractions/07-collections-complexity-and-hashing.md) | **التالي:** [3.2 هندسة الأخطاء ومعماريتها](02-error-engineering.md) | **الدليل:** [دليل المستوى](./README.md)
