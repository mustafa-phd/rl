# 3.1 Cargo ومساحات العمل (`Cargo & Workspaces`)

**Cargo Workspace** يجمع عدة حزم (Crates) مترابطة تحت ملف **`Cargo.lock` واحد** ومجلد `target/` مشترك، مما يوحّد إصدارات التبعيات، ويُسرّع البناء، ويفرض حدودًا واضحة بين المكتبات والتطبيقات عبر Feature Flags و Profiles ووراثة الإعدادات.

## مثال عملي: تنظيم حزمة بحدود رؤية واضحة وتفعيل Feature Flag

```rust
// محاكاة بنية حزمة مكتبة داخل Workspace مع تحكم دقيق بالرؤية (mod / pub / pub(crate))
mod core_auth {
    // مرئي داخل الحزمة الحالية فقط — لا يُكشف لمستخدمي المكتبة خارجها
    pub(crate) fn normalize_user(name: &str) -> String {
        name.trim().to_ascii_lowercase()
    }

    // واجهة عامة رسمية (Public API)
    pub fn build_token(user: &str) -> String {
        format!("tok:{}", normalize_user(user))
    }
}

fn main() {
    let tok = core_auth::build_token("  Admin ");
    assert_eq!(tok, "tok:admin");
    println!("{tok}");
}
```

### تهيئة مساحة عمل حديثة (`Cargo.toml` الجذر + وراثة التبعيات + Profiles)

```toml
# الجذر: Cargo.toml (Virtual Workspace)
[workspace]
resolver = "2"
members = ["crates/core-lib", "crates/cli-app"]

[workspace.package]
edition = "2021"
license = "MIT"

[workspace.dependencies]
serde = { version = "1.0", features = ["derive"] }

[profile.release]
lto = "thin"          # تحسين عبر الحزم (Link-Time Optimization)
codegen-units = 1     # تحسين أعلى مقابل زمن بناء أطول قليلًا
strip = "symbols"     # تصغير حجم الملف التنفيذي النهائي
```

```toml
# داخل crates/core-lib/Cargo.toml (وراثة من الجذر + Feature إضافية)
[package]
name = "core-lib"
version = "0.1.0"
edition.workspace = true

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

### خطأ قريب (Near-Miss)

```rust
mod internal {
    struct SecretKey(u64); // خاص بالوحدة internal فقط (بدون pub)

    pub fn create_key() -> SecretKey {
        // ❌ تحذير private_interfaces وخطأ ترجمة (type SecretKey is private): دالة عامة تُرجع نوعًا خاصًا غير مرئي للمستدعي!
        SecretKey(42)
    }
}

fn main() {
    let _k = internal::create_key();
}
```

**لماذا يفشل؟** قاعدة الخصوصية في Rust تمنع تسرّب الأنواع الخاصة عبر الواجهات العامة (`private-in-public`). اجعل الدالة `pub(crate)` أو غلّف النتيجة في نوع عام ذي حقول خاصة.

## مقارنة عناصر إدارة البناء في Cargo

| العنصر | الغرض الهندسي | القاعدة الذهبية |
| --- | --- | --- |
| **`Cargo.lock`** | تثبيت شجرة التبعيات الدقيقة لإعادة بناء متطابقة | يُحفظ في Git **للتطبيقات التنفيذية**، ويُترك اختياريًا للمكتبات البحتة |
| **Feature Flags** | تفعيل قدرات اختيارية وقت الترجمة (`#[cfg(feature = "...")]`) | يجب أن تكون **إضافية (Additive)** فقط — لا تجعل ميزة تُعطّل ميزة أخرى |
| **Feature Unification** | دمج Cargo لكل الـ Features المفعّلة لنفس التبعية عبر الـ Workspace | إذا فعّلت حزمة A ميزة `x` في `serde`، تُفعَّل أيضًا لحزمة B تلقائيًا |
| **Profiles (`dev`/`release`)** | موازنة سرعة الترجمة مقابل سرعة التنفيذ | `dev` يفعّل `overflow-checks` ورموز التصحيح؛ `release` يفعّل `opt-level = 3` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `resolver = "2"` ضروري؟** الموحّد القديم (`resolver = "1"`) كان يدمج Features تبعيات البناء (`build-dependencies`) والاختبار (`dev-dependencies`) مع التبعيات العادية، مما قد يُفعّل `std` داخل حزمة `no_std`! الإصدار `2` يفصلها بدقة.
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

fn main() {
    println!("{}", parent::read());
}
```

<details>
<summary>تحقق من توقعك</summary>

**ينجح ويطبع `7`**؛ لأن `pub(super)` يكشف الدالة للوحدة الأب المباشرة (`parent`) فقط، بينما لا يمكن لـ `main` استدعاء `parent::child::secret()` مباشرةً.

</details>

## تحدي

أنشئ وحدة `storage` تحتوي على وحدة فرعية خاصة `codec` فيها دالة `pub(super) fn encode(id: u32) -> String` تُرجع `"ID-{id}"`، ودالة عامة `pub fn save(id: u32) -> String` في `storage` تستدعيها، وتأكد أن `main` يستدعي `storage::save(9)` فقط ويتحقق من الناتج بـ `assert_eq!`.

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

fn main() {
    assert_eq!(storage::save(9), "ID-9");
    println!("{}", storage::save(9));
}
```

</details>

---

- Cargo Workspace يوحّد `Cargo.lock` والتبعيات عبر `[workspace.dependencies]` ويسرّع البناء بمشاركة `target/`.
- Feature Flags يجب أن تكون **إضافية دائمًا** لتنجح تحت Feature Unification مع `resolver = "2"`.
- احفظ `Cargo.lock` في التطبيقات، واضبط `pub`/`pub(crate)` لحصر سطح الواجهة العامة.

**المصادر:** The Cargo Book (Workspaces, Features, Profiles)، Effective Rust (Item 25–27) | **التالي:** [3.2 هندسة الأخطاء ومعماريتها](02-error-engineering.md)
