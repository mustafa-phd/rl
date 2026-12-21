# 6.3 أمن سلسلة التوريد (RustSec) وتحصين البناء (Hardening)

أمان كودك وحده لا يكفي إذا كانت إحدى حزم `Cargo.toml` تحتوي على ثغرة معروفة أو كود `unsafe` غير مدقَّق؛ هندسة الأمن في Rust تبدأ من **قفل التبعيات (`Cargo.lock`)**، وفحص قاعدة بيانات **RustSec** آليًا في CI، وتفعيل **تحصينات المترجم (`forbid(unsafe_code)` و `overflow-checks`)**.

## مثال عملي

```rust
// تحصين على مستوى الحزمة: يمنع أي كتلة `unsafe` في كامل المشروع وقت الترجمة!
#![forbid(unsafe_code)]

// في التطبيقات الأمنية: استخدم عمليات حسابية محصّنة بدل الاعتماد على ملف تعريف البناء
fn compute_quota(users: u32, bytes_per_user: u32) -> Option<u32> {
    users.checked_mul(bytes_per_user)
}

fn main() {
    assert_eq!(compute_quota(100, 1024), Some(102_400));
    assert_eq!(compute_quota(u32::MAX, 2), None);
    println!("hardened crate ok");
}
```

### خطأ قريب (Near-Miss)

```rust
#![forbid(unsafe_code)]

// ❌ محاولة تجاوز `#![forbid(unsafe_code)]` باستخدام `#[allow(unsafe_code)]`
#[allow(unsafe_code)]
fn bypass() {
    unsafe {} // خطأ ترجمة E0453: allow(unsafe_code) overruled by outer forbid(unsafe_code)
}

fn main() { bypass(); }
```

**لماذا يفشل؟** بعكس `#![deny(unsafe_code)]` (الذي يمكن لأي ملف داخلي تجاوزه بـ `#[allow]`)، فإن **`#![forbid(unsafe_code)]`** لا يمكن تجاوزه إطلاقًا داخل الحزمة!

## أدوات سلسلة التوريد وتحصين `Cargo.toml`

| الأداة / الإعداد | ماذا يحمي؟ | أمر التشغيل / الإعداد |
| --- | --- | --- |
| **`Cargo.lock` في Git** | يثبّت التجزئة الدقيقة لكل تبعية لمنع هجمات التحديث المفاجئ | احفظه في Git **للتطبيقات التنفيذية** دائمًا، وابنِ بـ `cargo build --locked` |
| **`cargo-audit`** (RustSec) | يكشف الثغرات الأمنية المعروفة (CVEs) والحزم غير المدعومة | `cargo audit` في كل CI |
| **`cargo-deny`** | يفرض سياسات التراخيص، الحزم المكررة، والمصادر المسموحة | `cargo deny check` |
| **`cargo-vet` / `cargo-geiger`** | تدقيق مراجعات التبعيات وإحصاء كود `unsafe` في شجرة التبعيات | `cargo vet` / `cargo geiger` |
| **`[profile.release]` Hardening** | تفعيل فحص الفيضان وإلغاء التفريغ المعقد وتقليص سطح الهجوم | `overflow-checks = true`, `lto = true`, `panic = "abort"`, `strip = true` |

```toml
# [إعداد Cargo.toml إنتاجي محصّن]
[profile.release]
overflow-checks = true   # يبقي فحص فيضان الأعداد الصحيحة مفعّلًا حتى في الإنتاج
lto = "thin"             # تحسين عبر الوحدات وتقليص الكود غير المستخدم
panic = "abort"          # يزيل كود unwinding ويقلص الحجم وسطح الهجوم
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `cargo build --locked` في CI و Docker؟** يمنع Cargo من تحديث `Cargo.lock` تلقائيًا أثناء البناء الإنتاجي، فيضمن بناءً متطابقًا وقابلًا لإعادة الإنتاج (Reproducible Build).
- **خطر `build.rs` والـ Proc Macros:** سكربتات البناء (`build.rs`) والماكرو الإجرائي تُنفَّذ **وقت الترجمة بصلاحيات جهاز المطوّر أو خادم CI**؛ راجع التبعيات الجديدة بـ `cargo-vet` وقلّل عدد الحزم قدر الإمكان (Minimal Dependency Surface).

## خطأ شائع

> **الخطأ:** كتابة `#![deny(unsafe_code)]` ظنًا أنه يمنع `unsafe` نهائيًا، أو تجاهل `Cargo.lock` في `.gitignore` لتطبيق خادم.
> **التصحيح:** استخدم `#![forbid(unsafe_code)]` للمنع الصارم، والتزم بحفظ `Cargo.lock` في كل مشروع تنفيذي (Binary) وتثبيت `--locked` في CI.

## توقّع النتيجة

إذا فعّلت `overflow-checks = true` في `[profile.release]`، ماذا يحدث عند تنفيذ `255u8 + 1`؟

```rust
fn main() {
    // في الكود المحصّن لا تعتمد على panic بل عالج الفيضان صراحةً:
    let safe_wrap = 255u8.wrapping_add(1);
    let safe_sat = 255u8.saturating_add(1);
    let safe_chk = 255u8.checked_add(1);
    println!("wrap={safe_wrap}, sat={safe_sat}, checked={safe_chk:?}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`wrap=0, sat=255, checked=None`**.
مع `overflow-checks = true` فإن `255u8 + 1` العادي يتوقف بـ `panic!` بدل الالتفاف الصامت إلى `0`؛ بينما الدوال الصريحة (`checked_add` / `saturating_add` / `wrapping_add`) تعمل بسلوكها الحتمي دائمًا بغض النظر عن إعدادات البناء.

</details>

## تحدي

اكتب برنامجًا يبدأ بـ `#![forbid(unsafe_code)]` ودالة `total_packet_size(header: usize, count: usize, item_size: usize) -> Option<usize>` تحسب `header + count * item_size` بأمان كامل ضد الفيضان باستخدام `checked_mul` و `checked_add`، واختبرها بقيم عادية وبـ `usize::MAX`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn total_packet_size(header: usize, count: usize, item_size: usize) -> Option<usize> {
    count.checked_mul(item_size)?.checked_add(header)
}

fn main() {
    assert_eq!(total_packet_size(16, 10, 4), Some(56));
    assert_eq!(total_packet_size(16, usize::MAX, 2), None);
    println!("ok");
}
```

</details>

---

- استخدم `#![forbid(unsafe_code)]` (لا `deny`) لمنع `unsafe` نهائيًا في الحزم التي لا تحتاجه.
- ثبّت `Cargo.lock` مع `cargo build --locked` وشغّل `cargo audit` و `cargo deny` في كل CI.
- فعّل `overflow-checks = true` في `[profile.release]` واستخدم `checked_*` في كل حسابات الأطوال والحدود.

**المصادر:** RustSec Advisory Database، The Cargo Book (Profiles & Cargo.lock)، High Assurance Rust | **التالي:** [6.4 الاختبار العشوائي والخصائصي](04-fuzzing-and-property-testing.md)
